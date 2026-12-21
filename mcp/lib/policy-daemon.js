"use strict";
/**
 * Host Policy Daemon — runs strictly outside the LLM context/environment.
 *
 * Security invariants:
 * - Hot spending wallet path and passphrase file live in the host's private config (0600) and are
 *   NEVER returned in any MCP response, error string, or child environment leak.
 * - Spawns `noid-vault-cli` via `execFile` (`shell: false`) with a minimal allowlisted environment
 *   (`PATH`, `HOME`, `TMPDIR` only) — stripping LLM API keys and unrelated parent env vars.
 * - Sanitizes all error strings before returning to the LLM (strips paths, URLs, secrets).
 */

const crypto = require("crypto");
const { execFile } = require("child_process");
const fs = require("fs");
const path = require("path");

const { parseNoidToMicro, formatMicroToNoid, formatApproxBlocksTime } = require("./amount");
const { buildMinimalCliEnv } = require("./cli-env");
const { resolveVaultCliBinary, isUsableBinary, verifyBinarySha256, SHA256_RE } = require("./cli-resolver");
const { validateRpcEndpoints } = require("./remote");
const { createApprovalTicket, waitForHumanDecision } = require("./approval-bridge");
const { createAlertClient } = require("./alerts");
const { parseNo1dPayInvoice, buildNo1dPayInvoice } = require("./no1dpay");
const winacl = require("./winacl");

const PARANO1D_BLOCK_TIME_SEC = 30;
const MAX_CLI_STDOUT_BYTES = 4 * 1024 * 1024;
const DEFAULT_CLI_TIMEOUT_MS = 60_000;
const MAX_MEMO_LEN = 128;

function sanitizeForLlm(msg) {
  let s = String(msg || "Operation failed");
  // Redact URLs and filesystem paths (including macOS/Windows/Linux system paths and spaces).
  s = s.replace(/https?:\/\/[^\s"'<>]+/gi, "<redacted-rpc>");
  s = s.replace(
    /(?:\/(?:Users|home|tmp|var|private|opt|Volumes|etc|root|data|srv|mnt|usr)\/[^\n\r"'<>:;]+|[A-Za-z]:\\[^\n\r"'<>:;]+)/g,
    "<redacted-path>"
  );
  s = s.replace(/[\x00-\x1f\x7f]/g, " ").trim();
  return s.slice(0, 320);
}

function formatCliMessageForLlm(msg, blockCode = "") {
  const rawMsg = String(msg || "");
  const rawCode = String(blockCode || "");
  if (
    /multi[-_]?utxo/i.test(rawCode) ||
    /holds\s+\d+\s+live\s+utxos?/i.test(rawMsg) ||
    /--allow-multi-utxo/i.test(rawMsg) ||
    /multi[-_]?utxo/i.test(rawMsg) ||
    /multiple\s+(?:live\s+)?utxos?/i.test(rawMsg) ||
    /more\s+than\s+one\s+utxo/i.test(rawMsg) ||
    /multiple\s+deposits/i.test(rawMsg)
  ) {
    return "Multiple UTXOs share this vault address. Confirm multi-UTXO spending in the Desktop app policy settings (Allow Multi-UTXO Spend) or pass --allow-multi-utxo on the CLI.";
  }
  return sanitizeForLlm(msg);
}

function validateAddressBasic(raw) {
  if (typeof raw !== "string") throw new Error("to must be a Parano1d address string");
  const trimmed = raw.trim();
  if (trimmed !== raw || trimmed.length < 16 || trimmed.length > 128) {
    throw new Error("invalid Parano1d recipient address format");
  }
  if (/[\x00-\x20\x7f-\uffff]/.test(trimmed)) {
    throw new Error("recipient address contains invalid characters");
  }
  if (!/^(?:o1|noid1|t1|tnoid1)[a-z0-9]+$/i.test(trimmed)) {
    throw new Error("recipient address must be a valid Parano1d bech32m address");
  }
  return trimmed;
}

const FORBIDDEN_UNICODE_FORMAT_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u2028\u2029]|\p{Cf}/u;

function validateMemoBasic(raw) {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") throw new Error("memo must be a string");
  if (Buffer.byteLength(raw, "utf8") > MAX_MEMO_LEN) {
    throw new Error(`memo must be at most ${MAX_MEMO_LEN} bytes`);
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new Error("memo must not contain control characters or newlines");
  }
  if (FORBIDDEN_UNICODE_FORMAT_RE.test(raw)) {
    throw new Error("memo must not contain invisible, bidirectional, or line-separator characters");
  }
  return raw;
}

function loadHostConfig(configPath, opts = {}) {
  const platform = opts.platform || process.platform;
  const fsMod = opts.fs || fs;
  const winaclMod = opts.winacl || winacl;
  const resolvedConfigPath = path.resolve(configPath);
  const parentDir = path.dirname(resolvedConfigPath);
  // L-1: Reject symlinked parent config directory (missing dir preserves ENOENT for discovery mode).
  const parentSt = fsMod.lstatSync(parentDir);
  if (parentSt.isSymbolicLink() || !parentSt.isDirectory()) {
    throw new Error("host config parent directory must be a real non-symlink directory");
  }
  // M-4: On Windows, reject symlink/reparse point files and require owner-only parent ACL before reading.
  if (platform === "win32") {
    const fileSt = fsMod.lstatSync(resolvedConfigPath);
    if (fileSt.isSymbolicLink() || !fileSt.isFile()) {
      throw new Error("host config must be a regular file (symlinks/reparse points refused)");
    }
    const acl = winaclMod.checkOwnerOnly(parentDir);
    if (!acl || !acl.ok) {
      throw new Error(`host config directory is not owner-only: ${(acl && acl.why) || "unknown"}`);
    }
  }
  // H10: Open with O_NOFOLLOW + fstatSync (0600, regular file, nlink === 1, owner UID) to eliminate TOCTOU.
  const flags = fsMod.constants.O_RDONLY | (fsMod.constants.O_NOFOLLOW || 0);
  const fd = fsMod.openSync(resolvedConfigPath, flags);
  let rawText;
  try {
    const st = fsMod.fstatSync(fd);
    if (!st.isFile()) throw new Error("host config must be a regular file");
    if (st.size > 256 * 1024) throw new Error("host config exceeds 256 KiB limit");
    if (platform !== "win32") {
      if (st.nlink > 1) throw new Error("host config must not be hardlinked");
      if ((st.mode & 0o077) !== 0) {
        throw new Error("host config permissions too permissive (expected 0600)");
      }
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
        throw new Error("host config owner uid mismatch");
      }
    }
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fsMod.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    rawText = buf.slice(0, off).toString("utf8");
  } finally {
    fsMod.closeSync(fd);
  }
  const cfg = JSON.parse(rawText);
  if (!cfg || typeof cfg !== "object") throw new Error("host config must be a JSON object");
  if (!cfg.vaultPath || typeof cfg.vaultPath !== "string") {
    throw new Error("host config missing vaultPath");
  }
  let cliSha256 = null;
  if (cfg.cliSha256 !== undefined && cfg.cliSha256 !== null && cfg.cliSha256 !== "") {
    if (typeof cfg.cliSha256 !== "string" || !SHA256_RE.test(cfg.cliSha256)) {
      throw new Error("host config cliSha256 must be a 64-character hex string");
    }
    cliSha256 = cfg.cliSha256.toLowerCase();
  }
  // H-2 + M-1 + M-2: Explicit cliPath (!== "auto") MUST exist as a regular non-symlink file; NEVER fall back.
  let resolvedCliPath = null;
  if (cfg.cliPath !== undefined && cfg.cliPath !== null && cfg.cliPath !== "" && cfg.cliPath !== "auto") {
    if (typeof cfg.cliPath !== "string") {
      throw new Error("host config cliPath must be a string path or 'auto'");
    }
    const candidate = path.resolve(cfg.cliPath);
    if (!isUsableBinary(candidate)) {
      throw new Error("Pinned cliPath is missing, non-regular, or a symlink");
    }
    if (cliSha256) {
      verifyBinarySha256(candidate, cliSha256);
    }
    resolvedCliPath = candidate;
  } else {
    const auto = resolveVaultCliBinary({
      expectedSha256: cliSha256,
      ...(opts.resolveCliOpts || {}),
    });
    if (!auto.found) {
      throw new Error(auto.hint || "host config missing cliPath and no noid-vault-cli binary found");
    }
    resolvedCliPath = auto.path;
  }
  const rpcs = Array.isArray(cfg.rpcUrls) ? cfg.rpcUrls : [];
  if (rpcs.length > 0) {
    const rpcErr = validateRpcEndpoints(rpcs);
    if (rpcErr) throw new Error(`invalid rpcUrls: ${rpcErr}`);
  }
  return {
    cliPath: resolvedCliPath,
    cliSha256,
    vaultId: typeof cfg.vaultId === "string" && cfg.vaultId ? cfg.vaultId : null,
    vaultPath: path.resolve(cfg.vaultPath),
    shardPaths: Array.isArray(cfg.shardPaths) ? cfg.shardPaths.map((p) => path.resolve(p)) : [],
    shardConfigs: Array.isArray(cfg.shardConfigs)
      ? cfg.shardConfigs
          .filter((sc) => sc && typeof sc === "object" && typeof sc.vaultPath === "string")
          .map((sc) => ({
            vaultId: typeof sc.vaultId === "string" ? sc.vaultId : null,
            vaultPath: path.resolve(sc.vaultPath),
            spendingWalletPath: sc.spendingWalletPath ? path.resolve(sc.spendingWalletPath) : null,
            passphraseFile: sc.passphraseFile ? path.resolve(sc.passphraseFile) : null,
            backupPath: sc.backupPath ? path.resolve(sc.backupPath) : null,
            backupPassphraseFile: sc.backupPassphraseFile ? path.resolve(sc.backupPassphraseFile) : null,
          }))
      : [],
    spendingWalletPath: cfg.spendingWalletPath ? path.resolve(cfg.spendingWalletPath) : null,
    passphraseFile: cfg.passphraseFile ? path.resolve(cfg.passphraseFile) : null,
    rpcUrls: rpcs,
    rpcFile: cfg.rpcFile ? path.resolve(cfg.rpcFile) : null,
    backupPath: cfg.backupPath
      ? path.resolve(cfg.backupPath)
      : cfg.backupOut
      ? path.resolve(cfg.backupOut)
      : null,
    backupOut: cfg.backupOut
      ? path.resolve(cfg.backupOut)
      : cfg.backupPath
      ? path.resolve(cfg.backupPath)
      : null,
    backupPassphraseFile: cfg.backupPassphraseFile ? path.resolve(cfg.backupPassphraseFile) : null,
    contractsDir: cfg.contractsDir ? path.resolve(cfg.contractsDir) : path.join(path.dirname(path.resolve(cfg.vaultPath)), "..", "contracts"),
    alertsConfigPath: cfg.alertsConfigPath ? path.resolve(cfg.alertsConfigPath) : null,
    approvalDir: cfg.approvalDir ? path.resolve(cfg.approvalDir) : null,
    approvalTimeoutMs:
      typeof cfg.approvalTimeoutMs === "number" && cfg.approvalTimeoutMs >= 5000
        ? Math.min(cfg.approvalTimeoutMs, 600_000)
        : 120_000,
  };
}

function defaultRunCli(cliPath, args, { timeoutMs = DEFAULT_CLI_TIMEOUT_MS, cliSha256 = null } = {}) {
  return new Promise((resolve, reject) => {
    try {
      if (!isUsableBinary(cliPath)) {
        reject(new Error("CLI binary is missing, non-regular, or a symlink"));
        return;
      }
      if (cliSha256) {
        verifyBinarySha256(cliPath, cliSha256);
      }
    } catch (err) {
      reject(err);
      return;
    }
    const minimalEnv = buildMinimalCliEnv();
    execFile(
      cliPath,
      args,
      {
        env: minimalEnv,
        timeout: timeoutMs,
        maxBuffer: MAX_CLI_STDOUT_BYTES,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        if (err) {
          const detail = (stderr || err.message || "").trim();
          reject(new Error(detail || `cli exited with code ${err.code}`));
          return;
        }
        try {
          resolve(JSON.parse(stdout));
        } catch {
          reject(new Error("cli returned malformed JSON"));
        }
      }
    );
  });
}

function createHostDaemon(config, deps = {}) {
  const runCli = deps.runCli
    ? (cliPath, args, opts) => {
        if (config.cliSha256) {
          verifyBinarySha256(cliPath, config.cliSha256);
        }
        return deps.runCli(cliPath, args, opts);
      }
    : (cliPath, args, opts) =>
        defaultRunCli(cliPath, args, { ...(opts || {}), cliSha256: config.cliSha256 || null });
  const approvalBridge = deps.approvalBridge || { createApprovalTicket, waitForHumanDecision };
  const alertClient = deps.alertClient || (config.alertsConfigPath ? createAlertClient(config.alertsConfigPath) : null);

  function notify(ev) {
    if (alertClient) {
      alertClient.sendAlert(ev).catch(() => {});
    }
  }

  const MAX_CONTRACTS_PER_VAULT = 50;
  const MIN_ESCROW_AMOUNT_MICRO = 26_501n;
  const MAX_U64 = 18_446_744_073_709_551_615n;
  const MIN_V2_1_TIP = 279_370;

  function ensurePrivateDir(dir) {
    if (process.platform === "win32") {
      winacl.makeOwnerOnlyDir(dir);
      return;
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    let st = fs.lstatSync(dir);
    if (!st.isDirectory() || st.isSymbolicLink()) {
      throw new Error("Refusing symlink or non-directory contracts path");
    }
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
      throw new Error("Contracts directory owner uid mismatch");
    }
    if ((st.mode & 0o077) !== 0) {
      fs.chmodSync(dir, 0o700);
      st = fs.lstatSync(dir);
    }
    if (
      !st.isDirectory() ||
      st.isSymbolicLink() ||
      (typeof process.getuid === "function" && st.uid !== process.getuid()) ||
      (st.mode & 0o077) !== 0
    ) {
      throw new Error("Contracts directory failed ownership or 0700 mode check");
    }
  }

  function resolveVaultIdSync() {
    if (config.vaultId) return safeContractId(config.vaultId);
    const base = path.basename(config.vaultPath || "default.vault.json").replace(/\.vault\.json$/, "");
    return safeContractId(base || "default");
  }

  function contractsRoot(vaultIdOverride) {
    const vid = safeContractId(vaultIdOverride || resolveVaultIdSync());
    const base = config.contractsDir || path.join(path.dirname(config.vaultPath), "..", "contracts");
    ensurePrivateDir(base);
    const dir = path.join(base, vid);
    ensurePrivateDir(dir);
    return dir;
  }

  function enforceContractCountLimit(dir) {
    let count = 0;
    for (const n of fs.readdirSync(dir)) {
      if (!n.endsWith(".escrow.json") && !n.endsWith(".sub.json")) continue;
      // M-7: Count only active (non-closed) contracts toward the per-vault limit.
      try {
        const raw = JSON.parse(fs.readFileSync(path.join(dir, n), "utf8"));
        if (raw && raw.closed === true) continue;
      } catch {
        // Conservatively count unreadable/corrupt contract files.
      }
      count++;
    }
    if (count >= MAX_CONTRACTS_PER_VAULT) {
      throw new Error(
        `Contract limit reached for this vault (max ${MAX_CONTRACTS_PER_VAULT} active contracts).`
      );
    }
  }

  function writeJsonAtomic0600(filePath, obj) {
    ensurePrivateDir(path.dirname(filePath));
    const tmp = `${filePath}.tmp-${crypto.randomBytes(8).toString("hex")}`;
    const data = Buffer.from(JSON.stringify(obj, null, 2), "utf8");
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(tmp, flags, 0o600);
    try {
      fs.writeSync(fd, data, 0, data.length);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, filePath);
  }

  const UNCERTAIN_ERR_RE =
    /uncertain|timeout|timed out|killed|sigterm|sigkill|econn|ehostunreach|epipe|socket hang up|50[0234]|bad gateway|gateway|upstream|malformed json|aborted|non-200|status 5/i;
  const PROVEN_PRE_BROADCAST_RE =
    /\bnot sent\b|\bpre-broadcast\b|\bdry[_ -]?run\b|\bpolicy refusal\b|\blocal validation\b|\bno parano1d rpc\b|\bsigner is not configured\b|\bblocked_frozen\b|\bvault is (?:currently )?frozen\b|\bbefore submit\b|\bfreeze marker\b|\bhuman approval\b/i;

  function isProvenPreBroadcastError(err) {
    const msg = String((err && err.message) || err || "");
    if (!msg || UNCERTAIN_ERR_RE.test(msg)) return false;
    return PROVEN_PRE_BROADCAST_RE.test(msg);
  }

  function isProvenPreBroadcastResult(res) {
    if (!res || typeof res !== "object") return false;
    const status = String(res.status || "");
    const blockCode = String(res.block_code || "");
    const msg = String(res.message || "");
    if (UNCERTAIN_ERR_RE.test(msg) || UNCERTAIN_ERR_RE.test(status) || UNCERTAIN_ERR_RE.test(blockCode)) {
      return false;
    }
    if (
      status === "approval_required" ||
      status === "approval_expired" ||
      status === "approval_rejected" ||
      status === "blocked_policy" ||
      status === "blocked_l1" ||
      status === "blocked_frozen" ||
      status === "dry_run_rejected" ||
      blockCode.startsWith("blocked_") ||
      blockCode.startsWith("approval_")
    ) {
      return true;
    }
    return PROVEN_PRE_BROADCAST_RE.test(msg);
  }

  function markContractFundingUncertain(contractPath, errOrCode) {
    let existing = {};
    try {
      const parsed = JSON.parse(fs.readFileSync(contractPath, "utf8"));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        existing = parsed;
      }
    } catch {
      // Keep minimal uncertain marker if existing file cannot be parsed.
    }
    const rawMsg =
      errOrCode && typeof errOrCode === "object" && "message" in errOrCode
        ? errOrCode.message
        : errOrCode;
    const updated = {
      ...existing,
      funding_uncertain: true,
      funding_attempted_at: new Date().toISOString(),
    };
    if (rawMsg !== null && rawMsg !== undefined && String(rawMsg).trim() !== "") {
      updated.funding_error = sanitizeForLlm(String(rawMsg));
    } else {
      delete updated.funding_error;
    }
    try {
      writeJsonAtomic0600(contractPath, updated);
    } catch {
      // Never swallow the caller's original broadcast error.
    }
    return updated;
  }

  function readUncertainContractMeta(contractPath) {
    try {
      const parsed = JSON.parse(fs.readFileSync(contractPath, "utf8"));
      if (parsed && parsed.funding_uncertain === true) {
        return {
          funding_uncertain: true,
          funding_error: parsed.funding_error || "broadcast_uncertain",
          funding_attempted_at: parsed.funding_attempted_at || null,
          escrow_id: parsed.escrow_id || null,
          sub_id: parsed.sub_id || null,
          closed: Boolean(parsed.closed),
        };
      }
    } catch {
      // ignore
    }
    return null;
  }

  function clearContractFundingUncertain(contractPath, { closed = false } = {}) {
    try {
      const parsed = JSON.parse(fs.readFileSync(contractPath, "utf8"));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
      if (parsed.funding_uncertain !== true) return;
      const next = { ...parsed };
      delete next.funding_uncertain;
      delete next.funding_error;
      next.funding_reconciled_at = new Date().toISOString();
      if (closed) next.closed = true;
      writeJsonAtomic0600(contractPath, next);
    } catch {
      // ignore non-fatal reconciliation write error
    }
  }

  async function reconcileUncertainContracts(dir) {
    if (!fs.existsSync(dir)) return;
    const hasRpc = Boolean(config.rpcFile || (config.rpcUrls && config.rpcUrls.length > 0));
    if (!hasRpc) return;
    for (const name of fs.readdirSync(dir)) {
      const isEscrow = name.endsWith(".escrow.json");
      const isSub = name.endsWith(".sub.json");
      if (!isEscrow && !isSub) continue;
      const fp = path.join(dir, name);
      if (!readUncertainContractMeta(fp)) continue;
      try {
        const st = await runCli(config.cliPath, [
          isEscrow ? "escrow" : "sub",
          "status",
          isEscrow ? "--escrow" : "--sub",
          fp,
          ...rpcFlags(),
        ]);
        const bal = BigInt(st && st.balance_micronoid != null ? st.balance_micronoid : 0);
        if (bal > 0n || (st && st.closed === true)) {
          clearContractFundingUncertain(fp, { closed: Boolean(st && st.closed) });
        }
      } catch {
        // Keep funding_uncertain intact until status can be verified.
      }
    }
  }

  function safeContractId(raw) {
    const s = String(raw || "").trim();
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(s)) {
      throw new Error("Invalid contract ID (lowercase letters, digits, '-' or '_', max 64 chars)");
    }
    return s;
  }

  function rpcFlags() {
    // H1: Prefer 0600 rpcFile so RPC API keys NEVER appear in argv/ps.
    if (config.rpcFile) {
      return ["--noid-rpc-file", config.rpcFile];
    }
    const out = [];
    for (const url of config.rpcUrls || []) {
      out.push("--noid-rpc", url);
    }
    return out;
  }

  function backupFlagsFor(shard) {
    const bp = shard ? shard.backupPath : config.backupPath;
    const bpf = shard ? shard.backupPassphraseFile : config.backupPassphraseFile;
    if (bp && bpf) {
      return ["--backup-out", bp, "--backup-passphrase-file", bpf];
    }
    return [];
  }

  function backupFlags() {
    return backupFlagsFor(null);
  }

  function primaryShard() {
    return {
      vaultId: resolveVaultIdSync(),
      vaultPath: config.vaultPath,
      spendingWalletPath: config.spendingWalletPath,
      passphraseFile: config.passphraseFile,
      backupPath: config.backupPath,
      backupPassphraseFile: config.backupPassphraseFile,
    };
  }

  /**
   * Auto-Sharding Parallel Pool Router (Zero-Downtime Parano1d L1 Spends — C-1 Hardened):
   * - ONLY routes to a secondary shard when `primStatus.busy === true` (confirming 18-block finality).
   * - NEVER routes around a `frozen` or `closed` primary shard, NEVER routes if ANY shard in the
   *   pool is `frozen`, and NEVER routes because a spend exceeded primary's period cap or reserve
   *   floor (cap violations MUST fail closed on primary and fire Tripwire!).
   * - Evaluates primary's Layer-2 policy (allowlist, max_single_pay, fixed payout_recipient) BEFORE
   *   selecting any secondary shard so per-shard policies can NEVER be bypassed!
   */
  async function selectShardForSpend(cleanTo, amountMicroStr, hasContractFile) {
    const prim = primaryShard();
    if (hasContractFile || !Array.isArray(config.shardConfigs) || config.shardConfigs.length < 2) {
      return prim;
    }
    const amt = BigInt(amountMicroStr);
    const hasRpc = Boolean(config.rpcFile || (config.rpcUrls && config.rpcUrls.length > 0));
    const statusArgs = (vp) => (hasRpc ? ["status", "--vault", vp, ...rpcFlags()] : ["status", "--vault", vp]);

    let primStatus;
    try {
      primStatus = await runCli(config.cliPath, statusArgs(prim.vaultPath));
    } catch {
      return prim;
    }
    // Fail-closed: NEVER route around frozen/closed primary, and ONLY failover when primary is BUSY confirming finality!
    if (primStatus.frozen || primStatus.closed || !primStatus.busy) {
      return prim;
    }

    // Enforce primary's L1 fixed payout_recipient & Layer-2 policy BEFORE considering any secondary shard!
    if (primStatus.payout_recipient && primStatus.payout_recipient !== cleanTo) {
      return prim;
    }
    const primPol = primStatus.policy || {};
    if (primPol.require_allowlist) {
      const al = Array.isArray(primPol.recipient_allowlist) ? primPol.recipient_allowlist : [];
      if (!al.includes(cleanTo)) return prim;
    }
    if (primPol.max_single_pay_micronoid != null && amt > BigInt(primPol.max_single_pay_micronoid)) {
      return prim;
    }
    // Never allow failover to exceed primary's own period budget ceiling!
    if (primStatus.period_budget_micronoid != null && amt > BigInt(primStatus.period_budget_micronoid)) {
      return prim;
    }

    // Inspect all pool shards: if ANY shard in the pool is frozen, fail closed on primary!
    const candidates = [];
    for (const sc of config.shardConfigs) {
      if (!sc || !sc.vaultPath || sc.vaultPath === prim.vaultPath) continue;
      if (!sc.spendingWalletPath || !sc.passphraseFile) continue;
      try {
        const st = await runCli(config.cliPath, statusArgs(sc.vaultPath));
        if (st.frozen) return prim; // Fleet-wide freeze invariant!
        if (st.closed || st.busy) continue;
        const feeHeadroom = BigInt(st.max_fee_micronoid || 26_500);
        const needed = amt + feeHeadroom;
        if (
          BigInt(st.remaining_budget_micronoid || 0) >= amt &&
          BigInt(st.spendable_above_reserve_micronoid || 0) >= needed
        ) {
          candidates.push({
            vaultId: sc.vaultId || st.vault_id || prim.vaultId,
            vaultPath: sc.vaultPath,
            spendingWalletPath: sc.spendingWalletPath,
            passphraseFile: sc.passphraseFile,
            backupPath: sc.backupPath || null,
            backupPassphraseFile: sc.backupPassphraseFile || null,
          });
        }
      } catch {
        // skip unreadable shard
      }
    }
    return candidates[0] || prim;
  }

  async function walletBalance() {
    const hasRpc = Boolean(config.rpcFile || (config.rpcUrls && config.rpcUrls.length > 0));
    const args = hasRpc
      ? ["sync", "--vault", config.vaultPath, ...rpcFlags(), ...backupFlags()]
      : ["status", "--vault", config.vaultPath];
    const raw = await runCli(config.cliPath, args);
    const resp = {
      vault_id: raw.vault_id,
      label: raw.label,
      balance_noid: formatMicroToNoid(raw.balance_micronoid),
      balance_micronoid: String(raw.balance_micronoid),
      remaining_budget_noid: formatMicroToNoid(raw.remaining_budget_micronoid),
      remaining_budget_micronoid: String(raw.remaining_budget_micronoid),
      period_budget_noid: formatMicroToNoid(raw.period_budget_micronoid),
      reserve_floor_noid: formatMicroToNoid(raw.reserve_floor_micronoid),
      spendable_above_reserve_noid: formatMicroToNoid(raw.spendable_above_reserve_micronoid),
      next_reset_height: raw.next_reset_height,
      blocks_until_reset: raw.blocks_until_reset,
      approx_time_to_reset: formatApproxBlocksTime(raw.blocks_until_reset, PARANO1D_BLOCK_TIME_SEC),
      current_tip: raw.current_tip,
      recover_at: raw.recover_at,
      busy: Boolean(raw.busy),
      frozen: Boolean(raw.frozen),
      closed: Boolean(raw.closed),
      finality_target: Number(raw.finality_depth || 18),
      stranded_past_balance_noid:
        raw.stranded_past_balance_micronoid != null
          ? formatMicroToNoid(raw.stranded_past_balance_micronoid)
          : "0",
      stranded_roots: Array.isArray(raw.stranded_roots) ? raw.stranded_roots : [],
      pending_tx: raw.pending_tx
        ? {
            kind: raw.pending_tx.kind,
            txid: raw.pending_tx.txid,
            to: raw.pending_tx.to,
            amount_noid: formatMicroToNoid(raw.pending_tx.amount_micronoid),
            confirmations: raw.pending_tx.confirmations,
            finality_required: raw.pending_tx.finality_required,
          }
        : null,
    };

    if (hasRpc) {
      try {
        await reconcileUncertainContracts(contractsRoot(raw.vault_id));
      } catch {
        // non-fatal reconciliation check
      }
    }

    if (config.shardPaths && config.shardPaths.length > 1) {
      const shardArgs = ["shards", "--tip", String(raw.current_tip || 0)];
      for (const sp of config.shardPaths) shardArgs.push("--vault", sp);
      try {
        const pool = await runCli(config.cliPath, shardArgs);
        resp.shards = {
          total: pool.total_shards,
          ready: pool.ready_shards,
          busy: pool.busy_shards,
          total_balance_noid: formatMicroToNoid(pool.total_balance_micronoid),
          total_available_budget_noid: formatMicroToNoid(pool.total_available_budget_micronoid),
        };
      } catch {
        // non-fatal shard pool summary
      }
    }
    return resp;
  }

  async function walletPay({ to, amount_noid, memo = "" }, _contractContext = null) {
    const cleanTo = validateAddressBasic(to);
    const amountMicro = parseNoidToMicro(amount_noid);
    const cleanMemo = validateMemoBasic(memo);

    if (!config.rpcFile && (!config.rpcUrls || config.rpcUrls.length === 0)) {
      throw new Error("No Parano1d RPC configured for live payments.");
    }
    const shard = await selectShardForSpend(
      cleanTo,
      amountMicro,
      Boolean(_contractContext && _contractContext.contractFile)
    );
    if (!shard.spendingWalletPath || !shard.passphraseFile) {
      throw new Error("Host spending signer is not configured on this machine.");
    }

    const contractFlags =
      _contractContext && _contractContext.contractFile
        ? ["--contract-file", _contractContext.contractFile]
        : [];

    // 1. Run dry-run first to evaluate Layer-2 policy (freeze/allowlist/approval threshold) and L1 caps
    //    WITHOUT touching the spending wallet or passphrase!
    const dryArgs = [
      "pay",
      "--vault",
      shard.vaultPath,
      "--to",
      cleanTo,
      "--amount-micronoid",
      amountMicro,
      "--memo",
      cleanMemo,
      "--dry-run",
      "--enforce-tripwire",
      ...contractFlags,
      ...rpcFlags(),
    ];
    let dryRes;
    try {
      dryRes = await runCli(config.cliPath, dryArgs);
    } catch (err) {
      throw new Error(formatCliMessageForLlm(err && err.message));
    }

    let humanApproved = false;
    if (!dryRes.ok && dryRes.status === "approval_required") {
      if (!config.approvalDir) {
        return {
          ok: false,
          status: "approval_required",
          block_code: "approval_required",
          message:
            "Payment exceeds the host human-approval threshold, and the desktop approval bridge is not enabled.",
          to: (_contractContext && _contractContext.counterparty) || cleanTo,
          amount_noid: formatMicroToNoid(amountMicro),
        };
      }
      // Create approval ticket for the Desktop UI & Telegram with full unmasked counterparty details (C-3).
      const st = await runCli(config.cliPath, ["status", "--vault", shard.vaultPath]);
      const displayMemo =
        _contractContext && _contractContext.userMemo
          ? `${cleanMemo} — ${_contractContext.userMemo}`
          : cleanMemo;
      const ticket = approvalBridge.createApprovalTicket(config.approvalDir, {
        vault_id: st.vault_id || shard.vaultId,
        to: cleanTo,
        amount_micronoid: amountMicro,
        amount_noid: formatMicroToNoid(amountMicro),
        memo: displayMemo,
        threshold_micronoid: String(st.policy?.approval_threshold_micronoid || 0),
        contract_type: _contractContext ? _contractContext.contractType : null,
        counterparty: _contractContext ? _contractContext.counterparty : null,
        lock_blocks: _contractContext ? _contractContext.lockBlocks : null,
        ttlMs: config.approvalTimeoutMs,
      });
      notify({
        type: "approval_required",
        vault_id: st.vault_id || shard.vaultId,
        ticket_id: ticket.id,
        to: cleanTo,
        counterparty: _contractContext ? _contractContext.counterparty : null,
        contract_type: _contractContext ? _contractContext.contractType : null,
        lock_blocks: _contractContext ? _contractContext.lockBlocks : null,
        amount_noid: formatMicroToNoid(amountMicro),
        memo: displayMemo,
      });
      const decision = await approvalBridge.waitForHumanDecision(config.approvalDir, ticket);
      if (!decision.approved) {
        return {
          ok: false,
          status: decision.status === "expired" ? "approval_expired" : "approval_rejected",
          block_code: decision.status === "expired" ? "approval_expired" : "approval_rejected",
          message:
            decision.status === "expired"
              ? "Human approval request timed out (fail-closed)."
              : "Payment was rejected by the human operator.",
          to: (_contractContext && _contractContext.counterparty) || cleanTo,
          amount_noid: formatMicroToNoid(amountMicro),
        };
      }
      humanApproved = true;
    } else if (!dryRes.ok) {
      const cleanDetail = formatCliMessageForLlm(dryRes.message || "Blocked by guardrail", dryRes.block_code);
      notify({
        type: "blocked_attack",
        vault_id: shard.vaultId,
        block_code: dryRes.block_code || "blocked",
        tripwire_triggered: Boolean(dryRes.tripwire_triggered),
        to: (_contractContext && _contractContext.counterparty) || cleanTo,
        amount_noid: formatMicroToNoid(amountMicro),
        detail: cleanDetail,
      });
      return {
        ok: false,
        status: dryRes.status || "blocked",
        block_code: dryRes.block_code || "blocked",
        tripwire_triggered: Boolean(dryRes.tripwire_triggered),
        message: formatCliMessageForLlm(dryRes.message || "Payment rejected by vault guardrail", dryRes.block_code),
        to: (_contractContext && _contractContext.counterparty) || cleanTo,
        amount_noid: formatMicroToNoid(amountMicro),
      };
    }

    // 2. Execute live spend via CLI (passphrase stays strictly in host's 0600 file; refreshes .no1dbackup).
    const liveArgs = [
      "pay",
      "--vault",
      shard.vaultPath,
      "--to",
      cleanTo,
      "--amount-micronoid",
      amountMicro,
      "--memo",
      cleanMemo,
      "--wallet",
      shard.spendingWalletPath,
      "--passphrase-file",
      shard.passphraseFile,
      ...contractFlags,
      ...backupFlagsFor(shard),
      ...rpcFlags(),
    ];
    if (humanApproved) liveArgs.push("--human-approved");

    let liveRes;
    try {
      liveRes = await runCli(config.cliPath, liveArgs);
    } catch (err) {
      throw new Error(formatCliMessageForLlm(err && err.message));
    }
    const out = {
      ok: Boolean(liveRes.ok),
      vault_id: shard.vaultId,
      status: liveRes.status,
      block_code: liveRes.block_code || null,
      tripwire_triggered: Boolean(liveRes.tripwire_triggered),
      txid: liveRes.txid || null,
      to: liveRes.to || cleanTo,
      amount_noid: formatMicroToNoid(liveRes.amount_micronoid || amountMicro),
      fee_noid: formatMicroToNoid(liveRes.fee_micronoid || 0),
      remaining_budget_after_noid: formatMicroToNoid(liveRes.remaining_budget_after_micronoid || 0),
      balance_after_noid: formatMicroToNoid(liveRes.balance_after_micronoid || 0),
      next_reset_height: liveRes.next_reset_height,
      message: formatCliMessageForLlm(liveRes.message || "", liveRes.block_code),
    };
    if (out.ok) {
      notify({
        type: "spend_submitted",
        vault_id: shard.vaultId,
        to: (_contractContext && _contractContext.counterparty) || out.to,
        amount_noid: out.amount_noid,
        remaining_budget_noid: out.remaining_budget_after_noid,
        memo: cleanMemo,
      });
    } else {
      notify({
        type: "blocked_attack",
        vault_id: shard.vaultId,
        block_code: out.block_code || "blocked",
        tripwire_triggered: out.tripwire_triggered,
        to: (_contractContext && _contractContext.counterparty) || out.to,
        amount_noid: out.amount_noid,
        detail: out.message || "Blocked during live execution",
      });
    }
    return out;
  }

  /**
   * Autonomous AI Agent Escrow (`refundable_payment`):
   * Creates an L1 escrow (payer = owner's COLD recovery_key so Master Panic can NEVER burn refunds
   * and refunds sweep directly to cold storage — C-1) AND funds it straight from the agent's
   * L1-capped vault (strictly bounded by L1 cap + host policy allowlist on true payee + Tripwire!).
   */
  async function walletEscrowCreate({ payee, amount_noid, expiry_blocks = 120, memo = "" }) {
    const cleanPayee = validateAddressBasic(payee);
    const amountMicro = parseNoidToMicro(amount_noid);
    if (BigInt(amountMicro) < MIN_ESCROW_AMOUNT_MICRO) {
      throw new Error("Escrow amount too small to cover L1 settlement fee (must exceed 0.0265 NOID)");
    }
    const cleanMemo = validateMemoBasic(memo);
    const blocks = Number(expiry_blocks);
    if (!Number.isInteger(blocks) || blocks < 20 || blocks > 259_200) {
      throw new Error("expiry_blocks must be an integer between 20 and 259200");
    }
    if (!config.rpcFile && (!config.rpcUrls || config.rpcUrls.length === 0)) {
      throw new Error("No Parano1d RPC configured for live escrow creation.");
    }
    const status = await runCli(config.cliPath, ["status", "--vault", config.vaultPath, ...rpcFlags()]);
    if (status.frozen) {
      return {
        ok: false,
        status: "blocked_policy",
        block_code: "blocked_frozen",
        message: "Vault is currently frozen by operator.",
      };
    }
    if (status.closed) {
      throw new Error("Vault is permanently closed.");
    }
    // C-1: Bind refund custody to the human's cold recovery_key (NEVER ephemeral hot spending_key).
    const payerAddr = status.recovery_key;
    if (!payerAddr) throw new Error("vault status missing cold recovery_key");
    const tip = Number(status.current_tip);
    if (!Number.isInteger(tip) || tip < MIN_V2_1_TIP) {
      throw new Error("Cannot create escrow without live synced Parano1d tip height.");
    }
    const expiryHeight = tip + blocks;
    const dir = contractsRoot(status.vault_id);
    enforceContractCountLimit(dir);
    const escrowId = `esc-${crypto.randomBytes(8).toString("hex")}`;
    const escrowPath = path.join(dir, `${escrowId}.escrow.json`);

    const created = await runCli(config.cliPath, [
      "escrow",
      "create",
      "--escrow",
      escrowPath,
      "--escrow-id",
      escrowId,
      "--memo",
      cleanMemo || "agent-escrow",
      "--payer-address",
      payerAddr,
      "--payee-address",
      cleanPayee,
      "--expiry-height",
      String(expiryHeight),
    ]);

    // Fund escrow via walletPay with verified --contract-file context (enforces allowlist on true
    // payee, cold recovery custody, approval anti-phishing, Tripwire, AND auto-bundles into .no1dbackup!).
    let funded;
    try {
      funded = await walletPay(
        {
          to: created.root_address,
          amount_noid: formatMicroToNoid(amountMicro),
          memo: `escrow:${escrowId}`,
        },
        {
          contractFile: escrowPath,
          contractType: "escrow",
          counterparty: cleanPayee,
          lockBlocks: blocks,
          userMemo: cleanMemo,
        }
      );
    } catch (err) {
      // H-3: Only unlink when the error explicitly proves nothing was broadcast.
      if (isProvenPreBroadcastError(err)) {
        try {
          fs.unlinkSync(escrowPath);
        } catch {
          // ignore
        }
      } else {
        markContractFundingUncertain(escrowPath, err);
      }
      throw err;
    }
    if (!funded.ok) {
      if (isProvenPreBroadcastResult(funded)) {
        try {
          fs.unlinkSync(escrowPath);
        } catch {
          // ignore
        }
      } else {
        markContractFundingUncertain(escrowPath, funded.block_code || funded.message || funded.status);
      }
      return funded;
    }
    notify({
      type: "escrow_created",
      vault_id: status.vault_id,
      contract_id: escrowId,
      to: cleanPayee,
      amount_noid: formatMicroToNoid(amountMicro),
    });
    return {
      ok: true,
      escrow_id: escrowId,
      escrow_address: created.root_address,
      payee: cleanPayee,
      refund_custody_address: payerAddr,
      amount_noid: formatMicroToNoid(amountMicro),
      expiry_height: expiryHeight,
      approx_expiry: formatApproxBlocksTime(blocks, PARANO1D_BLOCK_TIME_SEC),
      funding_txid: funded.txid,
      message:
        "L1 escrow created, backed up in .no1dbackup, and funded within vault guardrail. Payee may claim before expiry; expired funds sweep to cold recovery custody.",
    };
  }

  async function walletEscrowRefund({ escrow_id }) {
    const id = safeContractId(escrow_id);
    const status = await runCli(config.cliPath, ["status", "--vault", config.vaultPath, ...rpcFlags()]);
    // C-3: Enforce kill-switch (frozen) on contract refund too!
    if (status.frozen) {
      notify({
        type: "blocked_attack",
        vault_id: status.vault_id,
        block_code: "blocked_frozen",
        detail: `Blocked wallet_escrow_refund(${id}) while vault is frozen.`,
      });
      return {
        ok: false,
        escrow_id: id,
        status: "blocked_policy",
        block_code: "blocked_frozen",
        message: "Vault is currently frozen by operator.",
      };
    }
    const escrowPath = path.join(contractsRoot(status.vault_id), `${id}.escrow.json`);
    if (!fs.existsSync(escrowPath)) {
      throw new Error(`Unknown escrow_id: ${id}`);
    }
    const escStatus = await runCli(config.cliPath, [
      "escrow",
      "status",
      "--escrow",
      escrowPath,
      ...rpcFlags(),
    ]);
    // C-1: Cold-custodied escrows sweep straight to owner's recovery_key (never held by hot agent).
    if (escStatus.payer_address === status.recovery_key) {
      if (!escStatus.can_refund_now) {
        return {
          ok: false,
          escrow_id: id,
          status: escStatus.closed ? "closed" : "locked",
          blocks_until_refund: escStatus.blocks_until_refund,
          balance_noid: formatMicroToNoid(escStatus.balance_micronoid),
          message: escStatus.closed
            ? `Escrow is already closed (${escStatus.status_label}).`
            : `Escrow refund locked for ${escStatus.blocks_until_refund} more blocks.`,
        };
      }
      notify({
        type: "escrow_refund_ready",
        vault_id: status.vault_id,
        contract_id: id,
        recovery_recipient: escStatus.payer_address,
        amount_noid: formatMicroToNoid(escStatus.balance_micronoid),
      });
      return {
        ok: true,
        escrow_id: id,
        status: "cold_recovery_ready",
        cold_recovery_required: true,
        recovery_recipient: escStatus.payer_address,
        balance_noid: formatMicroToNoid(escStatus.balance_micronoid),
        message:
          "Escrow has expired and is ready for cold-key refund sweep directly to owner cold recovery storage. Human owner has been alerted.",
      };
    }
    if (!config.spendingWalletPath || !config.passphraseFile) {
      throw new Error("Host signing key not configured");
    }
    const rep = await runCli(config.cliPath, [
      "escrow",
      "refund",
      "--escrow",
      escrowPath,
      "--vault",
      config.vaultPath,
      "--wallet",
      config.spendingWalletPath,
      "--passphrase-file",
      config.passphraseFile,
      ...backupFlags(),
      ...rpcFlags(),
    ]);
    return {
      ok: Boolean(rep.ok),
      escrow_id: id,
      status: rep.status,
      txid: rep.txid || null,
      refunded_noid: formatMicroToNoid(rep.amount_micronoid || 0),
      fee_noid: formatMicroToNoid(rep.fee_micronoid || 0),
      message: sanitizeForLlm(rep.message || ""),
    };
  }

  /**
   * Autonomous Consensus Subscription (`recurring_payment`):
   * Provider can pull ONLY exact `payment_noid` once per `period_blocks` (zero overcharge risk).
   * Payer cancel custody is bound to owner's COLD recovery_key (C-1) and funded within vault guardrail!
   */
  async function walletSubscribe({ provider, payment_noid, period_blocks = 2880, periods = 4, label = "AI Subscription" }) {
    const cleanProv = validateAddressBasic(provider);
    const payMicro = BigInt(parseNoidToMicro(payment_noid));
    const pBlocks = Number(period_blocks);
    const pCount = Number(periods);
    if (!Number.isInteger(pBlocks) || pBlocks < 18 || pBlocks > 259_200) {
      throw new Error("period_blocks must be an integer between 18 and 259200");
    }
    if (!Number.isInteger(pCount) || pCount < 1 || pCount > 52) {
      throw new Error("periods must be an integer between 1 and 52");
    }
    // Total prefund = payment * periods + (periods + 1) * max_fee (26,500 μNOID) so final close reserve is guaranteed.
    const totalMicro = payMicro * BigInt(pCount) + BigInt(pCount + 1) * 26_500n;
    if (totalMicro > MAX_U64) {
      throw new Error("Subscription total prefund exceeds Parano1d u64 limit.");
    }
    if (!config.rpcFile && (!config.rpcUrls || config.rpcUrls.length === 0)) {
      throw new Error("No Parano1d RPC configured for live subscription creation.");
    }
    const cleanLabel = validateMemoBasic(label) || "AI Subscription";
    const status = await runCli(config.cliPath, ["status", "--vault", config.vaultPath, ...rpcFlags()]);
    if (status.frozen) {
      return {
        ok: false,
        status: "blocked_policy",
        block_code: "blocked_frozen",
        message: "Vault is currently frozen by operator.",
      };
    }
    if (status.closed) {
      throw new Error("Vault is permanently closed.");
    }
    // C-1: Bind cancel/recovery custody to owner's cold recovery_key.
    const payerAddr = status.recovery_key;
    if (!payerAddr) throw new Error("vault status missing cold recovery_key");
    const tip = Number(status.current_tip);
    if (!Number.isInteger(tip) || tip < MIN_V2_1_TIP) {
      throw new Error("Cannot create subscription without live synced Parano1d tip height.");
    }
    const firstDue = tip + 20;
    const recoverAt = firstDue + pBlocks * pCount + 18;
    if (!Number.isSafeInteger(recoverAt)) {
      throw new Error("Subscription schedule exceeds safe height bounds.");
    }
    const dir = contractsRoot(status.vault_id);
    enforceContractCountLimit(dir);
    const subId = `sub-${crypto.randomBytes(8).toString("hex")}`;
    const subPath = path.join(dir, `${subId}.sub.json`);

    const created = await runCli(config.cliPath, [
      "sub",
      "create",
      "--sub",
      subPath,
      "--sub-id",
      subId,
      "--label",
      cleanLabel,
      "--payer-address",
      payerAddr,
      "--provider-address",
      cleanProv,
      "--first-due-height",
      String(firstDue),
      "--period-blocks",
      String(pBlocks),
      "--payment-micronoid",
      payMicro.toString(),
      "--recover-at",
      String(recoverAt),
    ]);

    let funded;
    try {
      funded = await walletPay(
        {
          to: created.root_address,
          amount_noid: formatMicroToNoid(totalMicro),
          memo: `sub:${subId}`,
        },
        {
          contractFile: subPath,
          contractType: "subscription",
          counterparty: cleanProv,
          lockBlocks: recoverAt - tip,
          userMemo: cleanLabel,
        }
      );
    } catch (err) {
      // H-3: Only unlink when the error explicitly proves nothing was broadcast.
      if (isProvenPreBroadcastError(err)) {
        try {
          fs.unlinkSync(subPath);
        } catch {
          // ignore
        }
      } else {
        markContractFundingUncertain(subPath, err);
      }
      throw err;
    }
    if (!funded.ok) {
      if (isProvenPreBroadcastResult(funded)) {
        try {
          fs.unlinkSync(subPath);
        } catch {
          // ignore
        }
      } else {
        markContractFundingUncertain(subPath, funded.block_code || funded.message || funded.status);
      }
      return funded;
    }
    notify({
      type: "subscription_created",
      vault_id: status.vault_id,
      contract_id: subId,
      to: cleanProv,
      payment_noid: formatMicroToNoid(payMicro),
    });
    return {
      ok: true,
      sub_id: subId,
      contract_address: created.root_address,
      provider: cleanProv,
      cancel_custody_address: payerAddr,
      payment_noid: formatMicroToNoid(payMicro),
      period_blocks: pBlocks,
      periods: pCount,
      total_prefunded_noid: formatMicroToNoid(totalMicro),
      recover_at: recoverAt,
      funding_txid: funded.txid,
      message:
        "Consensus subscription active and backed up in .no1dbackup. Provider can pull only the exact fixed rate per period; unused remainder sweeps to cold recovery custody at recover_at.",
    };
  }

  async function walletSubscriptionCancel({ sub_id }) {
    const id = safeContractId(sub_id);
    const status = await runCli(config.cliPath, ["status", "--vault", config.vaultPath, ...rpcFlags()]);
    // C-3: Enforce kill-switch (frozen) on subscription cancel too!
    if (status.frozen) {
      notify({
        type: "blocked_attack",
        vault_id: status.vault_id,
        block_code: "blocked_frozen",
        detail: `Blocked wallet_subscription_cancel(${id}) while vault is frozen.`,
      });
      return {
        ok: false,
        sub_id: id,
        status: "blocked_policy",
        block_code: "blocked_frozen",
        message: "Vault is currently frozen by operator.",
      };
    }
    const subPath = path.join(contractsRoot(status.vault_id), `${id}.sub.json`);
    if (!fs.existsSync(subPath)) {
      throw new Error(`Unknown sub_id: ${id}`);
    }
    const subStatus = await runCli(config.cliPath, [
      "sub",
      "status",
      "--sub",
      subPath,
      ...rpcFlags(),
    ]);
    // C-1: Cold-custodied subscriptions sweep directly to owner's cold recovery_key.
    if (subStatus.payer_address === status.recovery_key) {
      if (!subStatus.can_cancel_now) {
        return {
          ok: false,
          sub_id: id,
          status: subStatus.closed ? "closed" : "locked",
          blocks_until_cancel: subStatus.blocks_until_cancel,
          balance_noid: formatMicroToNoid(subStatus.balance_micronoid),
          message: subStatus.closed
            ? "Subscription is already closed."
            : `Subscription recovery locked for ${subStatus.blocks_until_cancel} more blocks.`,
        };
      }
      notify({
        type: "sub_cancel_ready",
        vault_id: status.vault_id,
        contract_id: id,
        recovery_recipient: subStatus.payer_address,
        amount_noid: formatMicroToNoid(subStatus.balance_micronoid),
      });
      return {
        ok: true,
        sub_id: id,
        status: "cold_recovery_ready",
        cold_recovery_required: true,
        recovery_recipient: subStatus.payer_address,
        balance_noid: formatMicroToNoid(subStatus.balance_micronoid),
        message:
          "Subscription matured and is ready for cold-key cancel sweep directly to owner cold recovery storage. Human owner has been alerted.",
      };
    }
    if (!config.spendingWalletPath || !config.passphraseFile) {
      throw new Error("Host signing key not configured");
    }
    const rep = await runCli(config.cliPath, [
      "sub",
      "cancel",
      "--sub",
      subPath,
      "--vault",
      config.vaultPath,
      "--wallet",
      config.spendingWalletPath,
      "--passphrase-file",
      config.passphraseFile,
      ...backupFlags(),
      ...rpcFlags(),
    ]);
    return {
      ok: Boolean(rep.ok),
      sub_id: id,
      status: rep.status,
      txid: rep.txid || null,
      swept_noid: formatMicroToNoid(rep.amount_micronoid || 0),
      fee_noid: formatMicroToNoid(rep.fee_micronoid || 0),
      message: sanitizeForLlm(rep.message || ""),
    };
  }

  async function walletContracts() {
    const dir = contractsRoot();
    const escrows = [];
    const subscriptions = [];
    for (const name of fs.readdirSync(dir)) {
      const fp = path.join(dir, name);
      if (name.endsWith(".escrow.json")) {
        const base = name.slice(0, -".escrow.json".length);
        const uncertain = readUncertainContractMeta(fp);
        try {
          safeContractId(base);
          const st = await runCli(config.cliPath, ["escrow", "status", "--escrow", fp, ...rpcFlags()]);
          const balMicro = BigInt(st && st.balance_micronoid != null ? st.balance_micronoid : 0);
          if (uncertain && (balMicro > 0n || st.closed === true)) {
            clearContractFundingUncertain(fp, { closed: Boolean(st.closed) });
          }
          const stillUncertain = uncertain && balMicro === 0n && !st.closed;
          escrows.push({
            escrow_id: st.escrow_id,
            memo: st.memo,
            payee: st.payee_address,
            balance_noid: formatMicroToNoid(st.balance_micronoid),
            expiry_height: st.expiry_height,
            blocks_until_refund: st.blocks_until_refund,
            can_refund_now: st.can_refund_now,
            status: stillUncertain ? "funding_uncertain" : st.status_label,
            closed: st.closed,
            ...(stillUncertain
              ? {
                  funding_uncertain: true,
                  funding_error: uncertain.funding_error,
                  funding_attempted_at: uncertain.funding_attempted_at,
                }
              : {}),
          });
        } catch {
          if (uncertain) {
            escrows.push({
              escrow_id: uncertain.escrow_id || base,
              status: "funding_uncertain",
              closed: uncertain.closed,
              funding_uncertain: true,
              funding_error: uncertain.funding_error,
              funding_attempted_at: uncertain.funding_attempted_at,
            });
          }
        }
      } else if (name.endsWith(".sub.json")) {
        const base = name.slice(0, -".sub.json".length);
        const uncertain = readUncertainContractMeta(fp);
        try {
          safeContractId(base);
          const st = await runCli(config.cliPath, ["sub", "status", "--sub", fp, ...rpcFlags()]);
          const balMicro = BigInt(st && st.balance_micronoid != null ? st.balance_micronoid : 0);
          if (uncertain && (balMicro > 0n || st.closed === true)) {
            clearContractFundingUncertain(fp, { closed: Boolean(st.closed) });
          }
          const stillUncertain = uncertain && balMicro === 0n && !st.closed;
          subscriptions.push({
            sub_id: st.sub_id,
            label: st.label,
            provider: st.provider_address,
            payment_noid: formatMicroToNoid(st.payment_micronoid),
            period_blocks: st.period_blocks,
            claims_paid: st.claims_paid,
            balance_noid: formatMicroToNoid(st.balance_micronoid),
            recover_at: st.recover_at,
            can_cancel_now: st.can_cancel_now,
            closed: st.closed,
            ...(stillUncertain
              ? {
                  funding_uncertain: true,
                  funding_error: uncertain.funding_error,
                  funding_attempted_at: uncertain.funding_attempted_at,
                }
              : {}),
          });
        } catch {
          if (uncertain) {
            subscriptions.push({
              sub_id: uncertain.sub_id || base,
              status: "funding_uncertain",
              closed: uncertain.closed,
              funding_uncertain: true,
              funding_error: uncertain.funding_error,
              funding_attempted_at: uncertain.funding_attempted_at,
            });
          }
        }
      }
    }
    return { escrows, subscriptions };
  }

  async function walletReceipts({ limit = 20 } = {}) {
    const n = Math.max(1, Math.min(Number.isInteger(limit) ? limit : 20, 100));
    const raw = await runCli(config.cliPath, [
      "receipts",
      "--vault",
      config.vaultPath,
      "--limit",
      String(n),
    ]);
    return {
      vault_id: raw.vault_id,
      receipts: (raw.receipts || []).map((r) => ({
        seq: r.seq,
        kind: r.kind,
        txid: r.txid,
        to: r.to,
        amount_noid: formatMicroToNoid(r.amount_micronoid),
        fee_noid: formatMicroToNoid(r.fee_micronoid),
        memo: r.memo,
        inclusion_height: r.inclusion_height,
        block_hash: r.block_hash,
        opening_sha256: r.opening_sha256,
        finalized_at_unix: r.finalized_at_unix,
      })),
      recent_blocks: (raw.audit_events || [])
        .filter((e) => String(e.outcome || "").startsWith("blocked") || e.outcome === "approval_required")
        .slice(-10)
        .map((e) => ({
          timestamp_unix: e.timestamp_unix,
          outcome: e.outcome,
          to: e.to || null,
          amount_noid: e.amount_micronoid != null ? formatMicroToNoid(e.amount_micronoid) : null,
          detail: sanitizeForLlm(e.detail),
        })),
    };
  }

  async function doctor() {
    const bal = await walletBalance();
    return {
      ok: true,
      vault_id: bal.vault_id,
      balance_noid: bal.balance_noid,
      remaining_budget_noid: bal.remaining_budget_noid,
      frozen: bal.frozen,
      busy: bal.busy,
      rpc_mode: (config.rpcUrls || []).length === 2 ? "dual_https_remote" : (config.rpcUrls || []).length === 1 ? "local_loopback" : "offline",
    };
  }

  /**
   * A2A Earn (C-2 + M-2 Hardened):
   * - Syncs live RPC state when available so `vault_deposit_address` is NEVER a stale spent opening!
   * - Refuses closed vaults and warns when a rotation (`busy`) is in flight.
   * - Binds A2A escrow/subscription payee custody to COLD `recovery_key` (NEVER ephemeral hot
   *   `spending_key` wiped by Master Panic) so earned NOID can never be burned!
   */
  async function walletReceiveAddress({ amount_noid = null, memo = "", escrow_blocks = null } = {}) {
    const hasRpc = Boolean(config.rpcFile || (config.rpcUrls && config.rpcUrls.length > 0));
    const status = await runCli(
      config.cliPath,
      hasRpc ? ["status", "--vault", config.vaultPath, ...rpcFlags()] : ["status", "--vault", config.vaultPath]
    );
    if (status.closed) {
      throw new Error("Vault is permanently closed; cannot generate receive address.");
    }
    const depositAddr = status.current_root_address;
    // C-2: Direct A2A escrow/subscription earnings to cold recovery_key (survives Master Panic!).
    const payeeAddr = status.recovery_key;
    let invoice_uri = null;
    if (amount_noid !== null && amount_noid !== undefined && String(amount_noid).trim() !== "") {
      invoice_uri = buildNo1dPayInvoice({
        to: escrow_blocks ? payeeAddr : depositAddr,
        amount_noid,
        memo,
        escrow_blocks,
      });
    }
    return {
      ok: true,
      vault_id: status.vault_id,
      vault_deposit_address: depositAddr,
      agent_payee_address: payeeAddr,
      busy: Boolean(status.busy),
      busy_warning: status.busy
        ? "Vault UTXO is currently confirming 18-block finality; wait for finality before sharing vault_deposit_address."
        : null,
      invoice_uri,
      note: "Direct payments go to vault_deposit_address (L1-guarded); A2A escrow/subscription earnings settle directly to cold recovery_key (immune to Master Panic).",
    };
  }

  /**
   * A2A Earn: Claim L1 `refundable_payment` escrow earnings.
   * C-2: Cold-custodied escrows (`payee_address === recovery_key`) alert the owner for 1-click cold claim
   * so earnings are never burned by Master Panic; explicit hot-payee escrows still claim autonomously.
   */
  async function walletEscrowClaim({ escrow_id }) {
    const id = safeContractId(escrow_id);
    const status = await runCli(config.cliPath, ["status", "--vault", config.vaultPath, ...rpcFlags()]);
    if (status.frozen) {
      notify({
        type: "blocked_attack",
        vault_id: status.vault_id,
        block_code: "blocked_frozen",
        detail: `Blocked wallet_escrow_claim(${id}) while vault is frozen.`,
      });
      return {
        ok: false,
        escrow_id: id,
        status: "blocked_policy",
        block_code: "blocked_frozen",
        message: "Vault is currently frozen by operator.",
      };
    }
    const escrowPath = path.join(contractsRoot(status.vault_id), `${id}.escrow.json`);
    if (!fs.existsSync(escrowPath)) {
      throw new Error(`Unknown escrow_id: ${id}`);
    }
    const escStatus = await runCli(config.cliPath, [
      "escrow",
      "status",
      "--escrow",
      escrowPath,
      ...rpcFlags(),
    ]);
    if (escStatus.payee_address === status.recovery_key) {
      notify({
        type: "earnings_ready",
        vault_id: status.vault_id,
        contract_type: "escrow",
        contract_id: id,
        amount_noid: formatMicroToNoid(escStatus.balance_micronoid),
        recovery_recipient: escStatus.payee_address,
      });
      return {
        ok: true,
        escrow_id: id,
        status: "cold_claim_ready",
        cold_recovery_required: true,
        recovery_recipient: escStatus.payee_address,
        balance_noid: formatMicroToNoid(escStatus.balance_micronoid),
        message:
          "Escrow earnings are protected under cold recovery custody (immune to Master Panic). Human owner alerted to claim directly to cold storage.",
      };
    }
    if (escStatus.payee_address !== status.spending_key) {
      throw new Error("Escrow payee_address does not match this agent's custody keys");
    }
    if (!config.spendingWalletPath || !config.passphraseFile) {
      throw new Error("Host signing key not configured");
    }
    const rep = await runCli(config.cliPath, [
      "escrow",
      "claim",
      "--escrow",
      escrowPath,
      "--vault",
      config.vaultPath,
      "--wallet",
      config.spendingWalletPath,
      "--passphrase-file",
      config.passphraseFile,
      ...backupFlags(),
      ...rpcFlags(),
    ]);
    return {
      ok: Boolean(rep.ok),
      escrow_id: id,
      status: rep.status,
      txid: rep.txid || null,
      claimed_noid: formatMicroToNoid(rep.amount_micronoid || 0),
      fee_noid: formatMicroToNoid(rep.fee_micronoid || 0),
      message: sanitizeForLlm(rep.message || ""),
    };
  }

  /**
   * A2A Earn: Collect ONE exact fixed cycle payout from an L1 `recurring_payment` subscription.
   */
  async function walletSubscriptionPull({ sub_id }) {
    const id = safeContractId(sub_id);
    const status = await runCli(config.cliPath, ["status", "--vault", config.vaultPath, ...rpcFlags()]);
    if (status.frozen) {
      notify({
        type: "blocked_attack",
        vault_id: status.vault_id,
        block_code: "blocked_frozen",
        detail: `Blocked wallet_subscription_pull(${id}) while vault is frozen.`,
      });
      return {
        ok: false,
        sub_id: id,
        status: "blocked_policy",
        block_code: "blocked_frozen",
        message: "Vault is currently frozen by operator.",
      };
    }
    const subPath = path.join(contractsRoot(status.vault_id), `${id}.sub.json`);
    if (!fs.existsSync(subPath)) {
      throw new Error(`Unknown sub_id: ${id}`);
    }
    const subStatus = await runCli(config.cliPath, [
      "sub",
      "status",
      "--sub",
      subPath,
      ...rpcFlags(),
    ]);
    if (subStatus.provider_address === status.recovery_key) {
      notify({
        type: "earnings_ready",
        vault_id: status.vault_id,
        contract_type: "subscription",
        contract_id: id,
        amount_noid: formatMicroToNoid(subStatus.payment_micronoid),
        recovery_recipient: subStatus.provider_address,
      });
      return {
        ok: true,
        sub_id: id,
        status: "cold_claim_ready",
        cold_recovery_required: true,
        recovery_recipient: subStatus.provider_address,
        payment_noid: formatMicroToNoid(subStatus.payment_micronoid),
        message:
          "Subscription earnings are protected under cold recovery custody (immune to Master Panic). Human owner alerted to pull cycle payout directly to cold storage.",
      };
    }
    if (subStatus.provider_address !== status.spending_key) {
      throw new Error("Subscription provider_address does not match this agent's custody keys");
    }
    if (!config.spendingWalletPath || !config.passphraseFile) {
      throw new Error("Host signing key not configured");
    }
    const rep = await runCli(config.cliPath, [
      "sub",
      "pull",
      "--sub",
      subPath,
      "--vault",
      config.vaultPath,
      "--wallet",
      config.spendingWalletPath,
      "--passphrase-file",
      config.passphraseFile,
      ...backupFlags(),
      ...rpcFlags(),
    ]);
    return {
      ok: Boolean(rep.ok),
      sub_id: id,
      status: rep.status,
      txid: rep.txid || null,
      pulled_noid: formatMicroToNoid(rep.amount_micronoid || 0),
      fee_noid: formatMicroToNoid(rep.fee_micronoid || 0),
      message: sanitizeForLlm(rep.message || ""),
    };
  }

  /**
   * Parano1d Native x402 Invoice Settlement (`no1dpay:` URI or structured invoice object).
   * M-1: Supports optional `max_total_noid` cap to prevent 52x subscription amplification!
   */
  async function walletPayInvoice({ invoice, max_total_noid = null }) {
    const plan = parseNo1dPayInvoice(invoice);
    if (max_total_noid !== null && max_total_noid !== undefined && String(max_total_noid).trim() !== "") {
      const capMicro = BigInt(parseNoidToMicro(max_total_noid));
      if (BigInt(plan.total_micronoid) > capMicro) {
        return {
          ok: false,
          status: "blocked_policy",
          block_code: "blocked_invoice_total_cap",
          invoice_mode: plan.mode,
          total_required_noid: formatMicroToNoid(plan.total_micronoid),
          max_total_noid: formatMicroToNoid(capMicro),
          message: `Invoice total (${formatMicroToNoid(plan.total_micronoid)} NOID) exceeds caller max_total_noid (${formatMicroToNoid(capMicro)} NOID).`,
        };
      }
    }
    if (plan.mode === "escrow") {
      const res = await walletEscrowCreate({
        payee: plan.to,
        amount_noid: plan.amount_noid,
        expiry_blocks: plan.escrow_blocks,
        memo: plan.memo,
      });
      return { ...res, invoice_mode: "escrow" };
    }
    if (plan.mode === "subscribe") {
      const res = await walletSubscribe({
        provider: plan.to,
        payment_noid: plan.amount_noid,
        period_blocks: plan.period_blocks,
        periods: plan.periods,
        label: plan.memo,
      });
      return { ...res, invoice_mode: "subscribe" };
    }
    const res = await walletPay({
      to: plan.to,
      amount_noid: plan.amount_noid,
      memo: plan.memo,
    });
    return { ...res, invoice_mode: "pay" };
  }

  return {
    walletBalance,
    walletPay,
    walletPayInvoice,
    walletReceiveAddress,
    walletReceipts,
    walletEscrowCreate,
    walletEscrowClaim,
    walletEscrowRefund,
    walletSubscribe,
    walletSubscriptionPull,
    walletSubscriptionCancel,
    walletContracts,
    doctor,
  };
}

module.exports = {
  PARANO1D_BLOCK_TIME_SEC,
  sanitizeForLlm,
  validateAddressBasic,
  validateMemoBasic,
  loadHostConfig,
  createHostDaemon,
};
