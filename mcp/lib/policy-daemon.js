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

const { execFile } = require("child_process");
const fs = require("fs");
const path = require("path");

const { parseNoidToMicro, formatMicroToNoid, formatApproxBlocksTime } = require("./amount");
const { validateRpcEndpoints } = require("./remote");
const { createApprovalTicket, waitForHumanDecision } = require("./approval-bridge");

const PARANO1D_BLOCK_TIME_SEC = 30;
const MAX_CLI_STDOUT_BYTES = 4 * 1024 * 1024;
const DEFAULT_CLI_TIMEOUT_MS = 60_000;
const MAX_MEMO_LEN = 128;

function sanitizeForLlm(msg) {
  let s = String(msg || "Operation failed");
  // Redact URLs and filesystem paths (including macOS/Windows paths containing spaces).
  s = s.replace(/https?:\/\/[^\s"'<>]+/gi, "<redacted-rpc>");
  s = s.replace(
    /(?:\/(?:Users|home|tmp|var|private|opt|Volumes|etc)\/[^\n\r"'<>:;]+|[A-Za-z]:\\[^\n\r"'<>:;]+)/g,
    "<redacted-path>"
  );
  s = s.replace(/[\x00-\x1f\x7f]/g, " ").trim();
  return s.slice(0, 320);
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

function validateMemoBasic(raw) {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") throw new Error("memo must be a string");
  if (Buffer.byteLength(raw, "utf8") > MAX_MEMO_LEN) {
    throw new Error(`memo must be at most ${MAX_MEMO_LEN} bytes`);
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new Error("memo must not contain control characters or newlines");
  }
  return raw;
}

function loadHostConfig(configPath) {
  // H10: Open with O_NOFOLLOW + fstatSync (0600, regular file, nlink === 1, owner UID) to eliminate TOCTOU.
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(configPath, flags);
  let rawText;
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error("host config must be a regular file");
    if (st.size > 256 * 1024) throw new Error("host config exceeds 256 KiB limit");
    if (process.platform !== "win32") {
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
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    rawText = buf.slice(0, off).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
  const cfg = JSON.parse(rawText);
  if (!cfg || typeof cfg !== "object") throw new Error("host config must be a JSON object");
  if (!cfg.cliPath || typeof cfg.cliPath !== "string") {
    throw new Error("host config missing cliPath");
  }
  if (!cfg.vaultPath || typeof cfg.vaultPath !== "string") {
    throw new Error("host config missing vaultPath");
  }
  const rpcs = Array.isArray(cfg.rpcUrls) ? cfg.rpcUrls : [];
  if (rpcs.length > 0) {
    const rpcErr = validateRpcEndpoints(rpcs);
    if (rpcErr) throw new Error(`invalid rpcUrls: ${rpcErr}`);
  }
  return {
    cliPath: path.resolve(cfg.cliPath),
    vaultPath: path.resolve(cfg.vaultPath),
    shardPaths: Array.isArray(cfg.shardPaths) ? cfg.shardPaths.map((p) => path.resolve(p)) : [],
    spendingWalletPath: cfg.spendingWalletPath ? path.resolve(cfg.spendingWalletPath) : null,
    passphraseFile: cfg.passphraseFile ? path.resolve(cfg.passphraseFile) : null,
    rpcUrls: rpcs,
    rpcFile: cfg.rpcFile ? path.resolve(cfg.rpcFile) : null,
    backupPath: cfg.backupPath ? path.resolve(cfg.backupPath) : null,
    backupPassphraseFile: cfg.backupPassphraseFile ? path.resolve(cfg.backupPassphraseFile) : null,
    approvalDir: cfg.approvalDir ? path.resolve(cfg.approvalDir) : null,
    approvalTimeoutMs:
      typeof cfg.approvalTimeoutMs === "number" && cfg.approvalTimeoutMs >= 5000
        ? Math.min(cfg.approvalTimeoutMs, 600_000)
        : 120_000,
  };
}

function defaultRunCli(cliPath, args, { timeoutMs = DEFAULT_CLI_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    const minimalEnv = {
      PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
      HOME: process.env.HOME || "",
      TMPDIR: process.env.TMPDIR || "/tmp",
    };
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
  const runCli = deps.runCli || defaultRunCli;
  const approvalBridge = deps.approvalBridge || { createApprovalTicket, waitForHumanDecision };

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

  function backupFlags() {
    if (config.backupPath && config.backupPassphraseFile) {
      return ["--backup-out", config.backupPath, "--backup-passphrase-file", config.backupPassphraseFile];
    }
    return [];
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

  async function walletPay({ to, amount_noid, memo = "" }) {
    const cleanTo = validateAddressBasic(to);
    const amountMicro = parseNoidToMicro(amount_noid);
    const cleanMemo = validateMemoBasic(memo);

    if (!config.rpcFile && (!config.rpcUrls || config.rpcUrls.length === 0)) {
      throw new Error("No Parano1d RPC configured for live payments.");
    }
    if (!config.spendingWalletPath || !config.passphraseFile) {
      throw new Error("Host spending signer is not configured on this machine.");
    }

    // 1. Run dry-run first to evaluate Layer-2 policy (freeze/allowlist/approval threshold) and L1 caps
    //    WITHOUT touching the spending wallet or passphrase!
    const dryArgs = [
      "pay",
      "--vault",
      config.vaultPath,
      "--to",
      cleanTo,
      "--amount-micronoid",
      amountMicro,
      "--memo",
      cleanMemo,
      "--dry-run",
      "--enforce-tripwire",
      ...rpcFlags(),
    ];
    const dryRes = await runCli(config.cliPath, dryArgs);

    let humanApproved = false;
    if (!dryRes.ok && dryRes.status === "approval_required") {
      if (!config.approvalDir) {
        return {
          ok: false,
          status: "approval_required",
          block_code: "approval_required",
          message:
            "Payment exceeds the host human-approval threshold, and the desktop approval bridge is not enabled.",
          to: cleanTo,
          amount_noid: formatMicroToNoid(amountMicro),
        };
      }
      // Create approval ticket for the Desktop UI and wait for the human's click.
      const st = await runCli(config.cliPath, ["status", "--vault", config.vaultPath]);
      const ticket = approvalBridge.createApprovalTicket(config.approvalDir, {
        vault_id: st.vault_id || "agent-vault",
        to: cleanTo,
        amount_micronoid: amountMicro,
        amount_noid: formatMicroToNoid(amountMicro),
        memo: cleanMemo,
        threshold_micronoid: String(st.policy?.approval_threshold_micronoid || 0),
        ttlMs: config.approvalTimeoutMs,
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
          to: cleanTo,
          amount_noid: formatMicroToNoid(amountMicro),
        };
      }
      humanApproved = true;
    } else if (!dryRes.ok) {
      return {
        ok: false,
        status: dryRes.status || "blocked",
        block_code: dryRes.block_code || "blocked",
        message: sanitizeForLlm(dryRes.message || "Payment rejected by vault guardrail"),
        to: cleanTo,
        amount_noid: formatMicroToNoid(amountMicro),
      };
    }

    // 2. Execute live spend via CLI (passphrase stays strictly in host's 0600 file; refreshes .no1dbackup).
    const liveArgs = [
      "pay",
      "--vault",
      config.vaultPath,
      "--to",
      cleanTo,
      "--amount-micronoid",
      amountMicro,
      "--memo",
      cleanMemo,
      "--wallet",
      config.spendingWalletPath,
      "--passphrase-file",
      config.passphraseFile,
      ...backupFlags(),
      ...rpcFlags(),
    ];
    if (humanApproved) liveArgs.push("--human-approved");

    const liveRes = await runCli(config.cliPath, liveArgs);
    return {
      ok: Boolean(liveRes.ok),
      status: liveRes.status,
      block_code: liveRes.block_code || null,
      txid: liveRes.txid || null,
      to: liveRes.to || cleanTo,
      amount_noid: formatMicroToNoid(liveRes.amount_micronoid || amountMicro),
      fee_noid: formatMicroToNoid(liveRes.fee_micronoid || 0),
      remaining_budget_after_noid: formatMicroToNoid(liveRes.remaining_budget_after_micronoid || 0),
      balance_after_noid: formatMicroToNoid(liveRes.balance_after_micronoid || 0),
      next_reset_height: liveRes.next_reset_height,
      message: sanitizeForLlm(liveRes.message || ""),
    };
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

  return {
    walletBalance,
    walletPay,
    walletReceipts,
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
