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
const { validateRpcEndpoints } = require("./remote");
const { createApprovalTicket, waitForHumanDecision } = require("./approval-bridge");
const { createAlertClient } = require("./alerts");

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
    contractsDir: cfg.contractsDir ? path.resolve(cfg.contractsDir) : path.join(path.dirname(path.resolve(cfg.vaultPath)), "..", "contracts"),
    alertsConfigPath: cfg.alertsConfigPath ? path.resolve(cfg.alertsConfigPath) : null,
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
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") {
      const st = fs.lstatSync(dir);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error("Refusing symlink or non-directory contracts path");
      }
      if (typeof process.getuid === "function" && st.uid === process.getuid() && (st.mode & 0o077) !== 0) {
        fs.chmodSync(dir, 0o700);
      }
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
    const count = fs
      .readdirSync(dir)
      .filter((n) => n.endsWith(".escrow.json") || n.endsWith(".sub.json")).length;
    if (count >= MAX_CONTRACTS_PER_VAULT) {
      throw new Error(
        `Contract limit reached for this vault (max ${MAX_CONTRACTS_PER_VAULT} active contracts).`
      );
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

  async function walletPay({ to, amount_noid, memo = "" }, _contractContext = null) {
    const cleanTo = validateAddressBasic(to);
    const amountMicro = parseNoidToMicro(amount_noid);
    const cleanMemo = validateMemoBasic(memo);

    if (!config.rpcFile && (!config.rpcUrls || config.rpcUrls.length === 0)) {
      throw new Error("No Parano1d RPC configured for live payments.");
    }
    if (!config.spendingWalletPath || !config.passphraseFile) {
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
      config.vaultPath,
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
          to: (_contractContext && _contractContext.counterparty) || cleanTo,
          amount_noid: formatMicroToNoid(amountMicro),
        };
      }
      // Create approval ticket for the Desktop UI & Telegram with full unmasked counterparty details (C-3).
      const st = await runCli(config.cliPath, ["status", "--vault", config.vaultPath]);
      const displayMemo =
        _contractContext && _contractContext.userMemo
          ? `${cleanMemo} — ${_contractContext.userMemo}`
          : cleanMemo;
      const ticket = approvalBridge.createApprovalTicket(config.approvalDir, {
        vault_id: st.vault_id || "agent-vault",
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
        vault_id: st.vault_id,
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
      notify({
        type: "blocked_attack",
        vault_id: resolveVaultIdSync(),
        block_code: dryRes.block_code || "blocked",
        tripwire_triggered: Boolean(dryRes.tripwire_triggered),
        to: (_contractContext && _contractContext.counterparty) || cleanTo,
        amount_noid: formatMicroToNoid(amountMicro),
        detail: sanitizeForLlm(dryRes.message || "Blocked by guardrail"),
      });
      return {
        ok: false,
        status: dryRes.status || "blocked",
        block_code: dryRes.block_code || "blocked",
        tripwire_triggered: Boolean(dryRes.tripwire_triggered),
        message: sanitizeForLlm(dryRes.message || "Payment rejected by vault guardrail"),
        to: (_contractContext && _contractContext.counterparty) || cleanTo,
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
      ...contractFlags,
      ...backupFlags(),
      ...rpcFlags(),
    ];
    if (humanApproved) liveArgs.push("--human-approved");

    const liveRes = await runCli(config.cliPath, liveArgs);
    const out = {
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
    if (out.ok) {
      notify({
        type: "spend_submitted",
        vault_id: resolveVaultIdSync(),
        to: (_contractContext && _contractContext.counterparty) || out.to,
        amount_noid: out.amount_noid,
        remaining_budget_noid: out.remaining_budget_after_noid,
        memo: cleanMemo,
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
      try {
        fs.unlinkSync(escrowPath);
      } catch {
        // ignore
      }
      throw err;
    }
    if (!funded.ok) {
      try {
        fs.unlinkSync(escrowPath);
      } catch {
        // ignore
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
      "--wallet",
      config.spendingWalletPath,
      "--passphrase-file",
      config.passphraseFile,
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
      try {
        fs.unlinkSync(subPath);
      } catch {
        // ignore
      }
      throw err;
    }
    if (!funded.ok) {
      try {
        fs.unlinkSync(subPath);
      } catch {
        // ignore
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
      "--wallet",
      config.spendingWalletPath,
      "--passphrase-file",
      config.passphraseFile,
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
        try {
          safeContractId(base);
          const st = await runCli(config.cliPath, ["escrow", "status", "--escrow", fp, ...rpcFlags()]);
          escrows.push({
            escrow_id: st.escrow_id,
            memo: st.memo,
            payee: st.payee_address,
            balance_noid: formatMicroToNoid(st.balance_micronoid),
            expiry_height: st.expiry_height,
            blocks_until_refund: st.blocks_until_refund,
            can_refund_now: st.can_refund_now,
            status: st.status_label,
            closed: st.closed,
          });
        } catch {
          // skip unreadable
        }
      } else if (name.endsWith(".sub.json")) {
        const base = name.slice(0, -".sub.json".length);
        try {
          safeContractId(base);
          const st = await runCli(config.cliPath, ["sub", "status", "--sub", fp, ...rpcFlags()]);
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
          });
        } catch {
          // skip unreadable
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

  return {
    walletBalance,
    walletPay,
    walletReceipts,
    walletEscrowCreate,
    walletEscrowRefund,
    walletSubscribe,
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
