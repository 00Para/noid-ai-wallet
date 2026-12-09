"use strict";
/**
 * Desktop Host Bridge — manages the private 0700 data directory, spawns `noid-vault-cli`
 * safely (`execFile`, `shell: false`, passphrases via stdin or 0600 file — NEVER argv),
 * enforces strict hot/cold passphrase separation (C2), passes RPC endpoints via 0600 file (H1),
 * refreshes `.no1dbackup` on sync/pay (C4), and wires Windows ACL hardening (`winacl.js`, H10).
 */

const { execFile } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const {
  parseNoidToMicro,
  parseNoidToMicroAllowZero,
  formatMicroToNoid,
  formatApproxBlocksTime,
} = require("../../mcp/lib/amount");
const { validateRpcEndpoints } = require("../../mcp/lib/remote");
const { listPendingTickets, decideApprovalTicket } = require("../../mcp/lib/approval-bridge");
const { generateClientSnippets } = require("../../mcp/lib/config-snippets");
const {
  readAlertsConfig,
  saveAlertsConfig,
  redactAlertsConfig,
  createAlertClient,
} = require("../../mcp/lib/alerts");
const winacl = require("./winacl");

const PARANO1D_BLOCK_TIME_SEC = 30;
const MAX_STDOUT = 4 * 1024 * 1024;
const CLI_TIMEOUT_MS = 60_000;

function ensurePrivateDir(dir) {
  if (process.platform === "win32") {
    winacl.makeOwnerOnlyDir(dir);
    return;
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`refusing symlink or non-directory path: ${dir}`);
  }
  if (typeof process.getuid === "function" && st.uid === process.getuid() && (st.mode & 0o077) !== 0) {
    fs.chmodSync(dir, 0o700);
  }
}

function writeAtomic0600(filePath, content) {
  ensurePrivateDir(path.dirname(filePath));
  const tmp = `${filePath}.tmp-${crypto.randomBytes(8).toString("hex")}`;
  const data = Buffer.isBuffer(content) ? content : Buffer.from(String(content), "utf8");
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

function defaultRunCli(cliPath, args, { stdinText = null, timeoutMs = CLI_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      cliPath,
      args,
      {
        env: {
          PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
          HOME: process.env.HOME || "",
          TMPDIR: process.env.TMPDIR || "/tmp",
        },
        timeout: timeoutMs,
        maxBuffer: MAX_STDOUT,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error((stderr || err.message || "CLI error").trim()));
          return;
        }
        try {
          resolve(JSON.parse(stdout));
        } catch {
          reject(new Error("CLI returned malformed JSON"));
        }
      }
    );
    if (stdinText !== null && child.stdin) {
      child.stdin.write(stdinText);
      child.stdin.end();
    }
  });
}

function createDesktopBridge({
  dataDir,
  cliPath,
  mcpServerPath,
  runCli = defaultRunCli,
  fastKdfForTests = false,
}) {
  const rootDir = path.resolve(dataDir);
  const vaultsDir = path.join(rootDir, "vaults");
  const bunkersDir = path.join(rootDir, "bunkers");
  const contractsDir = path.join(rootDir, "contracts");
  const walletsDir = path.join(rootDir, "wallets");
  const backupsDir = path.join(rootDir, "backups");
  const approvalsDir = path.join(rootDir, "approvals");
  const settingsPath = path.join(rootDir, "settings.json");
  const alertsConfigPath = path.join(rootDir, "alerts.json");
  const rpcFilePath = path.join(rootDir, "rpc-endpoints.json");
  const mcpHostConfigPath = path.join(rootDir, "mcp-host.json");

  function initDirs() {
    for (const d of [rootDir, vaultsDir, bunkersDir, contractsDir, walletsDir, backupsDir, approvalsDir]) {
      ensurePrivateDir(d);
    }
  }

  function validateVaultId(id) {
    if (typeof id !== "string" || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) {
      throw new Error("Vault ID must be lowercase letters, numbers, '-' or '_' (1-64 chars)");
    }
    return id;
  }

  function loadSettings() {
    initDirs();
    if (!fs.existsSync(settingsPath)) {
      return { rpcUrls: ["http://127.0.0.1:18545"], activeVaultId: null };
    }
    try {
      const s = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
      return {
        rpcUrls: Array.isArray(s.rpcUrls) ? s.rpcUrls : ["http://127.0.0.1:18545"],
        activeVaultId:
          typeof s.activeVaultId === "string" && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(s.activeVaultId)
            ? s.activeVaultId
            : null,
      };
    } catch {
      return { rpcUrls: ["http://127.0.0.1:18545"], activeVaultId: null };
    }
  }

  function saveSettings(rawNext) {
    initDirs();
    // M7: Strictly allowlist `{ rpcUrls, activeVaultId }` — never persist arbitrary renderer fields.
    const rpcUrls = Array.isArray(rawNext && rawNext.rpcUrls)
      ? rawNext.rpcUrls.map((u) => String(u).trim()).filter(Boolean)
      : [];
    if (rpcUrls.length > 0) {
      const err = validateRpcEndpoints(rpcUrls);
      if (err) throw new Error(err);
    }
    let activeVaultId = null;
    if (rawNext && rawNext.activeVaultId !== null && rawNext.activeVaultId !== undefined && rawNext.activeVaultId !== "") {
      activeVaultId = validateVaultId(String(rawNext.activeVaultId));
    }
    const clean = { rpcUrls, activeVaultId };
    writeAtomic0600(settingsPath, JSON.stringify(clean, null, 2));
    // H1: Store RPC endpoints in a dedicated 0600 file so API keys never appear on CLI argv.
    writeAtomic0600(rpcFilePath, JSON.stringify(rpcUrls, null, 2));
    syncMcpHostConfig(clean);
    return clean;
  }

  function vaultFile(vaultId) {
    validateVaultId(vaultId);
    return path.join(vaultsDir, `${vaultId}.vault.json`);
  }

  function spendingWalletFile(vaultId) {
    validateVaultId(vaultId);
    return path.join(walletsDir, `${vaultId}.spending.wallet.json`);
  }

  function recoveryWalletFile(vaultId) {
    validateVaultId(vaultId);
    return path.join(walletsDir, `${vaultId}.recovery.wallet.json`);
  }

  function backupFile(vaultId) {
    validateVaultId(vaultId);
    return path.join(backupsDir, `${vaultId}.no1dbackup`);
  }

  function hotPassFileFor(vaultId) {
    validateVaultId(vaultId);
    return path.join(walletsDir, `${vaultId}.hot.pass`);
  }

  function autoBackupPassFileFor(vaultId) {
    validateVaultId(vaultId);
    return path.join(backupsDir, `${vaultId}.auto-backup.pass`);
  }

  function bunkerFile(bunkerId) {
    validateVaultId(bunkerId);
    return path.join(bunkersDir, `${bunkerId}.bunker.json`);
  }

  function bunkerBackupFile(bunkerId) {
    validateVaultId(bunkerId);
    return path.join(backupsDir, `${bunkerId}.bunker.no1dbackup`);
  }

  function listBunkerIds() {
    initDirs();
    return fs
      .readdirSync(bunkersDir)
      .filter((n) => n.endsWith(".bunker.json"))
      .map((n) => n.slice(0, -".bunker.json".length))
      .filter((id) => /^[a-z0-9][a-z0-9_-]{0,63}$/.test(id))
      .sort();
  }

  function listVaultIds() {
    initDirs();
    return fs
      .readdirSync(vaultsDir)
      .filter((n) => n.endsWith(".vault.json"))
      .map((n) => n.slice(0, -".vault.json".length))
      .filter((id) => /^[a-z0-9][a-z0-9_-]{0,63}$/.test(id))
      .sort();
  }

  function ensureRpcFile(settings) {
    if (!fs.existsSync(rpcFilePath)) {
      writeAtomic0600(rpcFilePath, JSON.stringify(settings.rpcUrls || [], null, 2));
    }
    return rpcFilePath;
  }

  function syncMcpHostConfig(settingsOverride) {
    const settings = settingsOverride || loadSettings();
    const ids = listVaultIds();
    const active =
      settings.activeVaultId && ids.includes(settings.activeVaultId)
        ? settings.activeVaultId
        : ids[0] || null;
    if (!active) return null;

    ensureRpcFile(settings);
    const hotPassPath = hotPassFileFor(active);
    const autoBakPassPath = autoBackupPassFileFor(active);

    const hostCfg = {
      cliPath: path.resolve(cliPath),
      vaultPath: vaultFile(active),
      shardPaths: ids.map((id) => vaultFile(id)),
      spendingWalletPath: fs.existsSync(spendingWalletFile(active)) ? spendingWalletFile(active) : null,
      passphraseFile: fs.existsSync(hotPassPath) ? hotPassPath : null,
      rpcUrls: settings.rpcUrls || [],
      rpcFile: settings.rpcUrls && settings.rpcUrls.length > 0 ? rpcFilePath : null,
      backupPath: backupFile(active),
      backupPassphraseFile: fs.existsSync(autoBakPassPath) ? autoBakPassPath : null,
      contractsDir,
      alertsConfigPath,
      approvalDir: approvalsDir,
      approvalTimeoutMs: 120_000,
    };
    writeAtomic0600(mcpHostConfigPath, JSON.stringify(hostCfg, null, 2));
    return hostCfg;
  }

  /**
   * 1-Step Human Vault Setup with STRICT Hot/Cold Secret Separation (C2):
   * - Hot spending wallet is sealed under a dedicated random 256-bit hot key (saved 0600 to `.hot.pass`).
   *   Even if stolen, Parano1d L1 caps it to `budget_micronoid` per period and forbids closing or touching reserve.
   * - Local Cold Recovery Wallet (when no external cold address is provided) is sealed under the human's
   *   `recoveryPassphrase` (NEVER written to disk anywhere, MUST differ from `backupPassphrase`!).
   * - Mandatory `.no1dbackup` archive is sealed under `backupPassphrase` (verified fail-closed before showing deposit address).
   * - Cleans up all partially created wallet files if creation fails (M3).
   */
  async function createAgentVault(req) {
    initDirs();
    const vaultId = validateVaultId(
      req.vaultId || `agent-${crypto.randomBytes(3).toString("hex")}`
    );
    const label = String(req.label || "AI Agent Vault").trim().slice(0, 64);

    // Support both new split fields (backupPassphrase / recoveryPassphrase) and backwards-compat passphrase
    // ONLY when an external cold recoveryKey is provided (never allow hot/cold passphrase sharing!).
    const backupPassphrase = String(req.backupPassphrase || req.passphrase || "");
    if (backupPassphrase.length < 8) {
      throw new Error("Backup passphrase must be at least 8 characters to protect your encrypted .no1dbackup archive");
    }

    let recoveryAddress = String(req.recoveryKey || "").trim();
    const recoveryPassphrase = String(req.recoveryPassphrase || "");
    if (!recoveryAddress) {
      if (recoveryPassphrase.length < 8) {
        throw new Error(
          "A separate Cold Recovery Passphrase (8+ chars, never stored on disk) is required when generating a local Cold Recovery Wallet — or paste an external cold address."
        );
      }
      if (recoveryPassphrase === backupPassphrase) {
        throw new Error(
          "Cold Recovery Passphrase must be different from your Backup Passphrase to preserve strict hot/cold separation."
        );
      }
    }

    const budgetMicro = parseNoidToMicro(req.budgetNoid);
    const maxPayoutMicro = req.maxPayoutNoid ? parseNoidToMicro(req.maxPayoutNoid) : budgetMicro;
    const reserveMicro = parseNoidToMicro(req.reserveNoid);
    const startHeight = Number(req.startHeight || 300_000);
    const periodBlocks = Number(req.periodBlocks || 2880);
    const recoverAt = Number(req.recoverAt || startHeight + periodBlocks * 30);

    if (!Number.isInteger(startHeight) || !Number.isInteger(periodBlocks) || !Number.isInteger(recoverAt)) {
      throw new Error("Block heights and period must be whole numbers");
    }

    const kdfFlag = fastKdfForTests ? ["--fast-kdf"] : [];
    const spendPath = spendingWalletFile(vaultId);
    const recPath = recoveryWalletFile(vaultId);
    const hotPassPath = hotPassFileFor(vaultId);
    const autoBakPassPath = autoBackupPassFileFor(vaultId);
    const vPath = vaultFile(vaultId);
    const bPath = backupFile(vaultId);

    const createdFiles = [];
    try {
      // 1. Generate dedicated 256-bit hot session key (strictly isolated from cold/backup secrets!).
      const hotSessionPass = crypto.randomBytes(32).toString("hex");
      const spendKeyRes = await runCli(
        cliPath,
        ["keygen", "--role", "spending", "--out", spendPath, "--passphrase-stdin", ...kdfFlag],
        { stdinText: `${hotSessionPass}\n` }
      );
      createdFiles.push(spendPath);

      // 2. Use provided external cold address OR seal a local cold recovery wallet under recoveryPassphrase (NEVER written to disk!).
      let generatedRecoveryWallet = false;
      if (!recoveryAddress) {
        const recKeyRes = await runCli(
          cliPath,
          ["keygen", "--role", "recovery", "--out", recPath, "--passphrase-stdin", ...kdfFlag],
          { stdinText: `${recoveryPassphrase}\n` }
        );
        createdFiles.push(recPath);
        recoveryAddress = recKeyRes.address;
        generatedRecoveryWallet = true;
      }

      // 3. Create vault + mandatory verified .no1dbackup (fail-closed!).
      const createArgs = [
        "create",
        "--vault",
        vPath,
        "--vault-id",
        vaultId,
        "--label",
        label,
        "--spending-key",
        spendKeyRes.address,
        "--recovery-key",
        recoveryAddress,
        "--start-height",
        String(startHeight),
        "--period-blocks",
        String(periodBlocks),
        "--budget-micronoid",
        budgetMicro,
        "--max-payout-micronoid",
        maxPayoutMicro,
        "--min-retained-micronoid",
        reserveMicro,
        "--recover-at",
        String(recoverAt),
        "--backup-out",
        bPath,
        "--backup-passphrase-stdin",
        ...kdfFlag,
      ];
      if (req.payoutRecipient && req.payoutRecipient.trim()) {
        createArgs.push("--payout-recipient", req.payoutRecipient.trim());
      }

      const created = await runCli(cliPath, createArgs, { stdinText: `${backupPassphrase}\n` });
      createdFiles.push(vPath, bPath);

      // Save ONLY the L1-capped hot session key (NEVER the cold recovery passphrase!).
      if (req.enableMcpSigning !== false) {
        writeAtomic0600(hotPassPath, `${hotSessionPass}\n`);
        createdFiles.push(hotPassPath);
      }
      // Save backup passphrase strictly in backups/ for automatic post-spend .no1dbackup refreshes
      // (contains ONLY public openings/receipts, NEVER cold private keys — solves 42-block pruning automatically!).
      if (req.enableAutoBackupRefresh !== false) {
        writeAtomic0600(autoBakPassPath, `${backupPassphrase}\n`);
        createdFiles.push(autoBakPassPath);
      }

      const settings = loadSettings();
      settings.activeVaultId = vaultId;
      saveSettings(settings);

      return {
        ok: true,
        vaultId,
        label,
        depositAddress: created.root_address,
        recoveryAddress,
        generatedRecoveryWallet,
        openingSha256: created.opening_sha256,
        backupPath: bPath,
        backupVerified: Boolean(created.backup && created.backup.ok),
        sanity: created.sanity,
      };
    } catch (err) {
      // M3: Roll back partially created wallet/vault artifacts on failure.
      for (const f of createdFiles) {
        try {
          if (fs.existsSync(f)) fs.unlinkSync(f);
        } catch {
          // ignore
        }
      }
      throw err;
    }
  }

  async function getDashboardState(vaultIdOverride) {
    initDirs();
    const settings = loadSettings();
    const ids = listVaultIds();
    const activeId =
      vaultIdOverride && ids.includes(vaultIdOverride)
        ? vaultIdOverride
        : settings.activeVaultId && ids.includes(settings.activeVaultId)
        ? settings.activeVaultId
        : ids[0] || null;

    if (!activeId) {
      return {
        hasVault: false,
        vaultIds: [],
        settings,
        pendingApprovals: listPendingTickets(approvalsDir),
      };
    }

    const vPath = vaultFile(activeId);
    const hasRpc = settings.rpcUrls && settings.rpcUrls.length > 0;
    const rpcArgs = hasRpc ? ["--noid-rpc-file", ensureRpcFile(settings)] : [];
    const autoBakPass = autoBackupPassFileFor(activeId);
    const backupArgs = fs.existsSync(autoBakPass)
      ? ["--backup-out", backupFile(activeId), "--backup-passphrase-file", autoBakPass]
      : [];

    let status;
    let nodeOnline = false;
    let nodeError = null;
    if (hasRpc) {
      try {
        // C4 + H1: Run sync with 0600 rpcFile and auto-backup refresh!
        status = await runCli(cliPath, ["sync", "--vault", vPath, ...rpcArgs, ...backupArgs]);
        nodeOnline = true;
      } catch (e) {
        nodeError = e.message;
        status = await runCli(cliPath, ["status", "--vault", vPath]);
      }
    } else {
      status = await runCli(cliPath, ["status", "--vault", vPath]);
    }

    const receipts = await runCli(cliPath, ["receipts", "--vault", vPath, "--limit", "30"]);
    const snippets = generateClientSnippets({
      serverPath: mcpServerPath,
      configPath: mcpHostConfigPath,
    });

    let shardPool = null;
    if (ids.length > 1) {
      const sArgs = ["shards", "--tip", String(status.current_tip || 0)];
      for (const id of ids) sArgs.push("--vault", vaultFile(id));
      try {
        shardPool = await runCli(cliPath, sArgs);
      } catch {
        shardPool = null;
      }
    }

    // M7: Format pending_tx.amount_noid so UI never displays "undefined NOID".
    const pendingTxFormatted = status.pending_tx
      ? {
          ...status.pending_tx,
          amount_noid: formatMicroToNoid(status.pending_tx.amount_micronoid),
          fee_noid: formatMicroToNoid(status.pending_tx.fee_micronoid),
        }
      : null;

    return {
      hasVault: true,
      activeVaultId: activeId,
      vaultIds: ids,
      nodeOnline,
      nodeError,
      settings,
      status: {
        ...status,
        pending_tx: pendingTxFormatted,
        balance_noid: formatMicroToNoid(status.balance_micronoid),
        remaining_budget_noid: formatMicroToNoid(status.remaining_budget_micronoid),
        period_budget_noid: formatMicroToNoid(status.period_budget_micronoid),
        reserve_floor_noid: formatMicroToNoid(status.reserve_floor_micronoid),
        approx_time_to_reset: formatApproxBlocksTime(status.blocks_until_reset, PARANO1D_BLOCK_TIME_SEC),
        approx_time_to_recover: formatApproxBlocksTime(status.blocks_until_recover, PARANO1D_BLOCK_TIME_SEC),
      },
      receipts: (receipts.receipts || []).map((r) => ({
        ...r,
        amount_noid: formatMicroToNoid(r.amount_micronoid),
        fee_noid: formatMicroToNoid(r.fee_micronoid),
      })),
      auditEvents: (receipts.audit_events || []).map((e) => ({
        ...e,
        amount_noid: e.amount_micronoid != null ? formatMicroToNoid(e.amount_micronoid) : null,
      })),
      pendingApprovals: listPendingTickets(approvalsDir),
      mcpSnippets: snippets,
      backupExists: fs.existsSync(backupFile(activeId)),
      backupPath: backupFile(activeId),
      shardPool,
      bunkers: await listBunkers(settings),
      contracts: await listContracts(settings, activeId),
      alerts: (() => {
        try {
          return redactAlertsConfig(readAlertsConfig(alertsConfigPath));
        } catch {
          return {
            enabled: false,
            hasTelegramBotToken: false,
            telegramChatId: "",
            hasWebhookUrl: false,
            webhookHost: "",
            notifyOnSpend: true,
            notifyOnBlocked: true,
            notifyOnApproval: true,
            configError: "Alerts config unreadable; re-save to repair.",
          };
        }
      })(),
    };
  }

  function contractsDirFor(vaultId) {
    const safeId = validateVaultId(vaultId);
    const dir = path.join(contractsDir, safeId);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") {
      const st = fs.lstatSync(dir);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error("Refusing symlink contracts directory");
      }
      if (typeof process.getuid === "function" && st.uid === process.getuid() && (st.mode & 0o077) !== 0) {
        fs.chmodSync(dir, 0o700);
      }
    }
    return dir;
  }

  async function listContracts(settingsOverride, vaultId) {
    initDirs();
    if (!vaultId) return { escrows: [], subscriptions: [] };
    const settings = settingsOverride || loadSettings();
    const hasRpc = settings.rpcUrls && settings.rpcUrls.length > 0;
    const rpcArgs = hasRpc ? ["--noid-rpc-file", ensureRpcFile(settings)] : [];
    const escrows = [];
    const subscriptions = [];
    const scopedDir = contractsDirFor(vaultId);

    for (const name of fs.readdirSync(scopedDir).sort()) {
      const fp = path.join(scopedDir, name);
      if (name.endsWith(".escrow.json")) {
        let st = null;
        try {
          st = hasRpc
            ? await runCli(cliPath, ["escrow", "status", "--escrow", fp, ...rpcArgs])
            : await runCli(cliPath, ["escrow", "status", "--escrow", fp]);
        } catch {
          try {
            st = await runCli(cliPath, ["escrow", "status", "--escrow", fp]);
          } catch {
            continue;
          }
        }
        escrows.push({
          ...st,
          balance_noid: formatMicroToNoid(st.balance_micronoid),
          approx_time_until_refund: formatApproxBlocksTime(st.blocks_until_refund, PARANO1D_BLOCK_TIME_SEC),
        });
      } else if (name.endsWith(".sub.json")) {
        let st = null;
        try {
          st = hasRpc
            ? await runCli(cliPath, ["sub", "status", "--sub", fp, ...rpcArgs])
            : await runCli(cliPath, ["sub", "status", "--sub", fp]);
        } catch {
          try {
            st = await runCli(cliPath, ["sub", "status", "--sub", fp]);
          } catch {
            continue;
          }
        }
        subscriptions.push({
          ...st,
          payment_noid: formatMicroToNoid(st.payment_micronoid),
          balance_noid: formatMicroToNoid(st.balance_micronoid),
          approx_period: formatApproxBlocksTime(st.period_blocks, PARANO1D_BLOCK_TIME_SEC),
          approx_time_until_cancel: formatApproxBlocksTime(st.blocks_until_cancel, PARANO1D_BLOCK_TIME_SEC),
        });
      }
    }
    return { escrows, subscriptions };
  }

  async function createEscrowContract({ vaultId, payeeAddress, expiryBlocks = 120, memo = "" }) {
    initDirs();
    const safeId = validateVaultId(vaultId);
    const settings = loadSettings();
    const hasRpc = settings.rpcUrls && settings.rpcUrls.length > 0;
    const rpcArgs = hasRpc ? ["--noid-rpc-file", ensureRpcFile(settings)] : [];
    let st;
    try {
      st = hasRpc
        ? await runCli(cliPath, ["status", "--vault", vaultFile(safeId), ...rpcArgs])
        : await runCli(cliPath, ["status", "--vault", vaultFile(safeId)]);
    } catch {
      st = await runCli(cliPath, ["status", "--vault", vaultFile(safeId)]);
    }
    const blocks = Number(expiryBlocks);
    if (!Number.isInteger(blocks) || blocks < 20 || blocks > 259_200) {
      throw new Error("Expiry blocks must be between 20 and 259200");
    }
    const tip = Number(st.current_tip || st.start_height || 300_000);
    const expiryHeight = tip + blocks;
    if (!Number.isSafeInteger(expiryHeight) || expiryHeight <= 279_370) {
      throw new Error("Invalid escrow expiry height");
    }
    const escrowId = `esc-${crypto.randomBytes(8).toString("hex")}`;
    const fp = path.join(contractsDirFor(safeId), `${escrowId}.escrow.json`);
    return runCli(cliPath, [
      "escrow",
      "create",
      "--escrow",
      fp,
      "--escrow-id",
      escrowId,
      "--memo",
      String(memo || "Agent Escrow").slice(0, 128),
      "--payer-address",
      // C-1: Bind refund custody strictly to cold recovery_key (never ephemeral hot spending_key!).
      st.recovery_key,
      "--payee-address",
      String(payeeAddress || "").trim(),
      "--expiry-height",
      String(expiryHeight),
    ]);
  }

  async function createSubscriptionContract({ vaultId, providerAddress, paymentNoid, periodBlocks = 2880, periods = 4, label = "AI Subscription" }) {
    initDirs();
    const safeId = validateVaultId(vaultId);
    const settings = loadSettings();
    const hasRpc = settings.rpcUrls && settings.rpcUrls.length > 0;
    const rpcArgs = hasRpc ? ["--noid-rpc-file", ensureRpcFile(settings)] : [];
    let st;
    try {
      st = hasRpc
        ? await runCli(cliPath, ["status", "--vault", vaultFile(safeId), ...rpcArgs])
        : await runCli(cliPath, ["status", "--vault", vaultFile(safeId)]);
    } catch {
      st = await runCli(cliPath, ["status", "--vault", vaultFile(safeId)]);
    }
    const pBlocks = Number(periodBlocks);
    const pCount = Number(periods);
    if (
      !Number.isInteger(pBlocks) ||
      pBlocks < 18 ||
      pBlocks > 259_200 ||
      !Number.isInteger(pCount) ||
      pCount < 1 ||
      pCount > 52
    ) {
      throw new Error("Invalid subscription period (18..259200 blocks) or cycle count (1..52)");
    }
    const payMicro = parseNoidToMicro(paymentNoid);
    const tip = Number(st.current_tip || st.start_height || 300_000);
    const firstDue = tip + 20;
    const recoverAt = firstDue + pBlocks * pCount + 18;
    if (!Number.isSafeInteger(recoverAt) || firstDue <= 279_370) {
      throw new Error("Subscription schedule exceeds safe block height bounds");
    }
    const subId = `sub-${crypto.randomBytes(8).toString("hex")}`;
    const fp = path.join(contractsDirFor(safeId), `${subId}.sub.json`);
    return runCli(cliPath, [
      "sub",
      "create",
      "--sub",
      fp,
      "--sub-id",
      subId,
      "--label",
      String(label || "AI Subscription").slice(0, 64),
      "--payer-address",
      // C-1: Bind cancel/recovery custody strictly to cold recovery_key!
      st.recovery_key,
      "--provider-address",
      String(providerAddress || "").trim(),
      "--first-due-height",
      String(firstDue),
      "--period-blocks",
      String(pBlocks),
      "--payment-micronoid",
      payMicro,
      "--recover-at",
      String(recoverAt),
    ]);
  }

  function saveAlerts(next) {
    initDirs();
    let existing;
    try {
      existing = readAlertsConfig(alertsConfigPath);
    } catch {
      existing = {
        enabled: false,
        telegramBotToken: null,
        telegramChatId: null,
        webhookUrl: null,
        notifyOnSpend: true,
        notifyOnBlocked: true,
        notifyOnApproval: true,
        lastUpdateId: 0,
      };
    }
    // Preserve existing stored bot token AND webhook URL (which may contain Slack/Discord secrets)
    // when user leaves those fields blank while editing other alert toggles.
    const merged = {
      ...existing,
      enabled: Boolean(next && next.enabled),
      telegramBotToken:
        next && next.telegramBotToken && String(next.telegramBotToken).trim()
          ? String(next.telegramBotToken).trim()
          : next && next.clearBotToken
          ? null
          : existing.telegramBotToken,
      telegramChatId: next && next.telegramChatId !== undefined ? String(next.telegramChatId).trim() || null : existing.telegramChatId,
      webhookUrl:
        next && next.webhookUrl && String(next.webhookUrl).trim()
          ? String(next.webhookUrl).trim()
          : next && next.clearWebhookUrl
          ? null
          : existing.webhookUrl,
      notifyOnSpend: next ? next.notifyOnSpend !== false : true,
      notifyOnBlocked: next ? next.notifyOnBlocked !== false : true,
      notifyOnApproval: next ? next.notifyOnApproval !== false : true,
      lastUpdateId: Math.max(
        Number.isInteger(existing.lastUpdateId) ? existing.lastUpdateId : 0,
        next && Number.isInteger(next.lastUpdateId) ? next.lastUpdateId : 0
      ),
    };
    const saved = saveAlertsConfig(alertsConfigPath, merged);
    return redactAlertsConfig(saved);
  }

  async function sendTestAlert() {
    const client = createAlertClient(alertsConfigPath);
    return client.sendAlert({
      type: "test",
      vault_id: loadSettings().activeVaultId || "noid-ai-wallet",
      detail: "Test alert from NOID AI Wallet v0.2 — Instant mobile alerts & 1-tap Freeze are connected.",
    });
  }

  async function pollTelegramOnce() {
    const client = createAlertClient(alertsConfigPath);
    return client.pollTelegramCommands({
      onFreeze: async (targetVaultId) => {
        const ids = listVaultIds();
        if (targetVaultId && ids.includes(targetVaultId)) {
          await setFreeze(targetVaultId, true);
          return;
        }
        // H-3: Bare /freeze or unset activeVaultId freezes EVERY shard so no active vault escapes.
        for (const id of ids) {
          try {
            await setFreeze(id, true);
          } catch {
            // continue freezing remaining shards
          }
        }
      },
      onPanic: async () => {
        await triggerMasterPanic();
      },
      onStatus: async () => {
        const dash = await getDashboardState();
        if (!dash.hasVault) return "No vault configured yet.";
        const st = dash.status;
        return `Vault ${st.label}: ${st.balance_noid} NOID | Remaining budget: ${st.remaining_budget_noid}/${st.period_budget_noid} NOID | Frozen: ${st.frozen ? "YES" : "NO"}`;
      },
      onApprove: async (prefix, approve) => {
        const pending = listPendingTickets(approvalsDir);
        const matches = pending.filter((t) => t.id.startsWith(prefix));
        if (matches.length === 0) return `No pending approval matching ${prefix}.`;
        if (matches.length > 1) {
          return `Ambiguous approval prefix ${prefix} (${matches.length} matches). Reply with the full ticket ID.`;
        }
        const match = matches[0];
        decideApproval(match.id, approve);
        return approve
          ? `Approved ${match.amount_noid} NOID payment (#${prefix}).`
          : `Rejected ${match.amount_noid} NOID payment (#${prefix}).`;
      },
    });
  }

  async function listBunkers(settingsOverride) {
    const settings = settingsOverride || loadSettings();
    const ids = listBunkerIds();
    const hasRpc = settings.rpcUrls && settings.rpcUrls.length > 0;
    const rpcArgs = hasRpc ? ["--noid-rpc-file", ensureRpcFile(settings)] : [];
    const out = [];
    for (const id of ids) {
      const bp = bunkerFile(id);
      let st;
      try {
        st = hasRpc
          ? await runCli(cliPath, ["bunker", "status", "--bunker", bp, ...rpcArgs])
          : await runCli(cliPath, ["bunker", "status", "--bunker", bp]);
      } catch {
        try {
          st = await runCli(cliPath, ["bunker", "status", "--bunker", bp]);
        } catch {
          continue;
        }
      }
      out.push({
        ...st,
        balance_noid: formatMicroToNoid(st.balance_micronoid),
        approx_time_remaining: formatApproxBlocksTime(st.blocks_remaining, PARANO1D_BLOCK_TIME_SEC),
      });
    }
    return out;
  }

  /**
   * Master Panic Button (Instant 0-second Lockdown):
   * - Freezes EVERY AI agent vault shard (`frozen: true`), resilient to per-shard errors (M-5)
   * - Immediately wipes all `.hot.pass` files safely with O_NOFOLLOW (zero symlink following)
   * - Emits mobile `master_panic` alert and leaves all `.vault.json`, `.no1dbackup`, and Cold Recovery Wallets 100% intact!
   */
  async function triggerMasterPanic() {
    initDirs();
    const ids = listVaultIds();
    const frozenVaults = [];
    const errors = [];
    for (const id of ids) {
      try {
        await runCli(cliPath, ["policy", "freeze", "--vault", vaultFile(id)]);
        frozenVaults.push(id);
      } catch (e) {
        errors.push({ vaultId: id, error: String(e && e.message ? e.message : e) });
      }
      const hp = hotPassFileFor(id);
      try {
        const lst = fs.lstatSync(hp);
        if (lst.isFile() && !lst.isSymbolicLink()) {
          const fd = fs.openSync(hp, fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0));
          try {
            const st = fs.fstatSync(fd);
            if (st.isFile()) {
              const zeros = Buffer.alloc(Math.max(st.size, 64), 0);
              fs.writeSync(fd, zeros, 0, zeros.length, 0);
              fs.fsyncSync(fd);
            }
          } finally {
            fs.closeSync(fd);
          }
        }
        fs.unlinkSync(hp);
      } catch (e) {
        if (e && e.code !== "ENOENT") {
          try {
            fs.unlinkSync(hp);
          } catch {
            // ignore
          }
        }
      }
    }
    syncMcpHostConfig();
    try {
      const client = createAlertClient(alertsConfigPath);
      await client.sendAlert({
        type: "master_panic",
        count: frozenVaults.length,
      });
    } catch {
      // non-fatal
    }
    return {
      ok: errors.length === 0,
      frozenVaults,
      wipedHotSessions: frozenVaults.length,
      ...(errors.length > 0 ? { errors } : {}),
    };
  }

  /**
   * Create a Parano1d L1 `timelocked_vault` Paranoid Bunker (zero early unlock — even by owner!).
   */
  async function createParanoidBunker(req) {
    initDirs();
    const bunkerId = validateVaultId(
      req.bunkerId || `bunker-${crypto.randomBytes(3).toString("hex")}`
    );
    const label = String(req.label || "Paranoid Bunker").trim().slice(0, 64);
    const ownerAddress = String(req.ownerAddress || "").trim();
    if (!ownerAddress) {
      throw new Error("Cold owner Parano1d address is required for a Paranoid Bunker");
    }
    const unlockHeight = Number(req.unlockHeight);
    if (!Number.isInteger(unlockHeight) || unlockHeight <= 0) {
      throw new Error("Unlock block height must be a positive whole number");
    }
    const backupPassphrase = String(req.backupPassphrase || "");
    if (backupPassphrase.length < 8) {
      throw new Error("Backup passphrase (8+ chars) is required to protect your bunker's 699-byte opening");
    }
    const kdfFlag = fastKdfForTests ? ["--fast-kdf"] : [];
    const bp = bunkerFile(bunkerId);
    const bak = bunkerBackupFile(bunkerId);

    const created = await runCli(
      cliPath,
      [
        "bunker",
        "create",
        "--bunker",
        bp,
        "--bunker-id",
        bunkerId,
        "--label",
        label,
        "--owner-address",
        ownerAddress,
        "--unlock-height",
        String(unlockHeight),
        "--backup-out",
        bak,
        "--backup-passphrase-stdin",
        ...kdfFlag,
      ],
      { stdinText: `${backupPassphrase}\n` }
    );
    return {
      ...created,
      backupPath: bak,
    };
  }

  async function previewBunkerUnlock(bunkerId) {
    const bp = bunkerFile(bunkerId);
    const settings = loadSettings();
    const rpcArgs =
      settings.rpcUrls && settings.rpcUrls.length > 0
        ? ["--noid-rpc-file", ensureRpcFile(settings)]
        : [];
    const rep = await runCli(cliPath, ["bunker", "unlock", "--bunker", bp, "--dry-run", ...rpcArgs]);
    return {
      ...rep,
      balance_noid: formatMicroToNoid(rep.balance_micronoid),
      fee_noid: formatMicroToNoid(rep.fee_micronoid),
      sweep_payout_noid: formatMicroToNoid(rep.sweep_payout_micronoid),
      approx_time_remaining: formatApproxBlocksTime(rep.blocks_remaining, PARANO1D_BLOCK_TIME_SEC),
    };
  }

  async function setFreeze(vaultId, freeze) {
    const vPath = vaultFile(vaultId);
    return runCli(cliPath, ["policy", freeze ? "freeze" : "unfreeze", "--vault", vPath]);
  }

  async function updatePolicy(vaultId, policyInput) {
    const vPath = vaultFile(vaultId);
    const {
      requireAllowlist,
      allowlist,
      approvalThresholdNoid,
      maxSinglePayNoid,
      autoFreezeOnViolation,
    } = policyInput || {};

    const args = ["policy", "set", "--vault", vPath, "--clear-allowlist"];
    args.push("--require-allowlist", requireAllowlist ? "true" : "false");
    if (typeof autoFreezeOnViolation === "boolean") {
      args.push("--auto-freeze-on-violation", autoFreezeOnViolation ? "true" : "false");
    }
    for (const addr of allowlist || []) {
      const clean = String(addr).trim();
      if (clean) args.push("--allow", clean);
    }

    // H5: Allow "0" NOID approval threshold ("require human approval on every spend").
    if (approvalThresholdNoid === "" || approvalThresholdNoid === null) {
      args.push("--clear-threshold");
    } else if (approvalThresholdNoid !== undefined) {
      args.push("--approval-threshold-micronoid", parseNoidToMicroAllowZero(approvalThresholdNoid));
    }

    // H5: Only modify/clear maxSinglePayNoid when explicitly provided by caller (never silently wipe!).
    if (maxSinglePayNoid === "" || maxSinglePayNoid === null) {
      args.push("--clear-max-single-pay");
    } else if (maxSinglePayNoid !== undefined) {
      args.push("--max-single-pay-micronoid", parseNoidToMicro(maxSinglePayNoid));
    }
    return runCli(cliPath, args);
  }

  async function previewRecovery(vaultId) {
    const vPath = vaultFile(vaultId);
    const settings = loadSettings();
    const rpcArgs =
      settings.rpcUrls && settings.rpcUrls.length > 0
        ? ["--noid-rpc-file", ensureRpcFile(settings)]
        : [];
    const rep = await runCli(cliPath, ["recover", "--vault", vPath, "--dry-run", ...rpcArgs]);
    return {
      ...rep,
      balance_noid: formatMicroToNoid(rep.balance_micronoid),
      fee_noid: formatMicroToNoid(rep.fee_micronoid),
      sweep_payout_noid: formatMicroToNoid(rep.sweep_payout_micronoid),
      approx_time_remaining: formatApproxBlocksTime(rep.blocks_remaining, PARANO1D_BLOCK_TIME_SEC),
    };
  }

  async function executeRecovery(vaultId, recoveryPassphrase) {
    const vPath = vaultFile(vaultId);
    const recWallet = recoveryWalletFile(vaultId);
    if (!fs.existsSync(recWallet)) {
      throw new Error("Recovery wallet is stored externally (cold storage); sign recovery from your cold wallet.");
    }
    const settings = loadSettings();
    const rpcArgs =
      settings.rpcUrls && settings.rpcUrls.length > 0
        ? ["--noid-rpc-file", ensureRpcFile(settings)]
        : [];
    return runCli(
      cliPath,
      ["recover", "--vault", vPath, "--wallet", recWallet, "--passphrase-stdin", ...rpcArgs],
      { stdinText: `${recoveryPassphrase}\n` }
    );
  }

  async function exportBackup(vaultId, destPath, passphrase) {
    const vPath = vaultFile(vaultId);
    const kdfFlag = fastKdfForTests ? ["--fast-kdf"] : [];
    return runCli(
      cliPath,
      ["backup", "--vault", vPath, "--out", path.resolve(destPath), "--passphrase-stdin", ...kdfFlag],
      { stdinText: `${passphrase}\n` }
    );
  }

  async function restoreFromBackup(backupPath, vaultId, passphrase) {
    initDirs();
    const id = validateVaultId(vaultId);
    const vPath = vaultFile(id);
    const res = await runCli(
      cliPath,
      ["restore", "--backup", path.resolve(backupPath), "--vault", vPath, "--passphrase-stdin"],
      { stdinText: `${passphrase}\n` }
    );
    const settings = loadSettings();
    settings.activeVaultId = id;
    saveSettings(settings);
    return res;
  }

  function decideApproval(ticketId, approve) {
    return decideApprovalTicket(approvalsDir, ticketId, Boolean(approve));
  }

  return {
    paths: { rootDir, vaultsDir, bunkersDir, contractsDir, walletsDir, backupsDir, approvalsDir, rpcFilePath, alertsConfigPath, mcpHostConfigPath },
    loadSettings,
    saveSettings,
    listVaultIds,
    listBunkerIds,
    createAgentVault,
    getDashboardState,
    setFreeze,
    updatePolicy,
    previewRecovery,
    executeRecovery,
    exportBackup,
    restoreFromBackup,
    decideApproval,
    triggerMasterPanic,
    createParanoidBunker,
    previewBunkerUnlock,
    createEscrowContract,
    createSubscriptionContract,
    saveAlerts,
    sendTestAlert,
    pollTelegramOnce,
  };
}

module.exports = { createDesktopBridge };
