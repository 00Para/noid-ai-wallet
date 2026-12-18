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
const http = require("http");
const os = require("os");
const path = require("path");

function isPackagedRuntime() {
  if (process.resourcesPath && !process.defaultApp) return true;
  try {
    const electron = require("electron");
    if (electron && electron.app && electron.app.isPackaged) return true;
  } catch {
    // plain Node runtime (unit tests)
  }
  return false;
}

function requireMcpLib(name) {
  const target = `../mcp-lib/${name}`;
  try {
    return require(target);
  } catch (err) {
    if (
      err &&
      err.code === "MODULE_NOT_FOUND" &&
      typeof err.message === "string" &&
      err.message.includes(target) &&
      !isPackagedRuntime()
    ) {
      return require(`../../mcp/lib/${name}`);
    }
    throw err;
  }
}

const {
  parseNoidToMicro,
  parseNoidToMicroAllowZero,
  formatMicroToNoid,
  formatApproxBlocksTime,
} = requireMcpLib("amount");
const {
  validateRpcEndpoints,
  isLoopbackHttpUrl,
  CHECKPOINT,
  MIN_PERIOD_BLOCKS,
  MAX_PERIOD_BLOCKS,
  MAX_RECOVERY_SPAN_BLOCKS,
  MIN_BUNKER_LOCK_BLOCKS,
  MAX_BUNKER_LOCK_BLOCKS,
  maxPlausibleTipHeight,
} = requireMcpLib("remote");
const { listPendingTickets, decideApprovalTicket } = requireMcpLib("approval-bridge");
const { generateClientSnippets } = requireMcpLib("config-snippets");
const {
  readAlertsConfig,
  saveAlertsConfig,
  redactAlertsConfig,
  createAlertClient,
} = requireMcpLib("alerts");
const { buildMinimalCliEnv } = requireMcpLib("cli-env");
const { sha256File } = requireMcpLib("cli-resolver");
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
        env: buildMinimalCliEnv(),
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
      return { rpcUrls: ["http://127.0.0.1:9601"], activeVaultId: null };
    }
    try {
      const s = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
      return {
        rpcUrls: Array.isArray(s.rpcUrls) ? s.rpcUrls : ["http://127.0.0.1:9601"],
        activeVaultId:
          typeof s.activeVaultId === "string" && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(s.activeVaultId)
            ? s.activeVaultId
            : null,
      };
    } catch {
      return { rpcUrls: ["http://127.0.0.1:9601"], activeVaultId: null };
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

    // C-1: Auto-Sharding pool is strictly opt-in (`settings.autoShardPoolIds`); never silently grant
    // one low-limit bot autonomous access to unrelated vaults in `vaultsDir`!
    const poolIds = Array.isArray(settings.autoShardPoolIds)
      ? Array.from(new Set([active, ...settings.autoShardPoolIds.filter((id) => ids.includes(id))]))
      : [active];

    const resolvedCliPath = path.resolve(cliPath);
    const cliSha256 = fs.existsSync(resolvedCliPath) ? sha256File(resolvedCliPath) : null;

    const hostCfg = {
      cliPath: resolvedCliPath,
      ...(cliSha256 ? { cliSha256 } : {}),
      vaultId: active,
      vaultPath: vaultFile(active),
      shardPaths: poolIds.map((id) => vaultFile(id)),
      shardConfigs: poolIds.map((id) => {
        const hp = hotPassFileFor(id);
        const abp = autoBackupPassFileFor(id);
        const sw = spendingWalletFile(id);
        return {
          vaultId: id,
          vaultPath: vaultFile(id),
          spendingWalletPath: fs.existsSync(sw) ? sw : null,
          passphraseFile: fs.existsSync(hp) ? hp : null,
          backupPath: backupFile(id),
          backupPassphraseFile: fs.existsSync(abp) ? abp : null,
        };
      }),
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
    const maxTip = maxPlausibleTipHeight();
    if (startHeight < CHECKPOINT.height || startHeight > maxTip) {
      throw new Error(`Start block height (${startHeight}) must be between ${CHECKPOINT.height} and ${maxTip}`);
    }
    if (periodBlocks < MIN_PERIOD_BLOCKS || periodBlocks > MAX_PERIOD_BLOCKS) {
      throw new Error(`Reset period (${periodBlocks}) must be between ${MIN_PERIOD_BLOCKS} and ${MAX_PERIOD_BLOCKS} blocks`);
    }
    if (recoverAt <= startHeight || recoverAt - startHeight > MAX_RECOVERY_SPAN_BLOCKS) {
      throw new Error(`Cold recovery height must be 1 to ${MAX_RECOVERY_SPAN_BLOCKS} blocks after start height`);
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

  function probeLoopbackBlockCount(rpcUrl, timeoutMs = 1500) {
    return new Promise((resolve) => {
      let parsed;
      try {
        parsed = new URL(rpcUrl);
      } catch {
        resolve({ nodeOnline: false, nodeTip: null, nodeError: "Invalid RPC URL" });
        return;
      }
      const body = Buffer.from(
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "paranoid_blockCount", params: [] }),
        "utf8"
      );
      const req = http.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || 80,
          path: `${parsed.pathname}${parsed.search}`,
          method: "POST",
          timeout: timeoutMs,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": body.length,
          },
        },
        (res) => {
          const chunks = [];
          let total = 0;
          res.on("data", (c) => {
            total += c.length;
            if (total <= 65_536) chunks.push(c);
          });
          res.on("end", () => {
            try {
              const parsedJson = JSON.parse(Buffer.concat(chunks).toString("utf8"));
              const h = Number(parsedJson && parsedJson.result);
              const maxTip = maxPlausibleTipHeight();
              if (Number.isInteger(h) && h >= CHECKPOINT.height && h <= maxTip) {
                resolve({ nodeOnline: true, nodeTip: h, nodeError: null });
              } else {
                resolve({ nodeOnline: false, nodeTip: null, nodeError: "Implausible blockCount from local node" });
              }
            } catch {
              resolve({ nodeOnline: false, nodeTip: null, nodeError: "Invalid JSON from local node" });
            }
          });
        }
      );
      req.on("timeout", () => {
        req.destroy();
        resolve({ nodeOnline: false, nodeTip: null, nodeError: "Local RPC timed out" });
      });
      req.on("error", (err) => {
        resolve({ nodeOnline: false, nodeTip: null, nodeError: err.message });
      });
      req.write(body);
      req.end();
    });
  }

  async function probeNodeTip(rpcUrls) {
    if (!Array.isArray(rpcUrls) || rpcUrls.length === 0) {
      return { nodeOnline: false, nodeTip: null, nodeError: "RPC not configured" };
    }
    const err = validateRpcEndpoints(rpcUrls);
    if (err) {
      return { nodeOnline: false, nodeTip: null, nodeError: err };
    }
    if (rpcUrls.length === 2) {
      try {
        const rep = await runCli(cliPath, [
          "smoke-remote",
          "--noid-rpc-file",
          ensureRpcFile({ rpcUrls }),
          "--timeout-ms",
          "8000",
        ]);
        const tip = Number(rep && rep.agreed_height);
        const maxTip = maxPlausibleTipHeight();
        if (rep && rep.ok && Number.isInteger(tip) && tip >= CHECKPOINT.height && tip <= maxTip) {
          return { nodeOnline: true, nodeTip: tip, nodeError: null };
        }
        return { nodeOnline: false, nodeTip: null, nodeError: "Dual-RPC consensus check returned implausible height" };
      } catch (e) {
        return { nodeOnline: false, nodeTip: null, nodeError: e.message };
      }
    }
    if (rpcUrls.length === 1 && isLoopbackHttpUrl(rpcUrls[0])) {
      return probeLoopbackBlockCount(rpcUrls[0]);
    }
    return { nodeOnline: false, nodeTip: null, nodeError: "Unsupported RPC configuration" };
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
      const probe = await probeNodeTip(settings.rpcUrls);
      return {
        hasVault: false,
        vaultIds: [],
        settings,
        nodeOnline: probe.nodeOnline,
        nodeTip: probe.nodeTip,
        nodeError: probe.nodeError,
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
        policy: status.policy
          ? {
              ...status.policy,
              approval_threshold_noid:
                status.policy.approval_threshold_micronoid != null
                  ? formatMicroToNoid(status.policy.approval_threshold_micronoid)
                  : "",
              max_single_pay_noid:
                status.policy.max_single_pay_micronoid != null
                  ? formatMicroToNoid(status.policy.max_single_pay_micronoid)
                  : "",
            }
          : status.policy,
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
      hotSessionArmed: fs.existsSync(hotPassFileFor(activeId)),
      hasLocalRecoveryWallet: fs.existsSync(recoveryWalletFile(activeId)),
      backupExists: fs.existsSync(backupFile(activeId)),
      backupPath: backupFile(activeId),
      shardPool: shardPool
        ? {
            ...shardPool,
            total_balance_noid: formatMicroToNoid(shardPool.total_balance_micronoid),
            total_available_budget_noid: formatMicroToNoid(shardPool.total_available_budget_micronoid),
          }
        : null,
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
      detail: "Test alert from NOID AI Wallet v1.0 — Instant mobile alerts & 1-tap Freeze are connected.",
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
    const maxTip = maxPlausibleTipHeight();
    const minUnlock = CHECKPOINT.height + MIN_BUNKER_LOCK_BLOCKS;
    const maxUnlock = maxTip + MAX_BUNKER_LOCK_BLOCKS;
    if (!Number.isInteger(unlockHeight) || unlockHeight < minUnlock || unlockHeight > maxUnlock) {
      throw new Error(`Unlock block height must be a whole number between ${minUnlock} and ${maxUnlock}`);
    }
    if (req.currentTip !== undefined && req.currentTip !== null) {
      const tip = Number(req.currentTip);
      if (Number.isInteger(tip) && tip >= CHECKPOINT.height && tip <= maxTip) {
        if (unlockHeight < tip + MIN_BUNKER_LOCK_BLOCKS || unlockHeight > tip + MAX_BUNKER_LOCK_BLOCKS) {
          throw new Error(
            `Bunker lock duration must be between ${MIN_BUNKER_LOCK_BLOCKS} and ${MAX_BUNKER_LOCK_BLOCKS} blocks from tip`
          );
        }
      }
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

  function assertNonEmptyPassphrase(passphrase, label = "Cold recovery passphrase") {
    if (typeof passphrase !== "string" || passphrase.trim().length === 0) {
      throw new Error(`${label} is required.`);
    }
  }

  async function executeRecovery(vaultId, recoveryPassphrase) {
    assertNonEmptyPassphrase(recoveryPassphrase);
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

  async function executeEscrowColdRefund(vaultId, escrowId, recoveryPassphrase) {
    assertNonEmptyPassphrase(recoveryPassphrase);
    const safeVault = validateVaultId(vaultId);
    const safeEsc = validateVaultId(escrowId);
    const recWallet = recoveryWalletFile(safeVault);
    if (!fs.existsSync(recWallet)) {
      throw new Error("Cold recovery wallet is stored externally; sign escrow refund from your external cold wallet.");
    }
    const fp = path.join(contractsDirFor(safeVault), `${safeEsc}.escrow.json`);
    if (!fs.existsSync(fp)) {
      throw new Error(`Escrow ${safeEsc} not found`);
    }
    const settings = loadSettings();
    const rpcArgs =
      settings.rpcUrls && settings.rpcUrls.length > 0
        ? ["--noid-rpc-file", ensureRpcFile(settings)]
        : [];
    return runCli(
      cliPath,
      ["escrow", "refund", "--escrow", fp, "--wallet", recWallet, "--passphrase-stdin", ...rpcArgs],
      { stdinText: `${recoveryPassphrase}\n` }
    );
  }

  async function executeSubscriptionColdCancel(vaultId, subId, recoveryPassphrase) {
    assertNonEmptyPassphrase(recoveryPassphrase);
    const safeVault = validateVaultId(vaultId);
    const safeSub = validateVaultId(subId);
    const recWallet = recoveryWalletFile(safeVault);
    if (!fs.existsSync(recWallet)) {
      throw new Error("Cold recovery wallet is stored externally; sign subscription cancel from your external cold wallet.");
    }
    const fp = path.join(contractsDirFor(safeVault), `${safeSub}.sub.json`);
    if (!fs.existsSync(fp)) {
      throw new Error(`Subscription ${safeSub} not found`);
    }
    const settings = loadSettings();
    const rpcArgs =
      settings.rpcUrls && settings.rpcUrls.length > 0
        ? ["--noid-rpc-file", ensureRpcFile(settings)]
        : [];
    return runCli(
      cliPath,
      ["sub", "cancel", "--sub", fp, "--wallet", recWallet, "--passphrase-stdin", ...rpcArgs],
      { stdinText: `${recoveryPassphrase}\n` }
    );
  }

  /**
   * H-5: Match bunker.owner_address directly against local `*.recovery.wallet.json` files
   * instead of assuming the active vault owns this global bunker.
   */
  function findLocalRecoveryWalletForAddress(targetAddress) {
    initDirs();
    for (const name of fs.readdirSync(walletsDir)) {
      if (!name.endsWith(".recovery.wallet.json")) continue;
      const fp = path.join(walletsDir, name);
      try {
        const fd = fs.openSync(fp, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
        try {
          const st = fs.fstatSync(fd);
          if (!st.isFile() || st.size > 65_536) continue;
          const buf = Buffer.alloc(st.size);
          let off = 0;
          while (off < st.size) {
            const n = fs.readSync(fd, buf, off, st.size - off, off);
            if (n <= 0) break;
            off += n;
          }
          const w = JSON.parse(buf.slice(0, off).toString("utf8"));
          if (w && w.address === targetAddress) return fp;
        } finally {
          fs.closeSync(fd);
        }
      } catch {
        // skip unreadable wallet
      }
    }
    return null;
  }

  async function executeBunkerUnlock(bunkerId, ownerPassphrase) {
    assertNonEmptyPassphrase(ownerPassphrase, "Cold owner passphrase");
    const safeBunker = validateVaultId(bunkerId);
    const bp = bunkerFile(safeBunker);
    if (!fs.existsSync(bp)) {
      throw new Error(`Paranoid Bunker ${safeBunker} not found`);
    }
    const bunkerStatus = await runCli(cliPath, ["bunker", "status", "--bunker", bp]);
    const recWallet = findLocalRecoveryWalletForAddress(bunkerStatus.owner_address);
    if (!recWallet) {
      throw new Error(
        `No local recovery wallet matches bunker owner address ${bunkerStatus.owner_address}; unlock from your external cold wallet.`
      );
    }
    const settings = loadSettings();
    const rpcArgs =
      settings.rpcUrls && settings.rpcUrls.length > 0
        ? ["--noid-rpc-file", ensureRpcFile(settings)]
        : [];
    return runCli(
      cliPath,
      ["bunker", "unlock", "--bunker", bp, "--wallet", recWallet, "--passphrase-stdin", ...rpcArgs],
      { stdinText: `${ownerPassphrase}\n` }
    );
  }

  async function simulateAttack(vaultId, triggerTripwire = false) {
    const safeVault = validateVaultId(vaultId);
    const args = ["simulate-attack", "--vault", vaultFile(safeVault)];
    if (triggerTripwire) args.push("--trigger-tripwire");
    const rep = await runCli(cliPath, args);
    try {
      const client = createAlertClient(alertsConfigPath);
      await client.sendAlert({
        type: "blocked_attack",
        simulated: true,
        vault_id: safeVault,
        block_code: rep.block_code,
        tripwire_triggered: Boolean(rep.tripwire_triggered),
        amount_noid: formatMicroToNoid(rep.attempted_micronoid),
        detail: rep.detail,
      });
    } catch {
      // non-fatal alert
    }
    return {
      ...rep,
      attempted_noid: formatMicroToNoid(rep.attempted_micronoid),
    };
  }

  /**
   * Safe Atomic 1-Click MCP Auto-Installer (Claude Desktop & Cursor — H-4 Hardened):
   * - Strictly allowlists clientKey ("claudeDesktop" | "cursor")
   * - Fails closed if no vault exists yet (`!syncMcpHostConfig()`)
   * - Reads target via single O_NOFOLLOW fd + fstatSync (zero symlink TOCTOU)
   * - Strips prototype-pollution keys, preserves all other MCP servers, saves timestamped .bak
   * - Writes atomically WITHOUT mutating third-party parent directory ACLs/permissions!
   */
  function resolveMcpClientConfigPath(clientKey) {
    const home = os.homedir();
    if (clientKey === "claudeDesktop") {
      if (process.platform === "darwin") {
        return path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json");
      }
      if (process.platform === "win32") {
        return path.join(process.env.APPDATA || path.join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json");
      }
      return path.join(home, ".config", "Claude", "claude_desktop_config.json");
    }
    if (clientKey === "cursor") {
      return path.join(home, ".cursor", "mcp.json");
    }
    throw new Error("1-click auto-install supports only Claude Desktop and Cursor");
  }

  function writeAtomicThirdPartyJson(filePath, text) {
    const tmp = `${filePath}.tmp-${crypto.randomBytes(8).toString("hex")}`;
    const data = Buffer.from(text, "utf8");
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

  function stripProtoKeys(obj) {
    const clean = {};
    for (const k of Object.keys(obj)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      clean[k] = obj[k];
    }
    return clean;
  }

  function installMcpClient(clientKey, targetPathOverride = null) {
    if (clientKey !== "claudeDesktop" && clientKey !== "cursor") {
      throw new Error("Unsupported MCP client for auto-install (use Claude Desktop or Cursor)");
    }
    const hostCfg = syncMcpHostConfig();
    if (!hostCfg) {
      throw new Error("Create or restore a vault before installing MCP client configuration.");
    }
    const targetPath = targetPathOverride ? path.resolve(targetPathOverride) : resolveMcpClientConfigPath(clientKey);
    const parentDir = path.dirname(targetPath);
    fs.mkdirSync(parentDir, { recursive: true });
    const dst = fs.lstatSync(parentDir);
    if (dst.isSymbolicLink() || !dst.isDirectory()) {
      throw new Error("Refusing symlink parent directory for MCP config");
    }

    let existingObj = {};
    let backupPath = null;
    let rawText = null;
    try {
      const targetLst = fs.lstatSync(targetPath);
      if (targetLst.isSymbolicLink()) {
        throw new Error("Refusing symlink MCP config file");
      }
      if (!targetLst.isFile()) {
        throw new Error("Refusing non-regular MCP config file");
      }
      const fd = fs.openSync(targetPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
      try {
        const st = fs.fstatSync(fd);
        if (!st.isFile()) {
          throw new Error("Refusing non-regular MCP config file");
        }
        if (st.size > 1_048_576) {
          throw new Error("Existing MCP config exceeds 1 MiB safety limit");
        }
        if (process.platform !== "win32") {
          if (st.nlink > 1) throw new Error("Refusing hardlinked MCP config file");
          if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
            throw new Error("Refusing MCP config file owned by another user");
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
    } catch (e) {
      if (e && e.code === "ENOENT") {
        rawText = null;
      } else if (e && e.code === "ELOOP") {
        throw new Error("Refusing symlink MCP config file");
      } else {
        throw e;
      }
    }

    if (rawText !== null) {
      if (rawText.trim().length > 0) {
        let parsed;
        try {
          parsed = JSON.parse(rawText);
        } catch {
          throw new Error("Existing MCP config contains invalid JSON; refusing to overwrite (use Copy JSON instead).");
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("Existing MCP config root must be a JSON object");
        }
        existingObj = stripProtoKeys(parsed);
      }
      backupPath = `${targetPath}.bak-${Date.now()}`;
      writeAtomicThirdPartyJson(backupPath, rawText);
    }

    const snippets = generateClientSnippets({
      serverPath: mcpServerPath,
      configPath: mcpHostConfigPath,
    });
    const entry = JSON.parse(snippets.claudeDesktop.json).mcpServers["noid-ai-wallet"];
    const nextServers =
      existingObj.mcpServers && typeof existingObj.mcpServers === "object" && !Array.isArray(existingObj.mcpServers)
        ? stripProtoKeys(existingObj.mcpServers)
        : {};
    nextServers["noid-ai-wallet"] = entry;
    const merged = { ...existingObj, mcpServers: nextServers };
    writeAtomicThirdPartyJson(targetPath, `${JSON.stringify(merged, null, 2)}\n`);
    return {
      ok: true,
      client: clientKey,
      configPath: targetPath,
      backupPath,
    };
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
    executeEscrowColdRefund,
    executeSubscriptionColdCancel,
    executeBunkerUnlock,
    simulateAttack,
    resolveMcpClientConfigPath,
    installMcpClient,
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
