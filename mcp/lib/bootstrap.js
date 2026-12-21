"use strict";
/**
 * Self-contained headless vault provisioner for `noid-ai-wallet-mcp` (`mcp/setup.js`).
 *
 * Security invariants (mirrors `desktop/lib/bridge.js` with zero Electron/desktop imports):
 * - Private 0700 directories on Unix, strict owner-only Windows DACLs via `winacl.js`.
 * - Atomic 0600 file writes (`O_CREAT | O_EXCL | O_NOFOLLOW`, `fsync`, rename).
 * - Strict hot/cold separation: cold recovery address stays external (never generated/held hot).
 * - Rolls back all partially created files if vault creation or backup verification fails.
 * - Spawns `noid-vault-cli` with `shell: false` and `buildMinimalCliEnv()`.
 */

const { execFile } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { parseNoidToMicro } = require("./amount");
const { buildMinimalCliEnv } = require("./cli-env");
const { sha256File } = require("./cli-resolver");
const {
  validateRpcEndpoints,
  CHECKPOINT,
  MIN_PERIOD_BLOCKS,
  MAX_PERIOD_BLOCKS,
  MAX_RECOVERY_SPAN_BLOCKS,
  maxPlausibleTipHeight,
} = require("./remote");
const winacl = require("./winacl");

const MAX_STDOUT = 4 * 1024 * 1024;
const CLI_TIMEOUT_MS = 60_000;

function ensurePrivateDir(dir) {
  if (process.platform === "win32") {
    winacl.makeOwnerOnlyDir(dir);
    return;
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new Error(`refusing symlink or non-directory path: ${dir}`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(`private directory owner uid mismatch: ${dir}`);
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
    throw new Error(`private directory failed ownership or 0700 mode check: ${dir}`);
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

function validateVaultId(id) {
  if (typeof id !== "string" || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) {
    throw new Error("Vault ID must be lowercase letters, numbers, '-' or '_' (1-64 chars)");
  }
  return id;
}

function createHeadlessStore({
  dataDir,
  cliPath,
  persistCliPath = null,
  cliSha256 = null,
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

  const vaultFile = (id) => path.join(vaultsDir, `${validateVaultId(id)}.vault.json`);
  const spendingWalletFile = (id) => path.join(walletsDir, `${validateVaultId(id)}.spending.wallet.json`);
  const backupFile = (id) => path.join(backupsDir, `${validateVaultId(id)}.no1dbackup`);
  const hotPassFileFor = (id) => path.join(walletsDir, `${validateVaultId(id)}.hot.pass`);
  const autoBackupPassFileFor = (id) => path.join(backupsDir, `${validateVaultId(id)}.auto-backup.pass`);

  function listVaultIds() {
    initDirs();
    return fs
      .readdirSync(vaultsDir)
      .filter((n) => n.endsWith(".vault.json"))
      .map((n) => n.slice(0, -".vault.json".length))
      .filter((id) => /^[a-z0-9][a-z0-9_-]{0,63}$/.test(id))
      .sort();
  }

  function loadSettings() {
    initDirs();
    if (!fs.existsSync(settingsPath)) {
      return { rpcUrls: ["http://127.0.0.1:9601"], activeVaultId: null, backupPassphraseFileRef: null };
    }
    try {
      const s = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
      return {
        rpcUrls: Array.isArray(s.rpcUrls) ? s.rpcUrls : ["http://127.0.0.1:9601"],
        activeVaultId:
          typeof s.activeVaultId === "string" && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(s.activeVaultId)
            ? s.activeVaultId
            : null,
        backupPassphraseFileRef:
          typeof s.backupPassphraseFileRef === "string" && s.backupPassphraseFileRef.trim()
            ? path.resolve(s.backupPassphraseFileRef.trim())
            : null,
      };
    } catch {
      return { rpcUrls: ["http://127.0.0.1:9601"], activeVaultId: null, backupPassphraseFileRef: null };
    }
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
    const refBakPass =
      typeof settings.backupPassphraseFileRef === "string" &&
      settings.backupPassphraseFileRef.trim() &&
      fs.existsSync(settings.backupPassphraseFileRef.trim())
        ? path.resolve(settings.backupPassphraseFileRef.trim())
        : null;
    const poolIds = [active];

    const resolvedCliSha256 =
      cliSha256 || (cliPath && fs.existsSync(cliPath) ? sha256File(cliPath) : null);

    const hostCfg = {
      cliPath: persistCliPath === "auto" ? "auto" : path.resolve(cliPath),
      ...(resolvedCliSha256 ? { cliSha256: resolvedCliSha256 } : {}),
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
          backupPassphraseFile: fs.existsSync(abp) ? abp : id === active ? refBakPass : null,
        };
      }),
      spendingWalletPath: fs.existsSync(spendingWalletFile(active)) ? spendingWalletFile(active) : null,
      passphraseFile: fs.existsSync(hotPassPath) ? hotPassPath : null,
      rpcUrls: settings.rpcUrls || [],
      rpcFile: settings.rpcUrls && settings.rpcUrls.length > 0 ? rpcFilePath : null,
      backupPath: backupFile(active),
      backupOut: backupFile(active),
      backupPassphraseFile: fs.existsSync(autoBakPassPath) ? autoBakPassPath : refBakPass,
      contractsDir,
      alertsConfigPath,
      approvalDir: approvalsDir,
      approvalTimeoutMs: 120_000,
    };
    writeAtomic0600(mcpHostConfigPath, JSON.stringify(hostCfg, null, 2));
    return hostCfg;
  }

  function saveSettings(rawNext) {
    initDirs();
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
    let backupPassphraseFileRef = null;
    if (rawNext && rawNext.backupPassphraseFileRef !== undefined) {
      backupPassphraseFileRef =
        typeof rawNext.backupPassphraseFileRef === "string" && rawNext.backupPassphraseFileRef.trim()
          ? path.resolve(rawNext.backupPassphraseFileRef.trim())
          : null;
    } else if (fs.existsSync(settingsPath)) {
      try {
        const prev = JSON.parse(fs.readFileSync(settingsPath, "utf8"));
        if (typeof prev.backupPassphraseFileRef === "string" && prev.backupPassphraseFileRef.trim()) {
          backupPassphraseFileRef = path.resolve(prev.backupPassphraseFileRef.trim());
        }
      } catch {
        // ignore unreadable prior settings
      }
    }
    const clean = { rpcUrls, activeVaultId, backupPassphraseFileRef };
    writeAtomic0600(settingsPath, JSON.stringify(clean, null, 2));
    writeAtomic0600(rpcFilePath, JSON.stringify(rpcUrls, null, 2));
    syncMcpHostConfig(clean);
    return clean;
  }

  async function createAgentVault(req) {
    initDirs();
    const vaultId = validateVaultId(req.vaultId || `agent-${crypto.randomBytes(3).toString("hex")}`);
    const label = String(req.label || "AI Agent Vault").trim().slice(0, 64);

    const backupPassphrase = String(req.backupPassphrase || "");
    if (backupPassphrase.length < 8) {
      throw new Error("Backup passphrase must be at least 8 characters to protect your encrypted .no1dbackup archive");
    }

    const recoveryAddress = String(req.recoveryKey || "").trim();
    if (!recoveryAddress) {
      throw new Error("Headless bootstrap strictly requires an external --recovery-key <cold_o1_addr>");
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
    const hotPassPath = hotPassFileFor(vaultId);
    const autoBakPassPath = autoBackupPassFileFor(vaultId);
    const vPath = vaultFile(vaultId);
    const bPath = backupFile(vaultId);

    const createdFiles = [];
    try {
      const hotSessionPass = crypto.randomBytes(32).toString("hex");
      const spendKeyRes = await runCli(
        cliPath,
        ["keygen", "--role", "spending", "--out", spendPath, "--passphrase-stdin", ...kdfFlag],
        { stdinText: `${hotSessionPass}\n` }
      );
      createdFiles.push(spendPath);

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

      if (req.enableMcpSigning !== false) {
        writeAtomic0600(hotPassPath, `${hotSessionPass}\n`);
        createdFiles.push(hotPassPath);
      }
      if (req.enableAutoBackupRefresh !== false) {
        writeAtomic0600(autoBakPassPath, `${backupPassphrase}\n`);
        createdFiles.push(autoBakPassPath);
      }

      const settings = loadSettings();
      settings.activeVaultId = vaultId;
      if (req.backupPassphraseFileRef !== undefined) {
        settings.backupPassphraseFileRef =
          typeof req.backupPassphraseFileRef === "string" && req.backupPassphraseFileRef.trim()
            ? path.resolve(req.backupPassphraseFileRef.trim())
            : null;
      }
      saveSettings(settings);

      return {
        ok: true,
        vaultId,
        label,
        depositAddress: created.root_address,
        recoveryAddress,
        generatedRecoveryWallet: false,
        openingSha256: created.opening_sha256,
        backupPath: bPath,
        backupVerified: Boolean(created.backup && created.backup.ok),
        sanity: created.sanity,
      };
    } catch (err) {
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

  return {
    paths: {
      rootDir,
      vaultsDir,
      bunkersDir,
      contractsDir,
      walletsDir,
      backupsDir,
      approvalsDir,
      rpcFilePath,
      alertsConfigPath,
      mcpHostConfigPath,
    },
    loadSettings,
    saveSettings,
    createAgentVault,
  };
}

module.exports = {
  ensurePrivateDir,
  writeAtomic0600,
  createHeadlessStore,
};
