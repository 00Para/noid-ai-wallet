#!/usr/bin/env node
"use strict";
/**
 * Zero-Touch Autonomous AI Agent Bootstrap (`mcp/setup.js`).
 *
 * Enables any AI agent (Claude Code, OpenClaw, Cursor, Antigravity, headless Docker bot) to
 * self-provision a Parano1d L1 guarded wallet + `.no1dbackup` + `mcp-host.json` in ONE command
 * with zero GUI clicking, while STILL preserving cold-key separation (the cold recovery address
 * belongs to the human owner and its private key is never generated/held by the hot agent).
 *
 * Usage:
 *   npx -y @00para/noid-ai-wallet-mcp@1.0.3 setup --data-dir ~/.noid-agent --recovery-key <cold_o1_addr> \
 *     [--vault-id agent-01] [--budget-noid 50] [--period-blocks 2880] [--reserve-noid 10] \
 *     [--start-height 300000] [--duration-days 30] [--rpc http://127.0.0.1:9601]
 *   npx -y @00para/noid-ai-wallet-mcp@1.0.3 repin [--config ~/.noid-agent/mcp-host.json] [--cli-path <bin|auto>]
 */

const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const https = require("https");
const os = require("os");
const path = require("path");

const { createHeadlessStore, writeAtomic0600 } = require("./lib/bootstrap");
const { resolveVaultCliBinary, isUsableBinary, sha256File } = require("./lib/cli-resolver");
const { generateClientSnippets } = require("./lib/config-snippets");
const { sanitizeForLlm } = require("./lib/policy-daemon");
const winacl = require("./lib/winacl");
const {
  validateRpcEndpoints,
  NOID_SKEW_MAX,
  MIN_PERIOD_BLOCKS,
  MAX_PERIOD_BLOCKS,
  MAX_RECOVERY_SPAN_BLOCKS,
  maxPlausibleTipHeight,
} = require("./lib/remote");

const MCP_PACKAGE_SPEC = `@00para/noid-ai-wallet-mcp@${require("./package.json").version}`;
const MIN_V2_1_HEIGHT = 279_370;
const DEFAULT_PUBLIC_RPCS = Object.freeze([
  "https://rpc1.no1dwallet.tech",
  "https://rpc2.no1dwallet.tech",
]);

function readSecretFile0600(fp, opts = {}) {
  const platform = opts.platform || process.platform;
  const fsMod = opts.fs || fs;
  const winaclMod = opts.winacl || winacl;
  const resolvedFp = path.resolve(fp);
  // M-4: On Windows, reject symlink/reparse point files and verify owner-only parent directory ACL.
  if (platform === "win32") {
    const fileSt = fsMod.lstatSync(resolvedFp);
    if (fileSt.isSymbolicLink() || !fileSt.isFile()) {
      throw new Error("backup passphrase file must be a regular file (symlinks/reparse points refused)");
    }
    const acl = winaclMod.checkOwnerOnly(path.dirname(resolvedFp));
    if (!acl || !acl.ok) {
      throw new Error(`backup passphrase directory is not owner-only: ${(acl && acl.why) || "unknown"}`);
    }
  }
  const flags = fsMod.constants.O_RDONLY | (fsMod.constants.O_NOFOLLOW || 0);
  const fd = fsMod.openSync(resolvedFp, flags);
  try {
    const st = fsMod.fstatSync(fd);
    if (!st.isFile() || st.size === 0 || st.size > 4096) {
      throw new Error("backup passphrase file must be a non-empty regular file <= 4096 bytes");
    }
    if (platform !== "win32") {
      if (st.nlink > 1 || (st.mode & 0o077) !== 0) {
        throw new Error("backup passphrase file must be mode 0600");
      }
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
        throw new Error("backup passphrase file owner uid mismatch");
      }
    }
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fsMod.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    const val = buf.slice(0, off).toString("utf8").trim();
    if (val.length < 12) {
      throw new Error("backup passphrase must be at least 12 characters");
    }
    return val;
  } finally {
    fsMod.closeSync(fd);
  }
}

function queryTipHeight(rpcUrl) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(rpcUrl);
    const mod = parsed.protocol === "https:" ? https : http;
    const body = Buffer.from(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "paranoid_blockCount", params: [] }),
      "utf8"
    );
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: "POST",
        timeout: 5_000,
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
            if (!Number.isInteger(h) || h < MIN_V2_1_HEIGHT || h > maxTip) {
              return reject(new Error(`RPC returned implausible blockCount (${h}; expected ${MIN_V2_1_HEIGHT}..${maxTip})`));
            }
            resolve(h);
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error("RPC blockCount timed out")));
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

function nextArg(argv, i, flag) {
  if (i + 1 >= argv.length || argv[i + 1] === undefined) {
    throw new Error(`Missing value for ${flag}`);
  }
  return argv[i + 1];
}

function parsePositiveInt(raw, flag) {
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`${flag} must be a positive integer`);
  }
  return n;
}

function expandHomePath(p) {
  if (typeof p === "string" && (p.startsWith("~/") || p.startsWith("~\\"))) {
    return path.join(os.homedir(), p.slice(2));
  }
  return p;
}

function parseArgs(argv) {
  const out = {
    rpcs: [],
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--data-dir") out.dataDir = expandHomePath(nextArg(argv, i++, a));
    else if (a === "--vault-id") out.vaultId = nextArg(argv, i++, a);
    else if (a === "--label") out.label = nextArg(argv, i++, a);
    else if (a === "--recovery-key") out.recoveryKey = nextArg(argv, i++, a);
    else if (a === "--budget-noid") out.budgetNoid = nextArg(argv, i++, a);
    else if (a === "--period-blocks") out.periodBlocks = parsePositiveInt(nextArg(argv, i++, a), a);
    else if (a === "--reserve-noid") out.reserveNoid = nextArg(argv, i++, a);
    else if (a === "--start-height") out.startHeight = parsePositiveInt(nextArg(argv, i++, a), a);
    else if (a === "--duration-days") out.durationDays = parsePositiveInt(nextArg(argv, i++, a), a);
    else if (a === "--backup-passphrase-file") out.backupPassphraseFile = expandHomePath(nextArg(argv, i++, a));
    else if (a === "--enable-auto-backup-refresh") out.enableAutoBackupRefresh = true;
    else if (a === "--cli-path") out.cliPath = expandHomePath(nextArg(argv, i++, a));
    else if (a === "--rpc") out.rpcs.push(nextArg(argv, i++, a));
    else if (a === "-h" || a === "--help") {
      process.stdout.write(
        `Usage: ${MCP_PACKAGE_SPEC} setup --data-dir <dir> --recovery-key <cold_o1_addr> [--start-height <tip> | --rpc <url>] [--cli-path <bin>] [--backup-passphrase-file <0600_file>] [--enable-auto-backup-refresh] [--budget-noid 50] [--period-blocks 2880] [--reserve-noid 10]\n`
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }
  if (!out.dataDir) throw new Error("Missing required --data-dir <path>");
  if (!out.recoveryKey) {
    throw new Error(
      "Missing required --recovery-key <cold_o1_addr> (cold owner address for L1 recovery custody)"
    );
  }
  return out;
}

function resolveDefaultCli(explicitCliPath) {
  const res = resolveVaultCliBinary({ cliPath: explicitCliPath });
  return res;
}

function defaultRpcsFromEnv() {
  const raw = String(process.env.NOID_DEFAULT_RPCS || "").trim();
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

async function runBootstrap(opts) {
  const resolvedCli = resolveDefaultCli(opts.cliPath);
  const cliPath = opts.cliPath || (resolvedCli.found ? resolvedCli.path : null);
  const mcpServerPath = path.resolve(__dirname, "server.js");
  const vaultId = opts.vaultId || "agent-01";
  const resolvedDataDir = path.resolve(opts.dataDir);
  const vaultsDir = path.join(resolvedDataDir, "vaults");

  // H-4: Fail closed BEFORE touching settings.json / mcp-host.json if vault already exists!
  const targetVaultPath = path.join(vaultsDir, `${vaultId}.vault.json`);
  if (fs.existsSync(targetVaultPath)) {
    throw new Error(`Vault '${vaultId}' already exists in ${opts.dataDir}; refusing to overwrite.`);
  }

  const envRpcs = defaultRpcsFromEnv();
  const effectiveRpcs =
    opts.rpcs && opts.rpcs.length > 0
      ? opts.rpcs
      : envRpcs.length > 0
      ? envRpcs
      : opts.startHeight
      ? []
      : [...DEFAULT_PUBLIC_RPCS];

  // Fail closed on invalid RPC configs (e.g. single remote https://) BEFORE writing any vault files.
  if (effectiveRpcs.length > 0) {
    const rpcErr = validateRpcEndpoints(effectiveRpcs);
    if (rpcErr) {
      throw new Error(rpcErr);
    }
  }

  let startHeight = opts.startHeight;
  if (!startHeight && effectiveRpcs.length > 0) {
    const hA = await queryTipHeight(effectiveRpcs[0]);
    if (effectiveRpcs.length === 2) {
      const hB = await queryTipHeight(effectiveRpcs[1]);
      if (Math.abs(hA - hB) > NOID_SKEW_MAX) {
        throw new Error(`Dual-RPC tip skew too large (${hA} vs ${hB}); refusing start_height.`);
      }
      startHeight = Math.min(hA, hB);
    } else {
      startHeight = hA;
    }
  }
  const maxTip = maxPlausibleTipHeight();
  if (!Number.isInteger(startHeight) || startHeight < MIN_V2_1_HEIGHT || startHeight > maxTip) {
    throw new Error(
      `Invalid --start-height (${startHeight}); expected integer in ${MIN_V2_1_HEIGHT}..${maxTip} (or reachable --rpc).`
    );
  }
  const periodBlocks = opts.periodBlocks || 2880;
  if (!Number.isInteger(periodBlocks) || periodBlocks < MIN_PERIOD_BLOCKS || periodBlocks > MAX_PERIOD_BLOCKS) {
    throw new Error(`--period-blocks must be between ${MIN_PERIOD_BLOCKS} and ${MAX_PERIOD_BLOCKS}`);
  }
  const durationDays = opts.durationDays || 30;
  if (!Number.isInteger(durationDays) || durationDays < 1 || durationDays > 3650) {
    throw new Error("--duration-days must be between 1 and 3650");
  }
  const recoverAt = startHeight + durationDays * 2880;
  if (recoverAt - startHeight > MAX_RECOVERY_SPAN_BLOCKS) {
    throw new Error(`Recovery span exceeds maximum (${MAX_RECOVERY_SPAN_BLOCKS} blocks)`);
  }

  if (!cliPath || !isUsableBinary(cliPath)) {
    throw new Error(resolvedCli.hint || "noid-vault-cli binary not found or symlinked");
  }

  const cliSha256 = sha256File(cliPath);
  const persistCliPath = !opts.cliPath && resolvedCli.source === "optional_dependency" ? "auto" : null;
  const store = createHeadlessStore({
    dataDir: resolvedDataDir,
    cliPath,
    persistCliPath,
    cliSha256,
    fastKdfForTests: Boolean(opts.fastKdf),
  });

  let backupPassphrase;
  let backupPassphraseGenerated = false;
  let enableAutoBackupRefresh = true;
  let backupWarning = null;
  if (opts.backupPassphraseFile) {
    backupPassphrase = readSecretFile0600(opts.backupPassphraseFile);
    // M-6: Never silently copy an operator's offline backup passphrase onto the hot host.
    enableAutoBackupRefresh = Boolean(opts.enableAutoBackupRefresh);
    if (enableAutoBackupRefresh) {
      backupWarning =
        "WARNING: --enable-auto-backup-refresh copied your --backup-passphrase-file contents to this hot host's backups/ directory (0600). Use a dedicated host-only backup passphrase instead of your offline cold passphrase.";
      process.stderr.write(`noid-ai-wallet setup warning: ${backupWarning}\n`);
    } else {
      backupWarning =
        "Offline --backup-passphrase-file was NOT copied to backups/; mcp-host.json references that 0600 file path directly for mandatory pre-broadcast .no1dbackup refreshes.";
    }
  } else {
    // Headless fallback: isolated 256-bit passphrase stored only in 0600 auto-backup.pass;
    // operator should copy .no1dbackup AND securely store an external passphrase via --backup-passphrase-file.
    backupPassphrase = crypto.randomBytes(24).toString("hex");
    backupPassphraseGenerated = true;
    backupWarning =
      "Auto-generated backup passphrase is stored only on this host. For offline disaster recovery, re-export .no1dbackup with your own passphrase or pass --backup-passphrase-file.";
  }

  const created = await store.createAgentVault({
    vaultId,
    label: opts.label || "Autonomous AI Agent",
    budgetNoid: opts.budgetNoid || "50",
    reserveNoid: opts.reserveNoid || "10",
    startHeight,
    periodBlocks,
    recoverAt,
    recoveryKey: opts.recoveryKey,
    backupPassphrase,
    backupPassphraseFileRef:
      opts.backupPassphraseFile && !enableAutoBackupRefresh
        ? path.resolve(opts.backupPassphraseFile)
        : null,
    enableMcpSigning: true,
    enableAutoBackupRefresh,
  });

  // Defer RPC settings persistence until AFTER vault creation succeeds (preserving existing settings on failure).
  const existingSettings = store.loadSettings();
  store.saveSettings({
    ...existingSettings,
    rpcUrls: effectiveRpcs,
    activeVaultId: created.vaultId,
  });

  // Ensure backupOut + backupPassphraseFile are ALWAYS persisted in mcp-host.json so the daemon
  // passes --backup-out and --backup-passphrase-file before every broadcast (without copying offline secrets).
  try {
    const hostCfgPath = store.paths.mcpHostConfigPath;
    if (fs.existsSync(hostCfgPath)) {
      const hostCfg = JSON.parse(fs.readFileSync(hostCfgPath, "utf8"));
      const resolvedBakOut = hostCfg.backupPath || created.backupPath;
      const resolvedBakPass =
        hostCfg.backupPassphraseFile ||
        (opts.backupPassphraseFile && !enableAutoBackupRefresh
          ? path.resolve(opts.backupPassphraseFile)
          : null);
      hostCfg.backupPath = resolvedBakOut;
      hostCfg.backupOut = resolvedBakOut;
      if (resolvedBakPass) {
        hostCfg.backupPassphraseFile = resolvedBakPass;
        if (Array.isArray(hostCfg.shardConfigs)) {
          hostCfg.shardConfigs = hostCfg.shardConfigs.map((sc) =>
            sc && sc.vaultId === created.vaultId
              ? { ...sc, backupPath: resolvedBakOut, backupPassphraseFile: resolvedBakPass }
              : sc
          );
        }
      }
      writeAtomic0600(hostCfgPath, JSON.stringify(hostCfg, null, 2));
    }
  } catch {
    // Non-fatal fallback; bootstrap already wrote mcp-host.json.
  }

  const snippets = generateClientSnippets({
    serverPath: mcpServerPath,
    configPath: store.paths.mcpHostConfigPath,
  });

  return {
    ok: true,
    vault_id: created.vaultId,
    deposit_address: created.depositAddress,
    recovery_address: created.recoveryAddress,
    start_height: startHeight,
    recover_at: recoverAt,
    backup_path: created.backupPath,
    backup_verified: created.backupVerified,
    auto_backup_refresh: enableAutoBackupRefresh,
    cli_sha256: cliSha256,
    backup_warning: backupWarning,
    mcp_config_path: store.paths.mcpHostConfigPath,
    mcp_server_entry: JSON.parse(snippets.claudeDesktop.json).mcpServers["noid-ai-wallet"],
    npx_mcp_entry: {
      command: "npx",
      args: ["-y", MCP_PACKAGE_SPEC, "--config", store.paths.mcpHostConfigPath],
    },
    doctor_command: snippets.cliQuickTest,
  };
}

function parseRepinArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--config") out.configPath = expandHomePath(nextArg(argv, i++, a));
    else if (a === "--cli-path") {
      const val = nextArg(argv, i++, a);
      out.cliPath = val === "auto" ? "auto" : expandHomePath(val);
    } else if (a === "-h" || a === "--help") {
      process.stdout.write(
        `Usage: ${MCP_PACKAGE_SPEC} repin [--config <host-config.json>] [--cli-path <bin|auto>]\n`
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }
  if (!out.configPath) {
    out.configPath =
      process.env.NOID_MCP_CONFIG && process.env.NOID_MCP_CONFIG.trim()
        ? expandHomePath(process.env.NOID_MCP_CONFIG.trim())
        : path.join(os.homedir(), ".noid-agent", "mcp-host.json");
  }
  return out;
}

function runRepin(opts, deps = {}) {
  const platform = deps.platform || process.platform;
  const fsMod = deps.fs || fs;
  const winaclMod = deps.winacl || winacl;
  const resolvedConfigPath = path.resolve(opts.configPath);
  const parentDir = path.dirname(resolvedConfigPath);
  const parentSt = fsMod.lstatSync(parentDir);
  if (parentSt.isSymbolicLink() || !parentSt.isDirectory()) {
    throw new Error("host config parent directory must be a real non-symlink directory");
  }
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
  if (!cfg || typeof cfg !== "object" || !cfg.vaultPath || typeof cfg.vaultPath !== "string") {
    throw new Error("host config must be a valid JSON object containing vaultPath");
  }
  const requestedCliPath =
    opts.cliPath !== undefined && opts.cliPath !== null && opts.cliPath !== ""
      ? opts.cliPath
      : cfg.cliPath;
  const resolved = resolveVaultCliBinary({
    cliPath: requestedCliPath,
    ...(deps.resolveCliOpts || {}),
  });
  if (!resolved.found || !resolved.path || !isUsableBinary(resolved.path)) {
    throw new Error(resolved.hint || "noid-vault-cli binary not found or symlinked");
  }
  const newSha256 = sha256File(resolved.path);
  const oldSha256 = typeof cfg.cliSha256 === "string" ? cfg.cliSha256 : null;
  const nextCliPath =
    opts.cliPath === "auto"
      ? "auto"
      : opts.cliPath
      ? path.resolve(opts.cliPath)
      : cfg.cliPath;
  const updatedCfg = {
    ...cfg,
    ...(nextCliPath !== undefined ? { cliPath: nextCliPath } : {}),
    cliSha256: newSha256,
  };
  writeAtomic0600(resolvedConfigPath, JSON.stringify(updatedCfg, null, 2));
  return {
    ok: true,
    config_path: resolvedConfigPath,
    cli_path: nextCliPath !== undefined ? nextCliPath : resolved.path,
    cli_source: resolved.source,
    old_cli_sha256: oldSha256,
    cli_sha256: newSha256,
    updated: oldSha256 !== newSha256 || nextCliPath !== cfg.cliPath,
  };
}

function runRepinMain(argv = process.argv.slice(2)) {
  try {
    const res = runRepin(parseRepinArgs(argv));
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } catch (err) {
    process.stderr.write(`noid-ai-wallet repin error: ${sanitizeForLlm(err.message || String(err))}\n`);
    process.exit(1);
  }
}

function runSetupMain(argv = process.argv.slice(2)) {
  return runBootstrap(parseArgs(argv))
    .then((res) => {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    })
    .catch((err) => {
      process.stderr.write(`noid-ai-wallet setup error: ${sanitizeForLlm(err.message || String(err))}\n`);
      process.exit(1);
    });
}

if (require.main === module) {
  runSetupMain();
}

module.exports = {
  runBootstrap,
  runRepin,
  parseArgs,
  parseRepinArgs,
  runSetupMain,
  runRepinMain,
  readSecretFile0600,
  MCP_PACKAGE_SPEC,
};
