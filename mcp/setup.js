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
 *   node mcp/setup.js --data-dir ~/.noid-agent --recovery-key <cold_o1_addr> \
 *     [--vault-id agent-01] [--budget-noid 50] [--period-blocks 2880] [--reserve-noid 10] \
 *     [--start-height 300000] [--duration-days 30] [--rpc http://127.0.0.1:9601]
 */

const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const https = require("https");
const os = require("os");
const path = require("path");

const { createDesktopBridge } = require("../desktop/lib/bridge");
const { generateClientSnippets } = require("./lib/config-snippets");
const { sanitizeForLlm } = require("./lib/policy-daemon");
const {
  validateRpcEndpoints,
  NOID_SKEW_MAX,
  MIN_PERIOD_BLOCKS,
  MAX_PERIOD_BLOCKS,
  MAX_RECOVERY_SPAN_BLOCKS,
  maxPlausibleTipHeight,
} = require("./lib/remote");

const MIN_V2_1_HEIGHT = 279_370;
const DEFAULT_PUBLIC_RPCS = Object.freeze([
  "https://rpc1.no1dwallet.tech",
  "https://rpc2.no1dwallet.tech",
]);

function readSecretFile0600(fp) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(fp, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size === 0 || st.size > 4096) {
      throw new Error("backup passphrase file must be a non-empty regular file <= 4096 bytes");
    }
    if (process.platform !== "win32") {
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
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    const val = buf.slice(0, off).toString("utf8").trim();
    if (val.length < 12) {
      throw new Error("backup passphrase must be at least 12 characters");
    }
    return val;
  } finally {
    fs.closeSync(fd);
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
    else if (a === "--rpc") out.rpcs.push(nextArg(argv, i++, a));
    else if (a === "-h" || a === "--help") {
      process.stdout.write(
        "Usage: node mcp/setup.js --data-dir <dir> --recovery-key <cold_o1_addr> [--start-height <tip> | --rpc <url>] [--backup-passphrase-file <0600_file>] [--budget-noid 50] [--period-blocks 2880] [--reserve-noid 10]\n"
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

function resolveDefaultCli() {
  const bin = process.platform === "win32" ? "noid-vault-cli.exe" : "noid-vault-cli";
  const candidates = [
    path.resolve(__dirname, "..", "target", "release", bin),
    path.resolve(__dirname, "..", "bin", bin),
    path.resolve(__dirname, "..", "target", "debug", bin),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return candidates[0];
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
  const cliPath = opts.cliPath || resolveDefaultCli();
  const mcpServerPath = path.resolve(__dirname, "server.js");
  const vaultId = opts.vaultId || "agent-01";
  const bridge = createDesktopBridge({
    dataDir: path.resolve(opts.dataDir),
    cliPath,
    mcpServerPath,
    fastKdfForTests: Boolean(opts.fastKdf),
  });

  // H-4: Fail closed BEFORE modifying settings.json / mcp-host.json if vault already exists!
  const targetVaultPath = path.join(bridge.paths.vaultsDir, `${vaultId}.vault.json`);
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

  let backupPassphrase;
  let backupPassphraseGenerated = false;
  if (opts.backupPassphraseFile) {
    backupPassphrase = readSecretFile0600(opts.backupPassphraseFile);
  } else {
    // Headless fallback: isolated 256-bit passphrase stored only in 0600 auto-backup.pass;
    // operator should copy .no1dbackup AND securely store an external passphrase via --backup-passphrase-file.
    backupPassphrase = crypto.randomBytes(24).toString("hex");
    backupPassphraseGenerated = true;
  }

  const created = await bridge.createAgentVault({
    vaultId,
    label: opts.label || "Autonomous AI Agent",
    budgetNoid: opts.budgetNoid || "50",
    reserveNoid: opts.reserveNoid || "10",
    startHeight,
    periodBlocks,
    recoverAt,
    recoveryKey: opts.recoveryKey,
    backupPassphrase,
    enableMcpSigning: true,
    enableAutoBackupRefresh: true,
  });

  // Defer RPC settings persistence until AFTER vault creation succeeds (preserving existing settings on failure).
  if (effectiveRpcs.length > 0) {
    const existingSettings = bridge.loadSettings();
    bridge.saveSettings({
      ...existingSettings,
      rpcUrls: effectiveRpcs,
      activeVaultId: created.vaultId,
    });
  }

  const snippets = generateClientSnippets({
    serverPath: mcpServerPath,
    configPath: bridge.paths.mcpHostConfigPath,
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
    backup_warning: backupPassphraseGenerated
      ? "Auto-generated backup passphrase is stored only on this host. For offline disaster recovery, re-export .no1dbackup with your own passphrase or pass --backup-passphrase-file."
      : null,
    mcp_config_path: bridge.paths.mcpHostConfigPath,
    mcp_server_entry: JSON.parse(snippets.claudeDesktop.json).mcpServers["noid-ai-wallet"],
    doctor_command: snippets.cliQuickTest,
  };
}

if (require.main === module) {
  runBootstrap(parseArgs(process.argv.slice(2)))
    .then((res) => {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    })
    .catch((err) => {
      process.stderr.write(`noid-ai-wallet setup error: ${sanitizeForLlm(err.message || String(err))}\n`);
      process.exit(1);
    });
}

module.exports = { runBootstrap };
