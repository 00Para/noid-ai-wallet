#!/usr/bin/env node
"use strict";
/**
 * Drop-in stdio MCP server for NOID AI Wallet.
 * Supports both newline-delimited JSON-RPC (MCP standard stdio) and Content-Length framed messages.
 *
 * Usage:
 *   npx -y @00para/noid-ai-wallet-mcp@1.0.3 [--config /path/to/mcp-host.json] [--doctor]
 *   npx -y @00para/noid-ai-wallet-mcp@1.0.3 setup --data-dir ~/.noid-agent --recovery-key <cold_o1_addr>
 *   npx -y @00para/noid-ai-wallet-mcp@1.0.3 repin [--config ~/.noid-agent/mcp-host.json] [--cli-path <bin|auto>]
 */

const fs = require("fs");
const os = require("os");
const path = require("path");
const { loadHostConfig, createHostDaemon, sanitizeForLlm } = require("./lib/policy-daemon");
const { createMcpHandler, SERVER_INFO } = require("./lib/mcp-protocol");
const { resolveVaultCliBinary } = require("./lib/cli-resolver");

function defaultHostConfigPath() {
  return path.join(os.homedir(), ".noid-agent", "mcp-host.json");
}

function expandHomePath(p) {
  if (typeof p === "string" && (p.startsWith("~/") || p.startsWith("~\\"))) {
    return path.join(os.homedir(), p.slice(2));
  }
  return p;
}

function parseArgs(argv) {
  if (argv[0] === "setup") {
    return { subcommand: "setup", rest: argv.slice(1) };
  }
  if (argv[0] === "repin") {
    return { subcommand: "repin", rest: argv.slice(1) };
  }
  let configPath = null;
  let explicitConfig = false;
  let doctor = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--config") {
      const next = argv[++i];
      if (!next) throw new Error("Missing value for --config");
      configPath = expandHomePath(next);
      explicitConfig = true;
    } else if (a === "--doctor") {
      doctor = true;
    } else if (a === "-v" || a === "--version") {
      process.stdout.write(`${SERVER_INFO.version}\n`);
      process.exit(0);
    } else if (a === "-h" || a === "--help") {
      process.stderr.write(
        "Usage:\n" +
          "  @00para/noid-ai-wallet-mcp [--config <host-config.json>] [--doctor]\n" +
          "  @00para/noid-ai-wallet-mcp setup --data-dir ~/.noid-agent --recovery-key <cold_o1_addr>\n" +
          "  @00para/noid-ai-wallet-mcp repin [--config <host-config.json>] [--cli-path <bin|auto>]\n"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }
  if (!configPath && process.env.NOID_MCP_CONFIG && process.env.NOID_MCP_CONFIG.trim()) {
    configPath = expandHomePath(process.env.NOID_MCP_CONFIG.trim());
    explicitConfig = true;
  }
  return {
    subcommand: null,
    configPath: configPath || defaultHostConfigPath(),
    explicitConfig,
    doctor,
  };
}

/**
 * Unconfigured discovery-only daemon: allows MCP clients and registries to complete
 * `initialize`, `ping`, and `tools/list` cleanly without an existing vault, while
 * failing closed on every `tools/call` with clear non-secret setup instructions.
 */
function createUnconfiguredDaemon() {
  const failClosed = async () => ({
    ok: false,
    status: "unconfigured",
    block_code: "unconfigured",
    message:
      `NOID AI Wallet host config not found. Run \`npx -y @00para/noid-ai-wallet-mcp@${SERVER_INFO.version} setup --data-dir ~/.noid-agent --recovery-key <OWNER_COLD_O1_ADDRESS>\` or pass \`--config <host-config.json>\`.`,
  });
  return {
    walletBalance: failClosed,
    walletPay: failClosed,
    walletPayInvoice: failClosed,
    walletReceiveAddress: failClosed,
    walletReceipts: failClosed,
    walletEscrowCreate: failClosed,
    walletEscrowClaim: failClosed,
    walletEscrowRefund: failClosed,
    walletSubscribe: failClosed,
    walletSubscriptionPull: failClosed,
    walletSubscriptionCancel: failClosed,
    walletContracts: failClosed,
    doctor: async () => {
      const cli = resolveVaultCliBinary();
      return {
        ok: false,
        configured: false,
        cli_found: cli.found,
        cli_source: cli.source,
        message:
          `No mcp-host.json found at default location. Run \`npx -y @00para/noid-ai-wallet-mcp@${SERVER_INFO.version} setup --data-dir ~/.noid-agent --recovery-key <OWNER_COLD_O1_ADDRESS>\` or pass \`--config <path>\`.`,
        ...(cli.found ? {} : { cli_hint: cli.hint }),
      };
    },
  };
}

function loadDaemonOrDiscovery({ configPath, explicitConfig }) {
  const resolvedPath = path.resolve(configPath);
  let lastSig = null;
  let currentDaemon = null;
  let currentConfigured = false;

  function statSignature() {
    try {
      const st = fs.lstatSync(resolvedPath);
      if (st.isSymbolicLink() || !st.isFile()) return null;
      return `${st.ino}:${st.size}:${st.mtimeMs}`;
    } catch (err) {
      if (err && err.code === "ENOENT") return "ENOENT";
      return null;
    }
  }

  function loadNow() {
    try {
      const config = loadHostConfig(resolvedPath);
      currentDaemon = createHostDaemon(config);
      currentConfigured = true;
      lastSig = statSignature();
    } catch (err) {
      // Only allow unconfigured discovery mode when no explicit config was passed AND
      // the default file simply does not exist (never mask bad permissions, symlinks, or invalid JSON).
      if (!explicitConfig && err && err.code === "ENOENT") {
        currentDaemon = createUnconfiguredDaemon();
        currentConfigured = false;
        lastSig = "ENOENT";
        return;
      }
      throw err;
    }
  }

  loadNow();

  // L-9: Reload mcp-host.json whenever its inode/size/mtime changes so switching active vault
  // in Desktop takes effect without restarting the MCP server.
  function getDaemon() {
    const nextSig = statSignature();
    if (nextSig !== lastSig) {
      loadNow();
    }
    return currentDaemon;
  }

  const methodNames = [
    "walletBalance",
    "walletPay",
    "walletPayInvoice",
    "walletReceiveAddress",
    "walletReceipts",
    "walletEscrowCreate",
    "walletEscrowClaim",
    "walletEscrowRefund",
    "walletSubscribe",
    "walletSubscriptionPull",
    "walletSubscriptionCancel",
    "walletContracts",
    "doctor",
  ];
  const reloadingDaemon = {};
  for (const name of methodNames) {
    reloadingDaemon[name] = (...args) => getDaemon()[name](...args);
  }

  return { configured: currentConfigured, daemon: reloadingDaemon };
}

function startStdioLoop(handleMessage, input = process.stdin, output = process.stdout) {
  let buffer = Buffer.alloc(0);
  let useContentLength = false;

  async function processMessage(jsonStr) {
    let parsed;
    try {
      parsed = JSON.parse(jsonStr);
    } catch {
      sendResponse({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }
    const resp = await handleMessage(parsed);
    if (resp) sendResponse(resp);
  }

  function sendResponse(obj) {
    const payload = JSON.stringify(obj);
    if (useContentLength) {
      const len = Buffer.byteLength(payload, "utf8");
      output.write(`Content-Length: ${len}\r\n\r\n${payload}`);
    } else {
      output.write(`${payload}\n`);
    }
  }

  let chain = Promise.resolve();

  input.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8")]);
    if (buffer.length > 2 * 1024 * 1024) {
      buffer = Buffer.alloc(0);
      sendResponse({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Request too large" } });
      return;
    }

    while (buffer.length > 0) {
      const firstLineEnd = buffer.indexOf("\n");
      if (firstLineEnd === -1) break;
      const firstLine = buffer.slice(0, firstLineEnd).toString("ascii").trim().toLowerCase();
      if (firstLine.startsWith("content-length:")) {
        useContentLength = true;
        const headerIdx = buffer.indexOf("\r\n\r\n");
        if (headerIdx === -1) break;
        const headerStr = buffer.slice(0, headerIdx).toString("ascii");
        const m = /content-length:\s*(\d+)/i.exec(headerStr);
        if (!m) {
          buffer = Buffer.alloc(0);
          break;
        }
        const len = Number(m[1]);
        if (!Number.isFinite(len) || len < 0 || len > 2 * 1024 * 1024) {
          buffer = Buffer.alloc(0);
          sendResponse({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Content-Length" } });
          break;
        }
        const total = headerIdx + 4 + len;
        if (buffer.length < total) break;
        const body = buffer.slice(headerIdx + 4, total).toString("utf8");
        buffer = buffer.slice(total);
        chain = chain
          .then(() => processMessage(body))
          .catch(() => sendResponse({ jsonrpc: "2.0", id: null, error: { code: -32603, message: "Internal error" } }));
      } else {
        const line = buffer.slice(0, firstLineEnd).toString("utf8").trim();
        buffer = buffer.slice(firstLineEnd + 1);
        if (line.length > 0) {
          chain = chain
            .then(() => processMessage(line))
            .catch(() => sendResponse({ jsonrpc: "2.0", id: null, error: { code: -32603, message: "Internal error" } }));
        }
      }
    }
  });
}

async function main() {
  try {
    const parsed = parseArgs(process.argv.slice(2));
    if (parsed.subcommand === "setup") {
      const { runSetupMain } = require("./setup");
      await runSetupMain(parsed.rest);
      return;
    }
    if (parsed.subcommand === "repin") {
      const { runRepinMain } = require("./setup");
      runRepinMain(parsed.rest);
      return;
    }

    const { configured, daemon } = loadDaemonOrDiscovery(parsed);

    if (parsed.doctor) {
      const rep = await daemon.doctor();
      process.stdout.write(`${JSON.stringify(rep, null, 2)}\n`);
      process.exit(configured && rep.ok ? 0 : 1);
    }

    const handler = createMcpHandler(daemon);
    startStdioLoop(handler);
  } catch (err) {
    process.stderr.write(`noid-ai-wallet-mcp error: ${sanitizeForLlm(err.message || err)}\n`);
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  startStdioLoop,
  expandHomePath,
  parseArgs,
  createUnconfiguredDaemon,
  loadDaemonOrDiscovery,
};
