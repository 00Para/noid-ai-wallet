"use strict";
/**
 * 1-Click MCP client onboarding config generator for Claude Desktop, Cursor, Antigravity, and OpenClaw.
 *
 * Security rule: Generated configs NEVER include secrets, private keys, or passphrases.
 * They point ONLY to the host-side MCP server script and the non-secret config path.
 */

const fs = require("fs");
const path = require("path");

/**
 * H-3: Resolve an absolute `node` binary path for GUI MCP clients (Claude Desktop, Cursor)
 * whose macOS launchd PATH excludes `/opt/homebrew/bin` and `/usr/local/bin`.
 */
function resolveNodeBinary(explicitNodePath) {
  if (explicitNodePath) return explicitNodePath;
  if (!process.versions.electron && process.execPath && fs.existsSync(process.execPath)) {
    return process.execPath;
  }
  const candidates =
    process.platform === "win32"
      ? ["C:\\Program Files\\nodejs\\node.exe", "node"]
      : ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/node", "node"];
  for (const c of candidates) {
    if (c === "node" || fs.existsSync(c)) return c;
  }
  return "node";
}

function buildMcpEntry({ serverPath, configPath, nodePath = null }) {
  if (!serverPath || !configPath) {
    throw new Error("serverPath and configPath are required");
  }
  return {
    command: resolveNodeBinary(nodePath),
    args: [path.resolve(serverPath), "--config", path.resolve(configPath)],
  };
}

function generateClientSnippets(opts) {
  const entry = buildMcpEntry(opts);
  const stdBlock = {
    mcpServers: {
      "noid-ai-wallet": entry,
    },
  };
  return {
    claudeDesktop: {
      name: "Claude Desktop",
      fileHint: "~/Library/Application Support/Claude/claude_desktop_config.json",
      json: JSON.stringify(stdBlock, null, 2),
    },
    cursor: {
      name: "Cursor",
      fileHint: "~/.cursor/mcp.json",
      json: JSON.stringify(stdBlock, null, 2),
    },
    antigravity: {
      name: "Antigravity",
      fileHint: "~/.gemini/antigravity/mcp_config.json",
      json: JSON.stringify(stdBlock, null, 2),
    },
    openclaw: {
      name: "OpenClaw",
      fileHint: "~/.openclaw/mcp.json",
      json: JSON.stringify(stdBlock, null, 2),
    },
    cliQuickTest: `node ${JSON.stringify(path.resolve(opts.serverPath))} --config ${JSON.stringify(path.resolve(opts.configPath))} --doctor`,
  };
}

module.exports = { buildMcpEntry, generateClientSnippets };
