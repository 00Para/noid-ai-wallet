#!/usr/bin/env node
"use strict";
/**
 * Drop-in stdio MCP server for NOID AI Wallet.
 * Supports both newline-delimited JSON-RPC (MCP standard stdio) and Content-Length framed messages.
 *
 * Usage:
 *   node mcp/server.js --config /path/to/mcp-host.json [--doctor]
 */

const os = require("os");
const path = require("path");
const { loadHostConfig, createHostDaemon, sanitizeForLlm } = require("./lib/policy-daemon");
const { createMcpHandler } = require("./lib/mcp-protocol");

function expandHomePath(p) {
  if (typeof p === "string" && (p.startsWith("~/") || p.startsWith("~\\"))) {
    return path.join(os.homedir(), p.slice(2));
  }
  return p;
}

function parseArgs(argv) {
  let configPath = null;
  let doctor = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--config") {
      configPath = expandHomePath(argv[++i]);
    } else if (a === "--doctor") {
      doctor = true;
    } else if (a === "-h" || a === "--help") {
      process.stderr.write("Usage: noid-ai-wallet-mcp --config <host-config.json> [--doctor]\n");
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }
  if (!configPath) throw new Error("Missing required --config <host-config.json>");
  return { configPath, doctor };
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
    const { configPath, doctor } = parseArgs(process.argv.slice(2));
    const config = loadHostConfig(configPath);
    const daemon = createHostDaemon(config);

    if (doctor) {
      const rep = await daemon.doctor();
      process.stdout.write(`${JSON.stringify(rep, null, 2)}\n`);
      process.exit(0);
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

module.exports = { startStdioLoop, expandHomePath };
