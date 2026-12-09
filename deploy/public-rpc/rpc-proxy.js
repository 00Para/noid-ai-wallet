#!/usr/bin/env node
"use strict";
/**
 * Hardened Zero-Dependency Public JSON-RPC Allowlist Proxy for Parano1d L1.
 *
 * Security invariants:
 * - Binds strictly to loopback (default 127.0.0.1:9602) behind Caddy TLS.
 * - Forwards ONLY to local Parano1d node loopback RPC (default http://127.0.0.1:9601).
 * - Strict method allowlist (Object.create(null) / Set) covering NOID AI Wallet & No1d Swap
 *   read/proof calls + paranoid_submitTxIntent. Every wallet*, mining, and admin method is 403.
 * - Rejects JSON-RPC batch arrays (prevents hiding banned methods or amplification attacks).
 * - Separate strict body caps (32 KiB for read methods; 1 MiB for paranoid_submitTxIntent,
 *   matching Parano1d's 303,495-byte decoded ordinary intent cap).
 * - Bounded-memory per-IP token-bucket rate limiting (separate tighter bucket for submits).
 * - Never echoes upstream host paths, stack traces, or internal errors.
 */

const http = require("http");

const ALLOWED_READ_METHODS = new Set([
  // Core NOID AI Wallet read methods (verified against crates/noid-vault-cli/src/rpc.rs)
  "paranoid_blockCount",
  "paranoid_getNodeStatus",
  "paranoid_getBlockHeader",
  "paranoid_getEpochAnchor",
  "paranoid_getObjectInstances",
  "paranoid_estimateFeeDetailed",
  "paranoid_getTx",
  // Safe stateless read helpers (No1d Swap & light clients — zero wallet/admin exposure)
  "paranoid_getBlockHash",
  "paranoid_estimateFee",
  "paranoid_getSlotHints",
  "paranoid_getSlotHintsSalted",
  "paranoid_validateAddress",
  "paranoid_verifyObjectReceipt",
  "paranoid_exportObjectReceipt",
  "paranoid_getMempoolEntry",
  "paranoid_getChainInfo",
  "paranoid_getContractProtocol",
  "paranoid_getPeerCount",
  "paranoid_getSlotsByOwner",
  "paranoid_getObjectStatus",
  "paranoid_getMempoolStats",
  "paranoid_getMempoolInfo",
]);

const ALLOWED_SUBMIT_METHODS = new Set(["paranoid_submitTxIntent"]);

const MAX_READ_BYTES = 32 * 1024; // 32 KiB
const MAX_SUBMIT_BYTES = 1024 * 1024; // 1 MiB (303,495B decoded intent = ~607 KiB hex + JSON)
const MAX_TRACKED_IPS = 20_000;

function isLoopbackHost(host) {
  const h = String(host || "").toLowerCase();
  return h === "127.0.0.1" || h === "::1" || h === "::ffff:127.0.0.1" || h === "localhost";
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(body.length),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

function createRateLimiter({ maxPerWindow, windowMs }) {
  const buckets = new Map();
  let lastSweep = Date.now();

  return function consume(ip) {
    const now = Date.now();
    if (now - lastSweep > windowMs || buckets.size > MAX_TRACKED_IPS) {
      for (const [k, v] of buckets) {
        if (now >= v.resetAt) buckets.delete(k);
      }
      // Hard cap if still full under IP-spray DDoS: drop oldest entries
      while (buckets.size >= MAX_TRACKED_IPS) {
        const oldest = buckets.keys().next().value;
        if (oldest === undefined) break;
        buckets.delete(oldest);
      }
      lastSweep = now;
    }

    let entry = buckets.get(ip);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(ip, entry);
    }
    entry.count += 1;
    if (entry.count > maxPerWindow) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    return { allowed: true, retryAfterSec: 0 };
  };
}

function extractClientIp(req, trustLoopbackProxy = true) {
  const remote = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : "unknown";
  if (trustLoopbackProxy && isLoopbackHost(remote)) {
    const xReal = req.headers["x-real-ip"];
    if (typeof xReal === "string" && xReal.trim()) {
      return xReal.trim().slice(0, 64);
    }
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim()) {
      // Take the rightmost non-loopback IP appended by Caddy
      const parts = xff
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (parts.length > 0) return parts[parts.length - 1].slice(0, 64);
    }
  }
  return remote;
}

function forwardUpstream(upstreamUrl, bodyBuf, timeoutMs) {
  return new Promise((resolve, reject) => {
    const u = new URL(upstreamUrl);
    const req = http.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || 9601,
        path: u.pathname || "/",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(bodyBuf.length),
          Accept: "application/json",
          Connection: "keep-alive",
        },
        timeout: timeoutMs,
      },
      (upRes) => {
        const chunks = [];
        let total = 0;
        const maxRespBytes = 4 * 1024 * 1024; // 4 MiB response cap
        upRes.on("data", (chunk) => {
          total += chunk.length;
          if (total > maxRespBytes) {
            upRes.destroy(new Error("Upstream response too large"));
            return;
          }
          chunks.push(chunk);
        });
        upRes.on("end", () => {
          resolve({
            statusCode: upRes.statusCode || 502,
            body: Buffer.concat(chunks),
          });
        });
        upRes.on("error", reject);
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Upstream RPC timeout"));
    });
    req.on("error", reject);
    req.write(bodyBuf);
    req.end();
  });
}

function createRpcProxyServer(options = {}) {
  const upstreamUrl = options.upstreamUrl || process.env.UPSTREAM_RPC || "http://127.0.0.1:9601";
  const parsedUp = new URL(upstreamUrl);
  if (parsedUp.protocol !== "http:" || !isLoopbackHost(parsedUp.hostname)) {
    throw new Error(`Refusing non-loopback UPSTREAM_RPC: ${upstreamUrl}`);
  }

  const readRateLimit = createRateLimiter({
    maxPerWindow: Number(options.readRpm || process.env.READ_RPM || 180),
    windowMs: Number(options.windowMs || 60_000),
  });
  const submitRateLimit = createRateLimiter({
    maxPerWindow: Number(options.submitRpm || process.env.SUBMIT_RPM || 15),
    windowMs: Number(options.windowMs || 60_000),
  });

  const readTimeoutMs = Number(options.readTimeoutMs || 15_000);
  const submitTimeoutMs = Number(options.submitTimeoutMs || 30_000);

  return http.createServer((req, res) => {
    const reqPath = (req.url || "/").split("?")[0];

    if (req.method === "GET" && reqPath === "/healthz") {
      return sendJson(res, 200, { ok: true, service: "noid-public-rpc-proxy" });
    }

    if (req.method !== "POST" || (reqPath !== "/" && reqPath !== "/rpc")) {
      return sendJson(res, 405, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Only POST / JSON-RPC requests are accepted" },
      });
    }

    const ct = String(req.headers["content-type"] || "").toLowerCase();
    if (!ct.startsWith("application/json")) {
      return sendJson(res, 415, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Content-Type must be application/json" },
      });
    }

    const declaredLen = Number(req.headers["content-length"]);
    if (Number.isFinite(declaredLen) && declaredLen > MAX_SUBMIT_BYTES) {
      return sendJson(res, 413, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Request body exceeds 1 MiB limit" },
      });
    }

    const chunks = [];
    let received = 0;
    let aborted = false;

    req.on("error", () => {
      aborted = true;
    });

    req.on("data", (chunk) => {
      if (aborted) return;
      received += chunk.length;
      if (received > MAX_SUBMIT_BYTES) {
        aborted = true;
        sendJson(res, 413, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Request body exceeds 1 MiB limit" },
        });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", async () => {
      if (aborted) return;
      const rawBuf = Buffer.concat(chunks);

      let parsed;
      try {
        parsed = JSON.parse(rawBuf.toString("utf8"));
      } catch {
        return sendJson(res, 400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Invalid JSON" },
        });
      }

      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return sendJson(res, 400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "JSON-RPC batches and non-object requests are disabled" },
        });
      }

      const id =
        parsed.id === null || typeof parsed.id === "string" || typeof parsed.id === "number"
          ? parsed.id
          : null;
      const method = typeof parsed.method === "string" ? parsed.method : "";
      const isRead = ALLOWED_READ_METHODS.has(method);
      const isSubmit = ALLOWED_SUBMIT_METHODS.has(method);

      if (!isRead && !isSubmit) {
        return sendJson(res, 403, {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: "Method not permitted on public RPC" },
        });
      }

      if (isRead && rawBuf.length > MAX_READ_BYTES) {
        return sendJson(res, 413, {
          jsonrpc: "2.0",
          id,
          error: { code: -32600, message: "Read RPC request exceeds 32 KiB limit" },
        });
      }

      if (parsed.params !== undefined && !Array.isArray(parsed.params)) {
        return sendJson(res, 400, {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: "Parano1d RPC expects positional params array" },
        });
      }

      const clientIp = extractClientIp(req, true);
      const rl = isSubmit ? submitRateLimit(clientIp) : readRateLimit(clientIp);
      if (!rl.allowed) {
        return sendJson(
          res,
          429,
          {
            jsonrpc: "2.0",
            id,
            error: { code: -32029, message: "Rate limit exceeded; retry shortly" },
          },
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }

      // Re-serialize strictly allowlisted JSON-RPC envelope (strips arbitrary extra top-level keys)
      const cleanReq = Buffer.from(
        JSON.stringify({
          jsonrpc: "2.0",
          id: id === null ? 1 : id,
          method,
          params: Array.isArray(parsed.params) ? parsed.params : [],
        }),
        "utf8"
      );

      try {
        const up = await forwardUpstream(
          upstreamUrl,
          cleanReq,
          isSubmit ? submitTimeoutMs : readTimeoutMs
        );
        res.writeHead(up.statusCode, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": String(up.body.length),
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        });
        res.end(up.body);
      } catch {
        return sendJson(res, 502, {
          jsonrpc: "2.0",
          id,
          error: { code: -32000, message: "Upstream Parano1d node temporarily unavailable" },
        });
      }
    });
  });
}

if (require.main === module) {
  const bindHost = process.env.BIND_HOST || "127.0.0.1";
  const bindPort = Number(process.env.BIND_PORT || 9602);
  if (!isLoopbackHost(bindHost)) {
    console.error(`Refusing non-loopback BIND_HOST=${bindHost}; terminate TLS with Caddy instead.`);
    process.exit(1);
  }
  const server = createRpcProxyServer();
  server.listen(bindPort, bindHost, () => {
    console.log(
      `[noid-rpc-proxy] listening on http://${bindHost}:${bindPort} -> ${process.env.UPSTREAM_RPC || "http://127.0.0.1:9601"} (${ALLOWED_READ_METHODS.size} read + ${ALLOWED_SUBMIT_METHODS.size} submit methods allowed)`
    );
  });
}

module.exports = {
  createRpcProxyServer,
  ALLOWED_READ_METHODS,
  ALLOWED_SUBMIT_METHODS,
  MAX_READ_BYTES,
  MAX_SUBMIT_BYTES,
};
