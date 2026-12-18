#!/usr/bin/env node
"use strict";
/**
 * Hardened Zero-Dependency Public JSON-RPC Allowlist Proxy for Parano1d L1.
 *
 * Security invariants:
 * - Binds strictly to loopback (default 127.0.0.1:9602) behind Caddy TLS.
 * - Forwards ONLY to local Parano1d node loopback RPC (default http://127.0.0.1:9601).
 * - Strict method allowlist (Set) covering NOID AI Wallet & No1d Swap read/proof calls
 *   + paranoid_submitTxIntent. Every wallet*, mining, and admin method is 403.
 * - Rejects JSON-RPC batch arrays and deeply nested `params` (> 32 levels, iterative check)
 *   inside a fail-closed try/catch so malformed inputs can never crash the proxy.
 * - Separate strict body caps (32 KiB for read methods; 1 MiB for paranoid_submitTxIntent,
 *   matching Parano1d's 303,495-byte decoded ordinary intent cap), enforced alongside a global
 *   in-flight body-bytes budget and per-IP concurrency cap to prevent slow-upload OOM.
 * - Pre-body bounded-memory rate limiting keyed by IPv4 or IPv6 /64 prefix (weighted 5x for
 *   expensive scans; separate tighter bucket for submits) + strict HTTP server timeouts.
 * - Transport/5xx upstream failures return generic 502 JSON without paths or stack traces;
 *   allowlisted upstream JSON-RPC 200/4xx payloads are forwarded verbatim.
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

// L-6: Expensive full-scan / full-mempool methods cost 5 read tokens total (1 pre-body + 4 extra).
const HEAVY_READ_METHODS = new Set([
  "paranoid_getSlotsByOwner",
  "paranoid_getMempoolInfo",
]);
const HEAVY_READ_EXTRA_COST = 4;

const ALLOWED_SUBMIT_METHODS = new Set(["paranoid_submitTxIntent"]);

const MAX_READ_BYTES = 32 * 1024; // 32 KiB
const MAX_SUBMIT_BYTES = 1024 * 1024; // 1 MiB (303,495B decoded intent = ~607 KiB hex + JSON)
const MAX_TRACKED_IPS = 20_000;
const MAX_JSON_DEPTH = 32;
const MAX_BATCH_SIZE = 256;
const MAX_UPSTREAM_RESP_BYTES = 4 * 1024 * 1024; // 4 MiB response cap
const DEFAULT_MAX_TOTAL_INFLIGHT_BYTES = 32 * 1024 * 1024; // 32 MiB global buffer budget (< 256M MemoryMax)
const DEFAULT_MAX_CONCURRENT_PER_IP = 8;
const DEFAULT_MAX_GLOBAL_UPSTREAM_CONCURRENCY = 64;
const DEFAULT_MAX_UPSTREAM_WAIT_QUEUE = 256;

function isLoopbackHost(host) {
  const h = String(host || "").toLowerCase();
  return h === "127.0.0.1" || h === "::1" || h === "::ffff:127.0.0.1" || h === "localhost";
}

/**
 * H-1: Iterative depth check so deeply nested JSON (e.g. 10,000+ nested arrays)
 * is rejected cleanly BEFORE JSON.stringify can ever overflow the V8 call stack.
 */
function exceedsMaxDepth(root, maxDepth = MAX_JSON_DEPTH) {
  if (root === null || typeof root !== "object") return false;
  const stack = [[root, 1]];
  while (stack.length > 0) {
    const [node, depth] = stack.pop();
    if (depth > maxDepth) return true;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        const child = node[i];
        if (child !== null && typeof child === "object") {
          stack.push([child, depth + 1]);
        }
      }
    } else {
      const keys = Object.keys(node);
      for (let i = 0; i < keys.length; i++) {
        const child = node[keys[i]];
        if (child !== null && typeof child === "object") {
          stack.push([child, depth + 1]);
        }
      }
    }
  }
  return false;
}

/**
 * M-2: Normalize client IP rate-limit keys so IPv4-mapped IPv6 strips `::ffff:`
 * and native IPv6 addresses are bucketed by `/64` prefix (preventing /128 spray eviction).
 */
function normalizeRateLimitKey(rawIp) {
  let ip = String(rawIp || "unknown").trim().toLowerCase();
  if (!ip) return "unknown";
  // Strip brackets and optional zone id
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  if (ip.startsWith("::ffff:")) {
    const v4 = ip.slice(7);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v4)) return v4;
  }
  if (!ip.includes(":")) return ip.slice(0, 64);

  // Expand IPv6 into 8 16-bit hextets and keep the first 4 (/64)
  const parts = ip.split("::");
  if (parts.length > 2) return ip.slice(0, 64);
  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];
  // Handle trailing IPv4 embedded notation if present
  if (right.length > 0 && right[right.length - 1].includes(".")) {
    const v4Parts = right.pop().split(".").map((n) => Number(n));
    if (v4Parts.length === 4 && v4Parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      right.push(((v4Parts[0] << 8) | v4Parts[1]).toString(16));
      right.push(((v4Parts[2] << 8) | v4Parts[3]).toString(16));
    }
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (parts.length === 1 && missing !== 0)) {
    return ip.slice(0, 64);
  }
  const full = [...left, ...Array(missing).fill("0"), ...right].map((h) =>
    h.padStart(4, "0")
  );
  if (full.length !== 8 || !full.every((h) => /^[0-9a-f]{4}$/.test(h))) {
    return ip.slice(0, 64);
  }
  return `${full.slice(0, 4).join(":")}::/64`;
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed) return;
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

  return function consume(ip, cost = 1) {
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
    const delta = Math.max(1, Number(cost) || 1);
    // D-1: Atomic check-before-consume — rejected requests never drain tokens from the bucket.
    if (entry.count + delta > maxPerWindow) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      return { allowed: false, retryAfterSec };
    }
    entry.count += delta;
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

function createSemaphore(maxConcurrent, maxQueue = DEFAULT_MAX_UPSTREAM_WAIT_QUEUE) {
  let active = 0;
  const waiters = [];

  function acquire(signal) {
    if (signal && signal.aborted) {
      return Promise.reject(Object.assign(new Error("Upstream aborted"), { code: "ABORTED" }));
    }
    if (active < maxConcurrent) {
      active++;
      return Promise.resolve();
    }
    if (waiters.length >= maxQueue) {
      return Promise.reject(
        Object.assign(new Error("Upstream concurrency queue full"), { code: "UPSTREAM_BUSY" })
      );
    }
    return new Promise((resolve, reject) => {
      const entry = { resolve, reject, signal, onAbort: null };
      if (signal) {
        entry.onAbort = () => {
          const idx = waiters.indexOf(entry);
          if (idx !== -1) waiters.splice(idx, 1);
          reject(Object.assign(new Error("Upstream aborted"), { code: "ABORTED" }));
        };
        signal.addEventListener("abort", entry.onAbort, { once: true });
      }
      waiters.push(entry);
    });
  }

  function release() {
    if (waiters.length > 0) {
      const next = waiters.shift();
      if (next.onAbort && next.signal) {
        next.signal.removeEventListener("abort", next.onAbort);
      }
      next.resolve();
      return;
    }
    active = Math.max(0, active - 1);
  }

  return {
    acquire,
    release,
    getActive: () => active,
    getQueued: () => waiters.length,
  };
}

function forwardUpstream(upstreamUrl, bodyBuf, timeoutMs, { signal = null, reserveBytes = null } = {}) {
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      reject(Object.assign(new Error("Upstream aborted"), { code: "ABORTED" }));
      return;
    }
    let settled = false;
    let req = null;
    let onAbort = null;

    function cleanup() {
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
        onAbort = null;
      }
    }

    function doneResolve(val) {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(val);
    }

    function doneReject(err) {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    }

    const u = new URL(upstreamUrl);
    req = http.request(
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
        upRes.on("data", (chunk) => {
          total += chunk.length;
          if (total > MAX_UPSTREAM_RESP_BYTES) {
            upRes.destroy(new Error("Upstream response too large"));
            return;
          }
          if (reserveBytes && !reserveBytes(chunk.length)) {
            upRes.destroy(
              Object.assign(new Error("Proxy memory budget exhausted"), { code: "INFLIGHT_LIMIT" })
            );
            return;
          }
          chunks.push(chunk);
        });
        upRes.on("end", () => {
          doneResolve({
            statusCode: upRes.statusCode || 502,
            body: Buffer.concat(chunks),
          });
        });
        upRes.on("error", doneReject);
      }
    );

    if (signal) {
      onAbort = () => {
        req.destroy(Object.assign(new Error("Upstream aborted"), { code: "ABORTED" }));
      };
      signal.addEventListener("abort", onAbort, { once: true });
    }

    req.on("timeout", () => {
      req.destroy(new Error("Upstream RPC timeout"));
    });
    req.on("error", doneReject);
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
  // D-1: Dedicated header-batch token bucket so <=250-height producer scans succeed without starving READ_RPM.
  const headerBatchRateLimit = createRateLimiter({
    maxPerWindow: Number(options.headerBatchRpm || process.env.HEADER_BATCH_RPM || 600),
    windowMs: Number(options.windowMs || 60_000),
  });
  const submitRateLimit = createRateLimiter({
    maxPerWindow: Number(options.submitRpm || process.env.SUBMIT_RPM || 15),
    windowMs: Number(options.windowMs || 60_000),
  });

  const readTimeoutMs = Number(options.readTimeoutMs || 15_000);
  const submitTimeoutMs = Number(options.submitTimeoutMs || 30_000);
  const maxTotalInflightBytes = Number(
    options.maxTotalInflightBytes || process.env.MAX_INFLIGHT_BYTES || DEFAULT_MAX_TOTAL_INFLIGHT_BYTES
  );
  const maxConcurrentPerIp = Number(
    options.maxConcurrentPerIp || process.env.MAX_CONCURRENT_PER_IP || DEFAULT_MAX_CONCURRENT_PER_IP
  );
  const maxGlobalUpstreamConcurrency = Number(
    options.maxGlobalUpstreamConcurrency ||
      process.env.MAX_GLOBAL_UPSTREAM_CONCURRENCY ||
      DEFAULT_MAX_GLOBAL_UPSTREAM_CONCURRENCY
  );
  const maxUpstreamWaitQueue = Number(
    options.maxUpstreamWaitQueue ||
      process.env.MAX_UPSTREAM_WAIT_QUEUE ||
      DEFAULT_MAX_UPSTREAM_WAIT_QUEUE
  );

  let activeInflightBytes = 0;
  const activePerIp = new Map();
  const upstreamSemaphore = createSemaphore(maxGlobalUpstreamConcurrency, maxUpstreamWaitQueue);

  const server = http.createServer((req, res) => {
    const reqPath = (req.url || "/").split("?")[0];

    if (req.method === "GET" && reqPath === "/healthz") {
      return sendJson(res, 200, { ok: true, service: "noid-public-rpc-proxy" });
    }

    if (req.method !== "POST" || (reqPath !== "/" && reqPath !== "/rpc" && reqPath !== "/submit")) {
      return sendJson(res, 405, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Only POST / JSON-RPC requests are accepted" },
      });
    }

    // M-2 + M-3: Count EVERY POST request against the per-IP rate limit BEFORE buffering body.
    const clientIp = normalizeRateLimitKey(extractClientIp(req, true));
    const baseRl = readRateLimit(clientIp, 1);
    if (!baseRl.allowed) {
      return sendJson(
        res,
        429,
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32029, message: "Rate limit exceeded; retry shortly" },
        },
        { "Retry-After": String(baseRl.retryAfterSec) }
      );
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
    if (Number.isFinite(declaredLen) && declaredLen > 0 && activeInflightBytes + declaredLen > maxTotalInflightBytes) {
      return sendJson(
        res,
        503,
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32000, message: "Proxy busy; retry shortly" },
        },
        { "Retry-After": "1" }
      );
    }

    // M-3: Bound per-IP concurrent in-flight requests and global buffered bytes.
    const ipActive = activePerIp.get(clientIp) || 0;
    if (ipActive >= maxConcurrentPerIp) {
      return sendJson(
        res,
        429,
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32029, message: "Too many concurrent requests; retry shortly" },
        },
        { "Retry-After": "1" }
      );
    }
    activePerIp.set(clientIp, ipActive + 1);

    const chunks = [];
    let received = 0;
    let heldUpBytes = 0;
    let aborted = false;
    let released = false;
    let handlerActive = false;
    let clientGone = false;
    const upstreamAbort = new AbortController();

    function tryReserveUpBytes(n) {
      if (n <= 0) return true;
      if (activeInflightBytes + n > maxTotalInflightBytes) return false;
      activeInflightBytes += n;
      heldUpBytes += n;
      return true;
    }

    function releaseResources() {
      if (released) return;
      released = true;
      activeInflightBytes = Math.max(0, activeInflightBytes - received - heldUpBytes);
      heldUpBytes = 0;
      const cur = activePerIp.get(clientIp) || 0;
      if (cur <= 1) activePerIp.delete(clientIp);
      else activePerIp.set(clientIp, cur - 1);
    }

    res.on("close", () => {
      if (!res.writableFinished) {
        clientGone = true;
        upstreamAbort.abort();
      }
      // H-1: Hold per-IP concurrency slot and inflight byte budget until handleBodyEnd/workers finish.
      if (!handlerActive) {
        releaseResources();
      }
    });
    req.on("close", () => {
      if (!req.complete) {
        clientGone = true;
        upstreamAbort.abort();
      }
    });
    req.on("error", () => {
      aborted = true;
      clientGone = true;
      upstreamAbort.abort();
      if (!handlerActive) {
        releaseResources();
      }
    });

    req.on("data", (chunk) => {
      if (aborted || clientGone) return;
      if (received + chunk.length > MAX_SUBMIT_BYTES) {
        aborted = true;
        releaseResources();
        sendJson(res, 413, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Request body exceeds 1 MiB limit" },
        });
        req.destroy();
        return;
      }
      if (activeInflightBytes + chunk.length > maxTotalInflightBytes) {
        aborted = true;
        releaseResources();
        sendJson(
          res,
          503,
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32000, message: "Proxy busy; retry shortly" },
          },
          { "Retry-After": "1" }
        );
        req.destroy();
        return;
      }
      received += chunk.length;
      activeInflightBytes += chunk.length;
      chunks.push(chunk);
    });

    async function handleBodyEnd() {
      if (aborted) return;
      let id = null;
      try {
        const rawBuf = Buffer.concat(chunks);
        // Release raw chunk references immediately before parsing/forwarding
        chunks.length = 0;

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

        if (Array.isArray(parsed)) {
          // Bounded read-only batch unrolling strictly for paranoid_getBlockHeader (<=256 heights).
          const isHeaderBatch =
            parsed.length >= 1 &&
            parsed.length <= MAX_BATCH_SIZE &&
            rawBuf.length <= MAX_READ_BYTES &&
            parsed.every(
              (x) =>
                x &&
                typeof x === "object" &&
                !Array.isArray(x) &&
                x.method === "paranoid_getBlockHeader" &&
                Array.isArray(x.params) &&
                x.params.length === 1 &&
                Number.isSafeInteger(x.params[0]) &&
                x.params[0] >= 0
            );
          if (!isHeaderBatch) {
            return sendJson(res, 400, {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32600, message: "JSON-RPC batches and non-object requests are disabled" },
            });
          }
          // H-1 + D-1: Charge 1 token per batch item against the dedicated headerBatchRateLimit bucket
          // strictly before upstream work (atomic check-before-consume; does not drain READ_RPM).
          const brl = headerBatchRateLimit(clientIp, parsed.length);
          if (!brl.allowed) {
            return sendJson(
              res,
              429,
              { jsonrpc: "2.0", id: null, error: { code: -32029, message: "Rate limit exceeded; retry shortly" } },
              { "Retry-After": String(brl.retryAfterSec) }
            );
          }
          // H-1: De-duplicate repeated heights before issuing upstream calls.
          const uniqueHeights = [];
          const seenHeights = new Set();
          for (const item of parsed) {
            const h = item.params[0];
            if (!seenHeights.has(h)) {
              seenHeights.add(h);
              uniqueHeights.push(h);
            }
          }
          const resultsByHeight = new Map();
          let idx = 0;
          let firstError = null;
          const workerCount = Math.min(16, uniqueHeights.length);
          const workers = Array.from({ length: workerCount }, async () => {
            while (
              idx < uniqueHeights.length &&
              !firstError &&
              !upstreamAbort.signal.aborted &&
              !clientGone &&
              !res.destroyed
            ) {
              const h = uniqueHeights[idx++];
              const cleanItem = Buffer.from(
                JSON.stringify({ jsonrpc: "2.0", id: 1, method: "paranoid_getBlockHeader", params: [h] }),
                "utf8"
              );
              let acquired = false;
              try {
                await upstreamSemaphore.acquire(upstreamAbort.signal);
                acquired = true;
                if (firstError || upstreamAbort.signal.aborted || clientGone || res.destroyed) {
                  return;
                }
                const up = await forwardUpstream(upstreamUrl, cleanItem, readTimeoutMs, {
                  signal: upstreamAbort.signal,
                  reserveBytes: tryReserveUpBytes,
                });
                if (up.statusCode !== 200 || up.body.length === 0) {
                  throw new Error("Upstream Parano1d node returned non-200 header response");
                }
                const parsedUp = JSON.parse(up.body.toString("utf8"));
                if (!parsedUp || typeof parsedUp !== "object" || Array.isArray(parsedUp)) {
                  throw new Error("Upstream Parano1d node returned invalid JSON-RPC object");
                }
                resultsByHeight.set(h, parsedUp);
              } catch (err) {
                if (!firstError) {
                  firstError = err;
                  upstreamAbort.abort();
                }
                return;
              } finally {
                if (acquired) upstreamSemaphore.release();
              }
            }
          });
          await Promise.all(workers);

          if (clientGone || res.destroyed) return;
          if (firstError) {
            if (firstError.code === "INFLIGHT_LIMIT" || firstError.code === "UPSTREAM_BUSY") {
              return sendJson(
                res,
                503,
                { jsonrpc: "2.0", id: null, error: { code: -32000, message: "Proxy busy; retry shortly" } },
                { "Retry-After": "1" }
              );
            }
            return sendJson(res, 502, {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32000, message: "Upstream Parano1d node temporarily unavailable" },
            });
          }

          const outParts = new Array(parsed.length);
          let totalBytes = 2;
          for (let i = 0; i < parsed.length; i++) {
            const item = parsed[i];
            const itemId =
              item.id === null || typeof item.id === "string" || typeof item.id === "number" ? item.id : 1;
            const baseObj = resultsByHeight.get(item.params[0]);
            if (!baseObj) {
              return sendJson(res, 502, {
                jsonrpc: "2.0",
                id: null,
                error: { code: -32000, message: "Upstream Parano1d node temporarily unavailable" },
              });
            }
            const piece = Buffer.from(JSON.stringify({ ...baseObj, id: itemId }), "utf8");
            totalBytes += piece.length + (i > 0 ? 1 : 0);
            if (totalBytes > MAX_UPSTREAM_RESP_BYTES) {
              return sendJson(res, 502, {
                jsonrpc: "2.0",
                id: null,
                error: { code: -32000, message: "Upstream Parano1d node temporarily unavailable" },
              });
            }
            outParts[i] = piece;
          }
          if (!tryReserveUpBytes(totalBytes)) {
            return sendJson(
              res,
              503,
              { jsonrpc: "2.0", id: null, error: { code: -32000, message: "Proxy busy; retry shortly" } },
              { "Retry-After": "1" }
            );
          }
          const joined = Buffer.concat([
            Buffer.from("["),
            ...outParts.flatMap((p, i) => (i > 0 ? [Buffer.from(","), p] : [p])),
            Buffer.from("]"),
          ]);
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(200, {
              "Content-Type": "application/json; charset=utf-8",
              "Content-Length": String(joined.length),
              "X-Content-Type-Options": "nosniff",
              "Cache-Control": "no-store",
            });
            res.end(joined);
          }
          return;
        }

        if (!parsed || typeof parsed !== "object") {
          return sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "JSON-RPC batches and non-object requests are disabled" },
          });
        }

        id =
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

        // H-1: Iterative depth cap prevents stack overflow in JSON.stringify or upstream parser.
        if (parsed.params !== undefined && exceedsMaxDepth(parsed.params, MAX_JSON_DEPTH)) {
          return sendJson(res, 400, {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "JSON-RPC params exceed maximum nesting depth" },
          });
        }

        // M-3 + L-6: Enforce submit bucket and extra weight for expensive read scans.
        if (isSubmit) {
          const srl = submitRateLimit(clientIp, 1);
          if (!srl.allowed) {
            return sendJson(
              res,
              429,
              {
                jsonrpc: "2.0",
                id,
                error: { code: -32029, message: "Submit rate limit exceeded; retry shortly" },
              },
              { "Retry-After": String(srl.retryAfterSec) }
            );
          }
        } else if (HEAVY_READ_METHODS.has(method)) {
          const hrl = readRateLimit(clientIp, HEAVY_READ_EXTRA_COST);
          if (!hrl.allowed) {
            return sendJson(
              res,
              429,
              {
                jsonrpc: "2.0",
                id,
                error: { code: -32029, message: "Rate limit exceeded; retry shortly" },
              },
              { "Retry-After": String(hrl.retryAfterSec) }
            );
          }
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

        let acquired = false;
        try {
          await upstreamSemaphore.acquire(upstreamAbort.signal);
          acquired = true;
          const up = await forwardUpstream(
            upstreamUrl,
            cleanReq,
            isSubmit ? submitTimeoutMs : readTimeoutMs,
            { signal: upstreamAbort.signal, reserveBytes: tryReserveUpBytes }
          );
          if (up.statusCode >= 500) {
            return sendJson(res, 502, {
              jsonrpc: "2.0",
              id,
              error: { code: -32000, message: "Upstream Parano1d node temporarily unavailable" },
            });
          }
          if (!res.writableEnded && !res.destroyed) {
            res.writeHead(up.statusCode, {
              "Content-Type": "application/json; charset=utf-8",
              "Content-Length": String(up.body.length),
              "X-Content-Type-Options": "nosniff",
              "Cache-Control": "no-store",
            });
            res.end(up.body);
          }
        } catch (err) {
          if (clientGone || res.destroyed) return;
          if (err && (err.code === "INFLIGHT_LIMIT" || err.code === "UPSTREAM_BUSY")) {
            return sendJson(
              res,
              503,
              { jsonrpc: "2.0", id, error: { code: -32000, message: "Proxy busy; retry shortly" } },
              { "Retry-After": "1" }
            );
          }
          return sendJson(res, 502, {
            jsonrpc: "2.0",
            id,
            error: { code: -32000, message: "Upstream Parano1d node temporarily unavailable" },
          });
        } finally {
          if (acquired) upstreamSemaphore.release();
        }
      } catch {
        // H-1: Fail-closed catch-all prevents ANY malformed request from crashing the proxy.
        return sendJson(res, 400, {
          jsonrpc: "2.0",
          id,
          error: { code: -32600, message: "Malformed JSON-RPC request" },
        });
      } finally {
        releaseResources();
      }
    }

    req.on("end", () => {
      if (aborted || clientGone) {
        releaseResources();
        return;
      }
      handlerActive = true;
      handleBodyEnd().catch(() => {
        releaseResources();
        sendJson(res, 400, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Malformed JSON-RPC request" },
        });
      });
    });
  });

  // M-3: Bound slow-header / slow-body / connection floods directly on the HTTP server.
  server.headersTimeout = Number(options.headersTimeoutMs || 10_000);
  server.requestTimeout = Number(options.requestTimeoutMs || 20_000);
  server.keepAliveTimeout = Number(options.keepAliveTimeoutMs || 5_000);
  server.maxConnections = Number(options.maxConnections || 512);
  server.getProxyStats = () => ({
    activeInflightBytes,
    activeIps: activePerIp.size,
    activePerIp: Object.fromEntries(activePerIp.entries()),
    activeUpstream: upstreamSemaphore.getActive(),
    queuedUpstream: upstreamSemaphore.getQueued(),
  });

  return server;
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
  exceedsMaxDepth,
  normalizeRateLimitKey,
  ALLOWED_READ_METHODS,
  HEAVY_READ_METHODS,
  ALLOWED_SUBMIT_METHODS,
  MAX_READ_BYTES,
  MAX_SUBMIT_BYTES,
  MAX_JSON_DEPTH,
};
