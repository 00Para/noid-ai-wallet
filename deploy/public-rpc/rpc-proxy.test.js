"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const http = require("http");

const { createRpcProxyServer, normalizeRateLimitKey } = require("./rpc-proxy");

function httpReq(port, { method = "POST", path = "/", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const buf = body === null ? null : Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8");
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method,
        headers: {
          ...(buf ? { "Content-Length": String(buf.length) } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // ignore
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (buf) req.write(buf);
    req.end();
  });
}

describe("Public Parano1d JSON-RPC Allowlist Proxy", () => {
  it("allows allowlisted read/submit methods and hard-blocks wallet/admin/batch/oversized/rate-limited traffic", async () => {
    const upstreamSeen = [];
    const mockNode = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        upstreamSeen.push(body.method);
        const reply = JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { echoed: body.method } });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(reply);
      });
    });

    await new Promise((r) => mockNode.listen(0, "127.0.0.1", r));
    const nodePort = mockNode.address().port;

    const proxy = createRpcProxyServer({
      upstreamUrl: `http://127.0.0.1:${nodePort}`,
      readRpm: 50,
      submitRpm: 2,
      windowMs: 60_000,
    });
    await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
    const proxyPort = proxy.address().port;

    try {
      // 1. Health check works
      const hz = await httpReq(proxyPort, { method: "GET", path: "/healthz" });
      assert.equal(hz.status, 200);
      assert.equal(hz.json.ok, true);

      // 2. Non-POST to / rejected
      const badMethod = await httpReq(proxyPort, { method: "GET", path: "/" });
      assert.equal(badMethod.status, 405);

      // 3. Allowlisted NOID AI Wallet & No1d Swap read methods succeed
      for (const m of [
        "paranoid_blockCount",
        "paranoid_getNodeStatus",
        "paranoid_getBlockHeader",
        "paranoid_getEpochAnchor",
        "paranoid_getObjectInstances",
        "paranoid_estimateFeeDetailed",
        "paranoid_getTx",
        "paranoid_getChainInfo",
        "paranoid_getContractProtocol",
        "paranoid_getPeerCount",
        "paranoid_getSlotsByOwner",
        "paranoid_getObjectStatus",
        "paranoid_getMempoolStats",
        "paranoid_getMempoolInfo",
      ]) {
        const r = await httpReq(proxyPort, {
          headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.10" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: m, params: [] }),
        });
        assert.equal(r.status, 200, `expected ${m} allowed`);
        assert.equal(r.json.result.echoed, m);
      }

      // 4. Dangerous wallet/mining/admin/prototype methods HARD-BLOCKED with 403 and NEVER reach upstream
      const seenBeforeBlocked = upstreamSeen.length;
      for (const banned of [
        "paranoid_walletBalance",
        "paranoid_walletSend",
        "paranoid_walletWatchObject",
        "paranoid_createObject",
        "paranoid_stop",
        "paranoid_getMiningInfo",
        "paranoid_submitBlock",
        "__proto__",
        "constructor",
        "toString",
      ]) {
        const r = await httpReq(proxyPort, {
          headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.10" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: banned, params: [] }),
        });
        assert.equal(r.status, 403, `expected ${banned} blocked with 403`);
      }
      assert.equal(upstreamSeen.length, seenBeforeBlocked, "banned methods must never reach node");

      // 5. Batch JSON-RPC arrays rejected (cannot smuggle banned calls)
      const batch = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.10" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "paranoid_blockCount", params: [] },
          { jsonrpc: "2.0", id: 2, method: "paranoid_walletSend", params: [] },
        ]),
      });
      assert.equal(batch.status, 400);

      // 6. Oversized read call (> 32 KiB) rejected with 413
      const bigRead = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.11" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "paranoid_getObjectInstances",
          params: ["a".repeat(40_000)],
        }),
      });
      assert.equal(bigRead.status, 413);

      // 7. Large valid paranoid_submitTxIntent (~620 KiB hex GKR intent) succeeds and rate-limits at submitRpm=2
      const validLargeIntent = JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "paranoid_submitTxIntent",
        params: ["ab".repeat(300_000)],
      });
      const s1 = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.20" },
        body: validLargeIntent,
      });
      assert.equal(s1.status, 200);
      const s2 = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.20" },
        body: validLargeIntent,
      });
      assert.equal(s2.status, 200);
      const s3 = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.20" },
        body: validLargeIntent,
      });
      assert.equal(s3.status, 429);
      assert.ok(s3.headers["retry-after"]);

      // 8. H-1 regression: 10,000-level nested JSON array (~20 KB) MUST return 400 and NEVER crash the proxy!
      const deepBody = `{"jsonrpc":"2.0","id":1,"method":"paranoid_blockCount","params":${"[".repeat(10_000)}${"]".repeat(10_000)}}`;
      const deepRes = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.30" },
        body: deepBody,
      });
      assert.equal(deepRes.status, 400);
      const stillAlive = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.30" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "paranoid_blockCount", params: [] }),
      });
      assert.equal(stillAlive.status, 200);

      // 9. M-3 server timeout & connection bounds are configured
      assert.equal(proxy.requestTimeout, 20_000);
      assert.equal(proxy.headersTimeout, 10_000);
      assert.equal(proxy.maxConnections, 512);
    } finally {
      proxy.close();
      mockNode.close();
    }
  });

  it("enforces IPv6 /64 rate-limit bucketing (M-2), pre-body counting & in-flight byte cap (M-3), and 5x heavy read weighting (L-6)", async () => {
    assert.equal(normalizeRateLimitKey("2001:db8:abcd:1234::1"), "2001:0db8:abcd:1234::/64");
    assert.equal(normalizeRateLimitKey("2001:db8:abcd:1234:ffff:ffff:ffff:ffff"), "2001:0db8:abcd:1234::/64");
    assert.equal(normalizeRateLimitKey("::ffff:198.51.100.7"), "198.51.100.7");

    const mockNode = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }));
      });
    });
    await new Promise((r) => mockNode.listen(0, "127.0.0.1", r));
    const nodePort = mockNode.address().port;

    const proxy = createRpcProxyServer({
      upstreamUrl: `http://127.0.0.1:${nodePort}`,
      readRpm: 6,
      submitRpm: 2,
      windowMs: 60_000,
      maxTotalInflightBytes: 1024,
    });
    await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
    const proxyPort = proxy.address().port;

    try {
      // M-3 pre-body rate limiting: banned 403 calls consume quota from the same IPv6 /64 (M-2)
      for (let i = 1; i <= 6; i++) {
        const r = await httpReq(proxyPort, {
          headers: { "Content-Type": "application/json", "X-Real-IP": `2001:db8:cafe:1::${i}` },
          body: JSON.stringify({ jsonrpc: "2.0", id: i, method: "paranoid_walletSend", params: [] }),
        });
        assert.equal(r.status, 403);
      }
      const blocked7 = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "2001:db8:cafe:1::9999" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "paranoid_blockCount", params: [] }),
      });
      assert.equal(blocked7.status, 429, "7th call from same /64 must hit 429");

      // L-6: heavy scan method costs 5 tokens (1 pre-body + 4 extra), so 2nd heavy call exceeds readRpm=6
      const h1 = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.50" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "paranoid_getMempoolInfo", params: [] }),
      });
      assert.equal(h1.status, 200);
      const h2 = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.50" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "paranoid_getSlotsByOwner", params: [] }),
      });
      assert.equal(h2.status, 429, "second heavy scan must exceed readRpm=6");

      // M-3: request exceeding global maxTotalInflightBytes (1024) returns 503 cleanly
      const tooBusy = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.60" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "paranoid_blockCount", params: ["x".repeat(2048)] }),
      });
      assert.equal(tooBusy.status, 503);
    } finally {
      proxy.close();
      mockNode.close();
    }
  });
});
