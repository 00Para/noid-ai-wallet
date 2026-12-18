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

  it("hardens paranoid_getBlockHeader batches (H-1): valid batch, dedupe, per-item tokens, disconnect cancel, first-error short-circuit, invalid/oversize rejection, global semaphore & byte budget", async () => {
    let seenHeights = [];
    let activeUpstreamMax = 0;
    let activeUpstreamNow = 0;
    let mode = "ok";
    let slowRelease = null;
    let firstSlowStarted = null;
    let firstSlowAborted = null;

    const mockNode = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const h = body.params[0];
        seenHeights.push(h);
        activeUpstreamNow++;
        if (activeUpstreamNow > activeUpstreamMax) activeUpstreamMax = activeUpstreamNow;
        const done = () => {
          activeUpstreamNow = Math.max(0, activeUpstreamNow - 1);
        };

        if (mode === "slow-disconnect") {
          req.on("close", () => {
            if (!res.writableFinished && firstSlowAborted) firstSlowAborted(h);
          });
          if (firstSlowStarted) firstSlowStarted(h);
          const timer = setTimeout(() => {
            done();
            if (!res.destroyed && !res.writableEnded) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { height: h } }));
            }
          }, 120);
          if (slowRelease) slowRelease.push(() => clearTimeout(timer));
          return;
        }
        if (mode === "fail-first") {
          setTimeout(() => {
            done();
            if (!res.destroyed && !res.writableEnded) {
              res.writeHead(500, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "boom" }));
            }
          }, h === 10 ? 10 : 80);
          return;
        }
        if (mode === "big-response") {
          setTimeout(() => {
            done();
            if (!res.destroyed && !res.writableEnded) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { blob: "z".repeat(4000) } }));
            }
          }, 5);
          return;
        }
        setTimeout(() => {
          done();
          if (!res.destroyed && !res.writableEnded) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { height: h } }));
          }
        }, 15);
      });
    });

    await new Promise((r) => mockNode.listen(0, "127.0.0.1", r));
    const nodePort = mockNode.address().port;

    const proxy = createRpcProxyServer({
      upstreamUrl: `http://127.0.0.1:${nodePort}`,
      readRpm: 10,
      headerBatchRpm: 10,
      submitRpm: 2,
      windowMs: 60_000,
      maxGlobalUpstreamConcurrency: 2,
      maxConcurrentPerIp: 1,
      maxTotalInflightBytes: 8192,
    });
    await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
    const proxyPort = proxy.address().port;

    try {
      // 1. Valid batch with heterogeneous IDs succeeds and obeys global concurrency semaphore (<= 2)
      seenHeights = [];
      activeUpstreamMax = 0;
      const validBatch = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.70" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: "a", method: "paranoid_getBlockHeader", params: [100] },
          { jsonrpc: "2.0", id: 2, method: "paranoid_getBlockHeader", params: [101] },
          { jsonrpc: "2.0", id: null, method: "paranoid_getBlockHeader", params: [102] },
          { jsonrpc: "2.0", id: 4, method: "paranoid_getBlockHeader", params: [103] },
        ]),
      });
      assert.equal(validBatch.status, 200);
      assert.deepEqual(
        validBatch.json.map((x) => [x.id, x.result.height]),
        [["a", 100], [2, 101], [null, 102], [4, 103]]
      );
      assert.ok(activeUpstreamMax <= 2, `global upstream semaphore exceeded: ${activeUpstreamMax}`);
      assert.equal(proxy.getProxyStats().activeInflightBytes, 0);

      // 2. Duplicate-height dedupe: 6 items referencing 2 heights -> only 2 upstream calls, all 6 IDs preserved
      seenHeights = [];
      const dedupeBatch = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.70" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: "x1", method: "paranoid_getBlockHeader", params: [500] },
          { jsonrpc: "2.0", id: "x2", method: "paranoid_getBlockHeader", params: [500] },
          { jsonrpc: "2.0", id: "x3", method: "paranoid_getBlockHeader", params: [501] },
          { jsonrpc: "2.0", id: "x4", method: "paranoid_getBlockHeader", params: [500] },
          { jsonrpc: "2.0", id: "x5", method: "paranoid_getBlockHeader", params: [501] },
          { jsonrpc: "2.0", id: "x6", method: "paranoid_getBlockHeader", params: [501] },
        ]),
      });
      assert.equal(dedupeBatch.status, 200);
      assert.equal(seenHeights.length, 2, `expected 2 deduped upstream calls, got ${seenHeights.length}`);
      assert.deepEqual(
        dedupeBatch.json.map((x) => [x.id, x.result.height]),
        [["x1", 500], ["x2", 500], ["x3", 501], ["x4", 500], ["x5", 501], ["x6", 501]]
      );

      // 3. Per-item token billing: headerBatchRpm=10 already spent above (4 + 6) -> next batch rejected with 429 before any upstream call!
      seenHeights = [];
      const rlBatch = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.70" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "paranoid_getBlockHeader", params: [900] },
          { jsonrpc: "2.0", id: 2, method: "paranoid_getBlockHeader", params: [901] },
        ]),
      });
      assert.equal(rlBatch.status, 429);
      assert.equal(seenHeights.length, 0, "rate-limited batch must make zero upstream calls");

      // Also fresh IP asking for 11 items when headerBatchRpm=10 -> rejected immediately with 429 and 0 upstream calls
      seenHeights = [];
      const overBudget = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.71" },
        body: JSON.stringify(
          Array.from({ length: 11 }, (_, i) => ({
            jsonrpc: "2.0",
            id: i + 1,
            method: "paranoid_getBlockHeader",
            params: [1000 + i],
          }))
        ),
      });
      assert.equal(overBudget.status, 429);
      assert.equal(seenHeights.length, 0);
      // D-1: Rejected over-budget batch must NOT drain tokens for subsequent normal reads or smaller batches!
      const afterRejectedRead = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.71" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "paranoid_blockCount", params: [] }),
      });
      assert.equal(afterRejectedRead.status, 200);
      const afterRejectedSmallBatch = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.71" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "paranoid_getBlockHeader", params: [1001] },
          { jsonrpc: "2.0", id: 2, method: "paranoid_getBlockHeader", params: [1002] },
        ]),
      });
      assert.equal(afterRejectedSmallBatch.status, 200);

      // 4. Client disconnect cancellation stops queued heights and holds/releases concurrency slot cleanly
      mode = "slow-disconnect";
      seenHeights = [];
      slowRelease = [];
      let abortedCount = 0;
      const startedP = new Promise((r) => {
        firstSlowStarted = () => r();
      });
      firstSlowAborted = () => {
        abortedCount++;
      };
      const reqBody = Buffer.from(
        JSON.stringify(
          Array.from({ length: 8 }, (_, i) => ({
            jsonrpc: "2.0",
            id: i + 1,
            method: "paranoid_getBlockHeader",
            params: [2000 + i],
          }))
        ),
        "utf8"
      );
      const clientReq = http.request({
        hostname: "127.0.0.1",
        port: proxyPort,
        path: "/",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(reqBody.length),
          "X-Real-IP": "198.51.100.72",
        },
      });
      clientReq.on("error", () => {});
      clientReq.write(reqBody);
      clientReq.end();
      await startedP;
      clientReq.destroy();
      await new Promise((r) => setTimeout(r, 80));
      assert.ok(seenHeights.length < 8, `disconnect must stop queued batch heights (saw ${seenHeights.length})`);
      assert.ok(abortedCount >= 1 || proxy.getProxyStats().activeUpstream === 0);
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(proxy.getProxyStats().activeIps, 0, "per-IP slot must release cleanly after workers exit");
      assert.equal(proxy.getProxyStats().activeInflightBytes, 0);
      for (const cancel of slowRelease) cancel();

      // 5. First-error short-circuit aborts remaining batch work and returns 502
      mode = "fail-first";
      seenHeights = [];
      const errBatch = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.73" },
        body: JSON.stringify(
          Array.from({ length: 8 }, (_, i) => ({
            jsonrpc: "2.0",
            id: i + 1,
            method: "paranoid_getBlockHeader",
            params: [10 + i],
          }))
        ),
      });
      assert.equal(errBatch.status, 502);
      assert.ok(seenHeights.length < 8, `first error must short-circuit remaining heights (saw ${seenHeights.length})`);
      assert.equal(proxy.getProxyStats().activeInflightBytes, 0);

      // 6. Upstream response bytes accounted against maxTotalInflightBytes (8192) -> 503 and released cleanly
      mode = "big-response";
      const memBatch = await httpReq(proxyPort, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.74" },
        body: JSON.stringify([
          { jsonrpc: "2.0", id: 1, method: "paranoid_getBlockHeader", params: [3001] },
          { jsonrpc: "2.0", id: 2, method: "paranoid_getBlockHeader", params: [3002] },
          { jsonrpc: "2.0", id: 3, method: "paranoid_getBlockHeader", params: [3003] },
        ]),
      });
      assert.equal(memBatch.status, 503);
      assert.equal(proxy.getProxyStats().activeInflightBytes, 0);

      // 7. Oversize & invalid batch rejection (empty, >256, negative height, wrong method, extra params)
      mode = "ok";
      const invalidBatches = [
        [],
        [{ jsonrpc: "2.0", id: 1, method: "paranoid_getBlockHeader", params: [-1] }],
        [{ jsonrpc: "2.0", id: 1, method: "paranoid_getBlockHeader", params: [1, 2] }],
        [{ jsonrpc: "2.0", id: 1, method: "paranoid_blockCount", params: [] }],
      ];
      for (const [idx, payload] of invalidBatches.entries()) {
        const res = await httpReq(proxyPort, {
          headers: { "Content-Type": "application/json", "X-Real-IP": `198.51.100.${80 + idx}` },
          body: JSON.stringify(payload),
        });
        assert.equal(res.status, 400, `invalid batch #${idx} must return 400`);
      }
      // >256 items (>16 KiB) checked on a proxy whose inflight budget fits the request body
      const oversizeProxy = createRpcProxyServer({
        upstreamUrl: `http://127.0.0.1:${nodePort}`,
        readRpm: 10,
        maxTotalInflightBytes: 128 * 1024,
      });
      await new Promise((r) => oversizeProxy.listen(0, "127.0.0.1", r));
      try {
        const tooMany = await httpReq(oversizeProxy.address().port, {
          headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.90" },
          body: JSON.stringify(
            Array.from({ length: 257 }, (_, i) => ({
              jsonrpc: "2.0",
              id: i,
              method: "paranoid_getBlockHeader",
              params: [i],
            }))
          ),
        });
        assert.equal(tooMany.status, 400, "257-item batch must return 400");
        assert.equal(oversizeProxy.getProxyStats().activeInflightBytes, 0);
      } finally {
        oversizeProxy.close();
      }
    } finally {
      proxy.close();
      mockNode.close();
    }
  });

  it("uses dedicated HEADER_BATCH_RPM=600 bucket alongside default READ_RPM=180 without draining tokens on 429 (D-1)", async () => {
    const mockNode = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const result =
          body.method === "paranoid_getBlockHeader" ? { height: body.params[0] } : { tip: 382_000 };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }));
      });
    });
    await new Promise((r) => mockNode.listen(0, "127.0.0.1", r));
    const proxy = createRpcProxyServer({
      upstreamUrl: `http://127.0.0.1:${mockNode.address().port}`,
    });
    await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
    const port = proxy.address().port;
    const makeBatch = (count, offset = 0) =>
      JSON.stringify(
        Array.from({ length: count }, (_, i) => ({
          jsonrpc: "2.0",
          id: i + 1,
          method: "paranoid_getBlockHeader",
          params: [offset + i],
        }))
      );

    try {
      const b1 = await httpReq(port, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.200" },
        body: makeBatch(250, 10_000),
      });
      assert.equal(b1.status, 200);
      assert.equal(b1.json.length, 250);

      const b2 = await httpReq(port, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.200" },
        body: makeBatch(250, 20_000),
      });
      assert.equal(b2.status, 200);
      assert.equal(b2.json.length, 250);

      // 3rd 250-height batch exceeds HEADER_BATCH_RPM=600 (500 + 250 > 600) -> 429 cleanly without draining remaining 100
      const b3 = await httpReq(port, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.200" },
        body: makeBatch(250, 30_000),
      });
      assert.equal(b3.status, 429);

      // Normal single read still succeeds AND remaining 100-header batch still succeeds!
      const single = await httpReq(port, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.200" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "paranoid_blockCount", params: [] }),
      });
      assert.equal(single.status, 200);

      const bRemainder = await httpReq(port, {
        headers: { "Content-Type": "application/json", "X-Real-IP": "198.51.100.200" },
        body: makeBatch(100, 40_000),
      });
      assert.equal(bRemainder.status, 200);
      assert.equal(bRemainder.json.length, 100);
    } finally {
      proxy.close();
      mockNode.close();
    }
  });
});
