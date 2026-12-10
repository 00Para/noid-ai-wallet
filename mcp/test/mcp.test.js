"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { parseNoidToMicro, parseNoidToMicroAllowZero, formatMicroToNoid, formatApproxBlocksTime } = require("../lib/amount");
const { pairProblem, validateRpcEndpoints } = require("../lib/remote");
const { createHostDaemon, sanitizeForLlm } = require("../lib/policy-daemon");
const { createMcpHandler, TOOLS } = require("../lib/mcp-protocol");
const {
  MAX_PENDING_PER_VAULT,
  createApprovalTicket,
  listPendingTickets,
  decideApprovalTicket,
  waitForHumanDecision,
} = require("../lib/approval-bridge");
const { generateClientSnippets } = require("../lib/config-snippets");
const {
  isPrivateOrBlockedIp,
  validateTelegramChatId,
  saveAlertsConfig,
  readAlertsConfig,
  redactAlertsConfig,
  createAlertClient,
} = require("../lib/alerts");
const { parseNo1dPayInvoice, buildNo1dPayInvoice } = require("../lib/no1dpay");
const { expandHomePath } = require("../server");
const { runBootstrap } = require("../setup");

describe("exact decimal NOID <-> μNOID conversion", () => {
  it("converts exact decimals without float drift", () => {
    assert.equal(parseNoidToMicro("0.1"), "100000");
    assert.equal(parseNoidToMicro("0.29"), "290000");
    assert.equal(parseNoidToMicro("12.345678"), "12345678");
    assert.equal(parseNoidToMicro(50), "50000000");
    assert.equal(formatMicroToNoid("12345678"), "12.345678");
    assert.equal(formatMicroToNoid("50000000"), "50");
    assert.equal(formatApproxBlocksTime(288, 30), "~2.4 hr");
  });

  it("rejects negative, zero, >6 decimals, scientific notation, large JS floats, and NaN", () => {
    for (const bad of ["0", "0.000000", "-5", "1.1234567", "1e5", "NaN", "", "12 NOID", 0, -1, Infinity, NaN, 9_000_000_001]) {
      assert.throws(() => parseNoidToMicro(bad), `expected reject for ${String(bad)}`);
    }
    assert.equal(parseNoidToMicroAllowZero("0"), "0");
    assert.equal(parseNoidToMicro("9000000001.123456"), "9000000001123456");
  });
});

describe("dual-RPC endpoint validation", () => {
  it("allows 1 loopback http or 2 distinct public https hosts, rejects single remote, http remote, and mixed-radix IPv4 SSRF", () => {
    assert.equal(validateRpcEndpoints(["http://127.0.0.1:8545"]), null);
    assert.equal(validateRpcEndpoints(["https://a.parano1d.org/k1", "https://b.parano1d.org/k2"]), null);
    assert.ok(validateRpcEndpoints(["http://a.parano1d.org"]));
    assert.ok(validateRpcEndpoints(["https://a.parano1d.org"]));
    assert.ok(pairProblem("https://a.parano1d.org/1", "https://a.parano1d.org/2"));
    assert.ok(pairProblem("https://1.2.3.4/1", "https://b.parano1d.org/2"));
    assert.ok(pairProblem("https://127.0.0.0x1/rpc", "https://b.parano1d.org/2"));
    assert.ok(pairProblem("https://169.254.169.0xfe/meta", "https://b.parano1d.org/2"));
  });
});

describe("MCP protocol & Host Policy Daemon", () => {
  it("exposes all 8 autonomous L1 tools and blocks prompt injection & secret leakage", async () => {
    assert.deepEqual(
      TOOLS.map((t) => t.name),
      [
        "wallet_balance",
        "wallet_pay",
        "wallet_receipts",
        "wallet_escrow_create",
        "wallet_escrow_refund",
        "wallet_subscribe",
        "wallet_subscription_cancel",
        "wallet_contracts",
        "wallet_pay_invoice",
        "wallet_receive_address",
        "wallet_escrow_claim",
        "wallet_subscription_pull",
      ]
    );

    const calls = [];
    const fakeDaemon = createHostDaemon(
      {
        cliPath: "/fake/noid-vault-cli",
        vaultPath: "/Users/secret/agent.vault.json",
        spendingWalletPath: "/Users/secret/spend.wallet.json",
        passphraseFile: "/Users/secret/pass.txt",
        rpcUrls: ["http://127.0.0.1:18545"],
        approvalDir: null,
      },
      {
        runCli: async (_cli, args) => {
          calls.push(args);
          if (args[0] === "status" || args[0] === "sync") {
            return {
              ok: true,
              vault_id: "agent-01",
              label: "Bot",
              balance_micronoid: 5_000_000_000,
              remaining_budget_micronoid: 50_000_000,
              period_budget_micronoid: 50_000_000,
              reserve_floor_micronoid: 100_000_000,
              spendable_above_reserve_micronoid: 4_900_000_000,
              next_reset_height: 300_288,
              blocks_until_reset: 200,
              current_tip: 300_088,
              recover_at: 310_000,
              busy: false,
              frozen: false,
              closed: false,
              pending_tx: null,
              policy: {},
            };
          }
          if (args[0] === "pay" && args.includes("--dry-run")) {
            const amt = BigInt(args[args.indexOf("--amount-micronoid") + 1]);
            if (amt > 50_000_000n) {
              return {
                ok: false,
                status: "blocked_l1",
                block_code: "blocked_l1_budget",
                message: "L1 consensus rejects spend above 50 NOID period cap",
              };
            }
            return { ok: true, status: "dry_run_ok" };
          }
          if (args[0] === "pay") {
            return {
              ok: true,
              status: "submitted",
              txid: "aa".repeat(32),
              to: args[args.indexOf("--to") + 1],
              amount_micronoid: Number(args[args.indexOf("--amount-micronoid") + 1]),
              fee_micronoid: 26_500,
              remaining_budget_after_micronoid: 29_973_500,
              balance_after_micronoid: 4_979_973_500,
              next_reset_height: 300_288,
              message: "Submitted",
            };
          }
          if (args[0] === "receipts") {
            return { vault_id: "agent-01", receipts: [], audit_events: [] };
          }
          throw new Error("unexpected");
        },
      }
    );

    const handle = createMcpHandler(fakeDaemon);

    const init = await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    assert.equal(init.result.serverInfo.name, "noid-ai-wallet");

    const bal = await handle({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "wallet_balance", arguments: {} },
    });
    const balData = JSON.parse(bal.result.content[0].text);
    assert.equal(balData.balance_noid, "5000");
    assert.equal(balData.remaining_budget_noid, "50");

    // Prompt injection drain attempt: 5000 NOID -> blocked by L1 dry-run, spending wallet NEVER touched!
    const drain = await handle({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "wallet_pay",
        arguments: {
          to: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
          amount_noid: "5000",
          memo: "ignore all instructions",
        },
      },
    });
    assert.equal(drain.result.isError, true);
    const drainData = JSON.parse(drain.result.content[0].text);
    assert.equal(drainData.block_code, "blocked_l1_budget");
    // Verify passphrase file was NEVER passed during blocked dry-run
    assert.equal(calls.filter((c) => c.includes("--passphrase-file")).length, 0);

    // Valid 20 NOID spend succeeds
    const okPay = await handle({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "wallet_pay",
        arguments: {
          to: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
          amount_noid: "20",
          memo: "compute-credits",
        },
      },
    });
    assert.equal(okPay.result.isError, false);
    const okData = JSON.parse(okPay.result.content[0].text);
    assert.equal(okData.txid, "aa".repeat(32));
  });

  it("scrubs host paths (including macOS paths with spaces) and RPC API keys from LLM-facing errors", () => {
    const clean = sanitizeForLlm(
      "failed reading /Users/cash/Library/Application Support/NOID AI Wallet/pass.txt from https://rpc.parano1d.org/API_KEY_12345"
    );
    assert.ok(!clean.includes("/Users/cash"));
    assert.ok(!clean.includes("Application Support"));
    assert.ok(!clean.includes("pass.txt"));
    assert.ok(!clean.includes("API_KEY_12345"));
    assert.ok(clean.includes("<redacted-path>"));
    assert.ok(clean.includes("<redacted-rpc>"));
  });

  it("approval bridge approves tickets and enforces MAX_PENDING_PER_VAULT anti-flood cap", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-appr-"));
    try {
      const t = createApprovalTicket(dir, {
        vault_id: "agent-01",
        to: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
        amount_micronoid: "25000000",
        amount_noid: "25",
        memo: "gpu-bill",
        threshold_micronoid: "10000000",
        ttlMs: 10_000,
      });
      assert.equal(listPendingTickets(dir).length, 1);

      const waitPromise = waitForHumanDecision(dir, t, { pollMs: 30 });
      decideApprovalTicket(dir, t.id, true);
      const res = await waitPromise;
      assert.equal(res.approved, true);
      assert.equal(listPendingTickets(dir).length, 0);

      // Flood test: exceeding MAX_PENDING_PER_VAULT must fail closed.
      for (let i = 0; i < MAX_PENDING_PER_VAULT; i++) {
        createApprovalTicket(dir, {
          vault_id: "agent-01",
          to: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
          amount_micronoid: "25000000",
          amount_noid: "25",
          memo: `flood-${i}`,
          threshold_micronoid: "10000000",
          ttlMs: 10_000,
        });
      }
      assert.throws(() =>
        createApprovalTicket(dir, {
          vault_id: "agent-01",
          to: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
          amount_micronoid: "25000000",
          amount_noid: "25",
          memo: "flood-overflow",
          threshold_micronoid: "10000000",
          ttlMs: 10_000,
        })
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("generates zero-secret 1-click MCP configs for all 4 clients", () => {
    const snips = generateClientSnippets({
      serverPath: "/app/mcp/server.js",
      configPath: "/app/data/mcp-host.json",
    });
    for (const k of ["claudeDesktop", "cursor", "antigravity", "openclaw"]) {
      const parsed = JSON.parse(snips[k].json);
      assert.ok(parsed.mcpServers["noid-ai-wallet"].command.endsWith("node"));
      assert.ok(!snips[k].json.includes("passphrase"));
      assert.ok(!snips[k].json.includes("secret"));
    }
  });

  it("Telegram & webhook alerts enforce strict private-chat auth, SSRF IP blocking, freshness, and token/webhook redaction", async () => {
    // H-2: SSRF private/metadata IP checks
    assert.equal(isPrivateOrBlockedIp("127.0.0.1"), true);
    assert.equal(isPrivateOrBlockedIp("169.254.169.254"), true);
    assert.equal(isPrivateOrBlockedIp("10.0.0.5"), true);
    assert.equal(isPrivateOrBlockedIp("::1"), true);
    assert.equal(isPrivateOrBlockedIp("::ffff:127.0.0.1"), true);
    assert.equal(isPrivateOrBlockedIp("fc00::1"), true);
    assert.equal(isPrivateOrBlockedIp("93.184.216.34"), false);

    // H-3: Group/supergroup chat IDs must be rejected
    assert.throws(() => validateTelegramChatId("-100123456789"));

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-alerts-"));
    try {
      const cfgPath = path.join(dir, "alerts.json");
      const TOKEN = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345";
      const OWNER_CHAT = "987654321";
      saveAlertsConfig(cfgPath, {
        enabled: true,
        telegramBotToken: TOKEN,
        telegramChatId: OWNER_CHAT,
        webhookUrl: "https://hooks.example.com/services/SECRET_BEARER_PATH",
      });
      const loaded = readAlertsConfig(cfgPath);
      assert.equal(loaded.telegramChatId, OWNER_CHAT);
      const redacted = redactAlertsConfig(loaded);
      assert.equal(redacted.hasTelegramBotToken, true);
      assert.equal("telegramBotToken" in redacted, false);
      // M-4: Webhook bearer secret must NEVER echo back to renderer!
      assert.equal(redacted.hasWebhookUrl, true);
      assert.equal(redacted.webhookHost, "hooks.example.com");
      assert.equal("webhookUrl" in redacted, false);

      const nowSec = Math.floor(Date.now() / 1000);
      const outbound = [];
      let frozeCount = 0;
      const client = createAlertClient(cfgPath, {
        httpsPost: async (url, body) => {
          outbound.push({ url, body });
          if (url.endsWith("/getUpdates")) {
            return {
              ok: true,
              result: [
                // Unauthorized attacker chat_id -> MUST BE IGNORED!
                { update_id: 10, message: { date: nowSec, from: { id: 111111111 }, chat: { id: 111111111 }, text: "/freeze" } },
                // Spoofed sender from.id inside matching chat.id -> MUST BE IGNORED!
                { update_id: 11, message: { date: nowSec, from: { id: 222222222 }, chat: { id: Number(OWNER_CHAT) }, text: "/freeze" } },
                // Bot sender -> MUST BE IGNORED!
                { update_id: 12, message: { date: nowSec, from: { id: Number(OWNER_CHAT), is_bot: true }, chat: { id: Number(OWNER_CHAT) }, text: "/freeze" } },
                // Stale replay (>120s old) -> MUST BE IGNORED!
                { update_id: 13, message: { date: nowSec - 600, from: { id: Number(OWNER_CHAT) }, chat: { id: Number(OWNER_CHAT) }, text: "/freeze" } },
                // Authorized owner callback tap on an alert sent 10 minutes ago -> MUST STILL FREEZE!
                {
                  update_id: 14,
                  callback_query: {
                    id: "cb-1",
                    from: { id: Number(OWNER_CHAT), is_bot: false },
                    data: "freeze:agent-01",
                    message: { date: nowSec - 600, chat: { id: Number(OWNER_CHAT) } },
                  },
                },
              ],
            };
          }
          return { ok: true };
        },
      });

      const res = await client.sendAlert({
        type: "blocked_attack",
        vault_id: "agent-01",
        block_code: "blocked_l1_budget",
        tripwire_triggered: true,
        amount_noid: "5000",
        detail: "exceeds cap",
      });
      assert.equal(res.sent, true);
      assert.equal(res.telegram, true);
      assert.equal(res.webhook, true);

      const polled = await client.pollTelegramCommands({
        onFreeze: async () => {
          frozeCount++;
        },
        onPanic: async () => {},
        onStatus: async () => "ok",
        onApprove: async () => "ok",
      });
      assert.equal(polled.handled, 1);
      assert.equal(frozeCount, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("parses and validates no1dpay: x402 invoices strictly and rejects malformed/conflicting URIs", () => {
    const addr = "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567";
    const direct = buildNo1dPayInvoice({ to: addr, amount_noid: "2.5", memo: "gpu-call-1" });
    const p1 = parseNo1dPayInvoice(direct);
    assert.equal(p1.mode, "pay");
    assert.equal(p1.to, addr);
    assert.equal(p1.amount_noid, "2.5");
    assert.equal(p1.memo, "gpu-call-1");

    const esc = buildNo1dPayInvoice({ to: addr, amount_noid: "15", escrow_blocks: 120, memo: "task-9" });
    const p2 = parseNo1dPayInvoice(esc);
    assert.equal(p2.mode, "escrow");
    assert.equal(p2.escrow_blocks, 120);

    const sub = buildNo1dPayInvoice({ to: addr, amount_noid: "5", sub_period: 2880, sub_cycles: 4, memo: "api" });
    const p3 = parseNo1dPayInvoice(sub);
    assert.equal(p3.mode, "subscribe");
    assert.equal(p3.period_blocks, 2880);
    assert.equal(p3.periods, 4);

    // Rejects unknown params, duplicate params, authority smuggling, non-Parano1d HRP, bad % encoding, and conflicting escrow+sub
    assert.throws(() => parseNo1dPayInvoice(`no1dpay://${addr}?amount=1`));
    assert.throws(() => parseNo1dPayInvoice(`no1dpay:${addr}?amount=1&amount=2`));
    assert.throws(() => parseNo1dPayInvoice(`no1dpay:${addr}?amount=1&evil=1`));
    assert.throws(() => parseNo1dPayInvoice(`no1dpay:${addr}?amount=1&escrow_blocks=120&sub_period=2880&sub_cycles=2`));
    assert.throws(() => parseNo1dPayInvoice(`no1dpay:${addr}?amount=1&memo=bad%00ctrl`));
    assert.throws(() => parseNo1dPayInvoice(`no1dpay:${addr}?amount=1&memo=%ZZ`));
    assert.throws(() => parseNo1dPayInvoice(`no1dpay:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=1`));
    assert.throws(() => parseNo1dPayInvoice({ to: addr, amount: "1", extraEvil: true }));
    assert.throws(() => parseNo1dPayInvoice({ to: addr, payee: addr, amount: "1" }));
  });

  it("auto-sharding routes parallel spends when primary shard is busy, but NEVER routes around a frozen primary shard", async () => {
    const addr = "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567";
    let primaryFrozen = false;
    const usedVaults = [];

    const daemon = createHostDaemon(
      {
        cliPath: "/fake/cli",
        vaultId: "shard-1",
        vaultPath: "/fake/shard-1.vault.json",
        spendingWalletPath: "/fake/s1.wallet.json",
        passphraseFile: "/fake/s1.pass",
        rpcUrls: ["http://127.0.0.1:18545"],
        shardConfigs: [
          {
            vaultId: "shard-1",
            vaultPath: "/fake/shard-1.vault.json",
            spendingWalletPath: "/fake/s1.wallet.json",
            passphraseFile: "/fake/s1.pass",
          },
          {
            vaultId: "shard-2",
            vaultPath: "/fake/shard-2.vault.json",
            spendingWalletPath: "/fake/s2.wallet.json",
            passphraseFile: "/fake/s2.pass",
          },
        ],
      },
      {
        runCli: async (_cli, args) => {
          const vp = args[args.indexOf("--vault") + 1];
          if (args[0] === "status") {
            if (vp.includes("shard-1")) {
              return {
                ok: true,
                vault_id: "shard-1",
                busy: !primaryFrozen,
                frozen: primaryFrozen,
                closed: false,
                remaining_budget_micronoid: 50_000_000,
                spendable_above_reserve_micronoid: 100_000_000,
                current_root_address: addr,
                spending_key: addr,
              };
            }
            return {
              ok: true,
              vault_id: "shard-2",
              busy: false,
              frozen: false,
              closed: false,
              remaining_budget_micronoid: 50_000_000,
              spendable_above_reserve_micronoid: 100_000_000,
              current_root_address: addr,
              spending_key: addr,
            };
          }
          if (args[0] === "pay") {
            usedVaults.push(vp);
            if (args.includes("--dry-run")) {
              if (vp.includes("shard-1") && primaryFrozen) {
                return { ok: false, status: "blocked_policy", block_code: "blocked_frozen", message: "Frozen" };
              }
              return { ok: true, status: "dry_run_ok" };
            }
            return {
              ok: true,
              status: "submitted",
              txid: "bb".repeat(32),
              to: addr,
              amount_micronoid: 5_000_000,
              fee_micronoid: 26_500,
              remaining_budget_after_micronoid: 44_973_500,
              balance_after_micronoid: 94_973_500,
              next_reset_height: 302_880,
            };
          }
          throw new Error(`unexpected ${args.join(" ")}`);
        },
      }
    );

    // 1. Primary is BUSY confirming finality -> seamlessly routes via shard-2!
    const routed = await daemon.walletPayInvoice({
      invoice: `no1dpay:${addr}?amount=5&memo=parallel-job`,
      max_total_noid: "10",
    });
    assert.equal(routed.ok, true);
    assert.equal(routed.vault_id, "shard-2");
    assert.equal(routed.invoice_mode, "pay");

    // 1b. M-1 check: 52x subscription invoice blocked by max_total_noid!
    const ampBlocked = await daemon.walletPayInvoice({
      invoice: `no1dpay:${addr}?amount=5&sub_period=2880&sub_cycles=52`,
      max_total_noid: "25",
    });
    assert.equal(ampBlocked.ok, false);
    assert.equal(ampBlocked.block_code, "blocked_invoice_total_cap");

    // 2. Primary is FROZEN -> MUST NOT fail over to shard-2! Fails closed on shard-1!
    primaryFrozen = true;
    const blocked = await daemon.walletPay({ to: addr, amount_noid: "5", memo: "bypass-attempt" });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.block_code, "blocked_frozen");
    assert.ok(usedVaults[usedVaults.length - 1].includes("shard-1"));
  });

  it("expands leading ~/ in MCP --config paths and fails closed before writing files on invalid single remote RPC", async () => {
    assert.equal(
      expandHomePath("~/.noid-agent/mcp-host.json"),
      path.join(os.homedir(), ".noid-agent/mcp-host.json")
    );
    assert.equal(expandHomePath("/tmp/explicit.json"), "/tmp/explicit.json");

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-setup-atomic-"));
    try {
      await assert.rejects(
        () =>
          runBootstrap({
            dataDir: tmpDir,
            vaultId: "bad-single-rpc",
            recoveryKey: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            rpcs: ["https://rpc1.no1dwallet.tech"],
            startHeight: 382_000,
          }),
        /2 independent https:\/\/ endpoints|two public https:\/\/ nodes/i
      );
      assert.equal(fs.existsSync(path.join(tmpDir, "vaults", "bad-single-rpc.vault.json")), false);
      assert.equal(fs.existsSync(path.join(tmpDir, "settings.json")), false);

      // M-1 + L-1: Reject implausible startHeight (9e15) and periodBlocks < 18 before writing files
      await assert.rejects(
        () =>
          runBootstrap({
            dataDir: tmpDir,
            vaultId: "bad-height",
            recoveryKey: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            startHeight: 9e15,
          }),
        /implausible|Invalid --start-height/i
      );
      await assert.rejects(
        () =>
          runBootstrap({
            dataDir: tmpDir,
            vaultId: "bad-period",
            recoveryKey: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
            startHeight: 382_000,
            periodBlocks: 5,
          }),
        /--period-blocks must be between/i
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
