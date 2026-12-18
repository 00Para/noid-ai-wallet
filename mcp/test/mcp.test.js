"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { parseNoidToMicro, parseNoidToMicroAllowZero, formatMicroToNoid, formatApproxBlocksTime } = require("../lib/amount");
const { pairProblem, validateRpcEndpoints } = require("../lib/remote");
const { createHostDaemon, loadHostConfig, sanitizeForLlm } = require("../lib/policy-daemon");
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
const { buildMinimalCliEnv } = require("../lib/cli-env");
const {
  resolveVaultCliBinary,
  PLATFORM_PACKAGES,
  isUsableBinary,
  sha256File,
  verifyBinarySha256,
} = require("../lib/cli-resolver");
const { ensurePrivateDir } = require("../lib/bootstrap");
const winacl = require("../lib/winacl");
const { expandHomePath, loadDaemonOrDiscovery } = require("../server");
const { runBootstrap, runRepin, readSecretFile0600, MCP_PACKAGE_SPEC } = require("../setup");
const { verifyLocalManifests } = require("../../scripts/verify-npm-release");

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
      assert.match(parsed.mcpServers["noid-ai-wallet"].command, /node(\.exe)?$/i);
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

  it("buildMinimalCliEnv preserves required Windows OS vars while stripping secrets and NODE_OPTIONS", () => {
    const winEnv = buildMinimalCliEnv(
      {
        Path: "C:\\Windows\\System32;C:\\Windows",
        SystemRoot: "C:\\Windows",
        windir: "C:\\Windows",
        TEMP: "C:\\Users\\00\\AppData\\Local\\Temp",
        TMP: "C:\\Users\\00\\AppData\\Local\\Temp",
        USERPROFILE: "C:\\Users\\00",
        PATHEXT: ".COM;.EXE;.BAT",
        ComSpec: "C:\\Windows\\System32\\cmd.exe",
        OPENAI_API_KEY: "sk-secret",
        ANTHROPIC_API_KEY: "sk-ant-secret",
        NODE_OPTIONS: "--require /evil.js",
        AWS_SECRET_ACCESS_KEY: "aws-secret",
      },
      "win32"
    );
    assert.equal(winEnv.SystemRoot, "C:\\Windows");
    assert.equal(winEnv.WINDIR, "C:\\Windows");
    assert.equal(winEnv.TEMP, "C:\\Users\\00\\AppData\\Local\\Temp");
    assert.equal(winEnv.USERPROFILE, "C:\\Users\\00");
    assert.equal("OPENAI_API_KEY" in winEnv, false);
    assert.equal("ANTHROPIC_API_KEY" in winEnv, false);
    assert.equal("NODE_OPTIONS" in winEnv, false);
    assert.equal("AWS_SECRET_ACCESS_KEY" in winEnv, false);

    const unixEnv = buildMinimalCliEnv(
      { PATH: "/usr/bin", HOME: "/home/agent", TMPDIR: "/tmp", ANTHROPIC_API_KEY: "secret", NODE_OPTIONS: "--inspect" },
      "linux"
    );
    assert.deepEqual(unixEnv, { PATH: "/usr/bin", HOME: "/home/agent", TMPDIR: "/tmp" });
  });

  it("supports unconfigured discovery mode (initialize + tools/list) while failing closed on tools/call, explicit missing config, and insecure default config", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-discovery-test-"));
    try {
      const missingDefault = path.join(tmpDir, "missing-mcp-host.json");
      const disc = loadDaemonOrDiscovery({ configPath: missingDefault, explicitConfig: false });
      assert.equal(disc.configured, false);

      const handle = createMcpHandler(disc.daemon);
      const init = await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      assert.equal(init.result.serverInfo.name, "noid-ai-wallet");
      const list = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
      assert.equal(list.result.tools.length, 12);

      const call = await handle({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "wallet_balance", arguments: {} },
      });
      assert.equal(call.result.isError, true);
      const payload = JSON.parse(call.result.content[0].text);
      assert.equal(payload.status, "unconfigured");

      // Explicit --config missing MUST fail closed (never fall back to discovery mode)
      assert.throws(() => loadDaemonOrDiscovery({ configPath: missingDefault, explicitConfig: true }));

      // Insecure 0644 implicit default config MUST fail closed on Unix (never mask permission errors)
      if (process.platform !== "win32") {
        const badPerm = path.join(tmpDir, "bad-perm.json");
        fs.writeFileSync(badPerm, JSON.stringify({ vaultPath: "/tmp/v", cliPath: "/tmp/c" }), { mode: 0o644 });
        fs.chmodSync(badPerm, 0o644);
        assert.throws(
          () => loadDaemonOrDiscovery({ configPath: badPerm, explicitConfig: false }),
          /permissions too permissive/i
        );
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("resolves optional_dependency binaries cleanly, verifies SHA-256, rejects symlinks, skips monorepo dirs in node_modules, and disables PATH fallback", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-cli-res-"));
    try {
      const fakeBin = path.join(tmpDir, "noid-vault-cli");
      fs.writeFileSync(fakeBin, "#!/bin/sh\n");
      const fakeSha = sha256File(fakeBin);
      const resolved = resolveVaultCliBinary({
        platform: "darwin",
        arch: "arm64",
        expectedSha256: fakeSha,
        resolveFn: (spec) => {
          if (spec === "@00para/noid-vault-cli-darwin-arm64/bin/noid-vault-cli") return fakeBin;
          throw new Error("not found");
        },
      });
      assert.equal(resolved.found, true);
      assert.equal(resolved.source, "optional_dependency");
      assert.equal(resolved.path, fakeBin);
      assert.equal(resolved.sha256, fakeSha);

      // M-1: Wrong SHA-256 fails closed
      assert.throws(
        () => verifyBinarySha256(fakeBin, "0".repeat(64)),
        /SHA-256 mismatch/i
      );

      // M-1: Symlink binary rejected
      const symBin = path.join(tmpDir, "sym-vault-cli");
      fs.symlinkSync(fakeBin, symBin);
      assert.equal(isUsableBinary(symBin), false);
      assert.throws(() => resolveVaultCliBinary({ cliPath: symBin }), /symlink|non-regular/i);

      // H-2: Missing pinned cliPath MUST fail closed (never fall back to optional_dependency or PATH)
      const missingPinned = path.join(tmpDir, "does-not-exist-cli");
      const savedPath = process.env.PATH;
      process.env.PATH = tmpDir;
      try {
        assert.throws(
          () =>
            resolveVaultCliBinary({
              cliPath: missingPinned,
              resolveFn: () => fakeBin,
            }),
          /Pinned cliPath/i
        );
      } finally {
        process.env.PATH = savedPath;
      }

      // M-1: Inside node_modules, monorepo ../../target/release and ../../bin are skipped and PATH is never searched
      const fakeRepo = path.join(tmpDir, "fake-repo");
      const nmBase = path.join(fakeRepo, "node_modules", "@00para", "noid-ai-wallet-mcp", "lib");
      fs.mkdirSync(nmBase, { recursive: true });
      const rogueRel = path.join(fakeRepo, "node_modules", "@00para", "target", "release");
      fs.mkdirSync(rogueRel, { recursive: true });
      fs.writeFileSync(path.join(rogueRel, "noid-vault-cli"), "#!/bin/sh\n");
      const rogueBin = path.join(fakeRepo, "node_modules", "@00para", "bin");
      fs.mkdirSync(rogueBin, { recursive: true });
      fs.writeFileSync(path.join(rogueBin, "noid-vault-cli"), "#!/bin/sh\n");
      const prevPath = process.env.PATH;
      process.env.PATH = tmpDir;
      try {
        const miss = resolveVaultCliBinary({
          platform: "darwin",
          arch: "arm64",
          baseDir: nmBase,
          resolveFn: () => {
            throw new Error("not found");
          },
        });
        assert.equal(miss.found, false);
        assert.equal(miss.path, null);
        assert.ok(miss.hint.includes("@00para/noid-vault-cli-darwin-arm64"));
      } finally {
        process.env.PATH = prevPath;
      }

      // M-1: target/debug is never used even outside node_modules
      const dbgRepo = path.join(tmpDir, "dbg-repo");
      const dbgBase = path.join(dbgRepo, "mcp", "lib");
      const dbgDir = path.join(dbgRepo, "target", "debug");
      fs.mkdirSync(dbgBase, { recursive: true });
      fs.mkdirSync(dbgDir, { recursive: true });
      fs.writeFileSync(path.join(dbgDir, "noid-vault-cli"), "#!/bin/sh\n");
      const dbgMiss = resolveVaultCliBinary({
        platform: "darwin",
        arch: "arm64",
        baseDir: dbgBase,
        resolveFn: () => {
          throw new Error("not found");
        },
      });
      assert.equal(dbgMiss.found, false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces H-2, M-2, M-4, M-5, M-6, L-1, and L-3 security invariants", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-sec-remed-"));
    try {
      const cfgDir = path.join(tmpDir, "cfg");
      fs.mkdirSync(cfgDir, { mode: 0o700 });
      const fakeCli = path.join(tmpDir, "noid-vault-cli");
      fs.writeFileSync(fakeCli, "#!/bin/sh\n");
      const cliSha = sha256File(fakeCli);

      // H-2: Missing pinned cliPath in mcp-host.json fails closed even when noid-vault-cli is on PATH
      const pinnedMissingCfg = path.join(cfgDir, "missing-cli.json");
      fs.writeFileSync(
        pinnedMissingCfg,
        JSON.stringify({ cliPath: path.join(tmpDir, "missing-bin"), vaultPath: path.join(tmpDir, "v.json") }),
        { mode: 0o600 }
      );
      const savedPath = process.env.PATH;
      process.env.PATH = tmpDir;
      try {
        assert.throws(() => loadHostConfig(pinnedMissingCfg), /Pinned cliPath/i);
      } finally {
        process.env.PATH = savedPath;
      }

      // M-2: cliSha256 mismatch in mcp-host.json fails closed; matching cliSha256 succeeds
      const goodCfgPath = path.join(cfgDir, "good.json");
      fs.writeFileSync(
        goodCfgPath,
        JSON.stringify({ cliPath: fakeCli, cliSha256: cliSha, vaultPath: path.join(tmpDir, "v.json") }),
        { mode: 0o600 }
      );
      assert.equal(loadHostConfig(goodCfgPath).cliSha256, cliSha);
      const badShaCfg = path.join(cfgDir, "bad-sha.json");
      fs.writeFileSync(
        badShaCfg,
        JSON.stringify({ cliPath: fakeCli, cliSha256: "f".repeat(64), vaultPath: path.join(tmpDir, "v.json") }),
        { mode: 0o600 }
      );
      assert.throws(() => loadHostConfig(badShaCfg), /SHA-256 mismatch/i);

      // L-1: Symlinked parent config dir rejected
      const symParent = path.join(tmpDir, "sym-cfg");
      fs.symlinkSync(cfgDir, symParent);
      assert.throws(
        () => loadHostConfig(path.join(symParent, "good.json")),
        /parent directory must be a real non-symlink/i
      );

      // M-4: Windows check rejects non-owner-only parent ACL and symlinked files before reading
      const badAclWin = { checkOwnerOnly: () => ({ ok: false, why: "open to others" }) };
      assert.throws(
        () => loadHostConfig(goodCfgPath, { platform: "win32", winacl: badAclWin }),
        /not owner-only/i
      );
      const symCfgFile = path.join(cfgDir, "sym.json");
      fs.symlinkSync(goodCfgPath, symCfgFile);
      assert.throws(
        () => loadHostConfig(symCfgFile, { platform: "win32", winacl: { checkOwnerOnly: () => ({ ok: true }) } }),
        /symlink|reparse/i
      );
      const passFile = path.join(cfgDir, "backup.pass");
      fs.writeFileSync(passFile, "offline-passphrase-123456\n", { mode: 0o600 });
      assert.throws(
        () => readSecretFile0600(passFile, { platform: "win32", winacl: badAclWin }),
        /not owner-only/i
      );
      const symPass = path.join(cfgDir, "sym.pass");
      fs.symlinkSync(passFile, symPass);
      assert.throws(
        () => readSecretFile0600(symPass, { platform: "win32", winacl: { checkOwnerOnly: () => ({ ok: true }) } }),
        /symlink|reparse/i
      );

      // M-5: ensurePrivateDir enforces mode 0700 and rejects symlinks
      if (process.platform !== "win32") {
        const privDir = path.join(tmpDir, "priv");
        fs.mkdirSync(privDir, { mode: 0o755 });
        fs.chmodSync(privDir, 0o755);
        ensurePrivateDir(privDir);
        assert.equal(fs.lstatSync(privDir).mode & 0o077, 0);
        assert.throws(() => ensurePrivateDir(symParent), /symlink/i);
      }

      // L-3: winacl.makeOwnerOnlyDir caches successful Windows hardening per resolved path with 60s TTL
      winacl.clearOwnerOnlyDirCache();
      let execCalls = 0;
      let fakeNow = 1_000_000;
      const fakeFs = {
        mkdirSync() {},
        lstatSync() {
          return { isSymbolicLink: () => false, isDirectory: () => true };
        },
      };
      const fakeExec = (file) => {
        execCalls++;
        if (String(file).includes("powershell")) {
          return "O:S-1-5-21-1-2-3-1000G:S-1-5-18D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        }
        return "";
      };
      const winOpts = {
        platform: "win32",
        fs: fakeFs,
        env: { SystemRoot: "C:\\Windows" },
        userSid: "S-1-5-21-1-2-3-1000",
        exec: fakeExec,
        now: () => fakeNow,
      };
      winacl.makeOwnerOnlyDir("C:\\Users\\test\\noid-cache-dir", winOpts);
      const afterFirst = execCalls;
      assert.ok(afterFirst >= 2);
      fakeNow += winacl.OWNER_ONLY_CACHE_TTL_MS - 1;
      winacl.makeOwnerOnlyDir("C:\\Users\\test\\noid-cache-dir\\", winOpts);
      assert.equal(execCalls, afterFirst, "second call inside TTL on cached Windows dir must not spawn subprocesses");
      fakeNow += 2;
      winacl.makeOwnerOnlyDir("C:\\Users\\test\\noid-cache-dir\\", winOpts);
      const afterExpiry = execCalls;
      assert.ok(afterExpiry > afterFirst, "cache entry must expire after 60s TTL");
      winacl.clearOwnerOnlyDirCache();
      winacl.makeOwnerOnlyDir("C:\\Users\\test\\noid-cache-dir", winOpts);
      assert.ok(execCalls > afterExpiry, "clearing cache must re-verify dir");

      // Upgrade `repin` command: updates cliSha256 atomically (0600), preserves existing fields, fails closed on bad perms/symlinks
      const repinCfgPath = path.join(cfgDir, "repin.json");
      const oldSha = "a".repeat(64);
      fs.writeFileSync(
        repinCfgPath,
        JSON.stringify({ cliPath: "auto", cliSha256: oldSha, vaultPath: path.join(tmpDir, "v.json"), vaultId: "v-1" }),
        { mode: 0o600 }
      );
      const repinRes = runRepin(
        { configPath: repinCfgPath },
        {
          resolveCliOpts: {
            platform: "darwin",
            arch: "arm64",
            resolveFn: (spec) => {
              if (spec === "@00para/noid-vault-cli-darwin-arm64/bin/noid-vault-cli") return fakeCli;
              throw new Error("not found");
            },
          },
        }
      );
      assert.equal(repinRes.ok, true);
      assert.equal(repinRes.old_cli_sha256, oldSha);
      assert.equal(repinRes.cli_sha256, cliSha);
      assert.equal(repinRes.updated, true);
      const repinned = JSON.parse(fs.readFileSync(repinCfgPath, "utf8"));
      assert.equal(repinned.cliPath, "auto");
      assert.equal(repinned.cliSha256, cliSha);
      assert.equal(repinned.vaultId, "v-1");
      if (process.platform !== "win32") {
        assert.equal(fs.lstatSync(repinCfgPath).mode & 0o077, 0);
        const badRepin = path.join(cfgDir, "repin-0644.json");
        fs.writeFileSync(badRepin, JSON.stringify({ cliPath: fakeCli, vaultPath: path.join(tmpDir, "v.json") }), { mode: 0o644 });
        fs.chmodSync(badRepin, 0o644);
        assert.throws(() => runRepin({ configPath: badRepin }), /permissions too permissive/i);
      }
      assert.throws(() => runRepin({ configPath: path.join(symParent, "repin.json") }), /parent directory must be a real non-symlink/i);
      assert.throws(() => runRepin({ configPath: repinCfgPath, cliPath: path.join(tmpDir, "missing-bin") }), /Pinned cliPath/i);

      // M-6: verify setup.js CLI pin matches @00para/noid-ai-wallet-mcp@1.0.2
      assert.equal(MCP_PACKAGE_SPEC, "@00para/noid-ai-wallet-mcp@1.0.2");
    } finally {
      winacl.clearOwnerOnlyDirCache();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("keeps scoped npm packages, release guard, Official MCP Registry server.json, site manifest, Smithery, Glama, and LICENSE consistent", () => {
    const repoRoot = path.resolve(__dirname, "..", "..");
    const guard = verifyLocalManifests(repoRoot);
    assert.equal(guard.ok, true, `verify-npm-release failed: ${guard.errors.join("; ")}`);
    assert.equal(guard.packages.length, 5);
    assert.ok(guard.packages.every((p) => p.startsWith("@00para/")));

    const mcpPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "mcp", "package.json"), "utf8"));
    const rootServer = JSON.parse(fs.readFileSync(path.join(repoRoot, "server.json"), "utf8"));
    const mcpServer = JSON.parse(fs.readFileSync(path.join(repoRoot, "mcp", "server.json"), "utf8"));
    const siteServer = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "deploy", "site", "www", ".well-known", "mcp", "server.json"), "utf8")
    );

    assert.deepEqual(rootServer, mcpServer);
    assert.deepEqual(rootServer, siteServer);
    assert.equal(rootServer.name, "io.github.00Para/noid-ai-wallet");
    assert.equal(mcpPkg.name, "@00para/noid-ai-wallet-mcp");
    assert.equal(mcpPkg.mcpName, rootServer.name);
    assert.ok(rootServer.description.length >= 1 && rootServer.description.length <= 100);
    assert.equal(rootServer.packages[0].registryType, "npm");
    assert.equal(rootServer.packages[0].identifier, mcpPkg.name);
    assert.equal(rootServer.packages[0].version, mcpPkg.version);
    assert.equal(rootServer.repository.url, "https://github.com/00Para/noid-ai-wallet");

    for (const pkgName of Object.values(PLATFORM_PACKAGES)) {
      assert.ok(pkgName.startsWith("@00para/"));
      assert.equal(mcpPkg.optionalDependencies[pkgName], mcpPkg.version);
    }

    assert.equal(
      fs.readFileSync(path.join(repoRoot, "LICENSE"), "utf8"),
      fs.readFileSync(path.join(repoRoot, "mcp", "LICENSE"), "utf8")
    );
    const glama = JSON.parse(fs.readFileSync(path.join(repoRoot, "glama.json"), "utf8"));
    assert.ok(glama.maintainers.includes("00Para"));
    assert.ok(fs.readFileSync(path.join(repoRoot, "smithery.yaml"), "utf8").includes("@00para/noid-ai-wallet-mcp@1.0.2"));
    const dockerfile = fs.readFileSync(path.join(repoRoot, "Dockerfile"), "utf8");
    assert.ok(dockerfile.includes("USER node"));
    assert.ok(dockerfile.includes("@sha256:"));
  });
});
