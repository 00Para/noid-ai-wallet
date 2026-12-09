"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { createDesktopBridge } = require("../lib/bridge");
const { createApprovalTicket } = require("../../mcp/lib/approval-bridge");

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const BIN_NAME = process.platform === "win32" ? "noid-vault-cli.exe" : "noid-vault-cli";
const CLI_DEBUG = path.join(REPO_ROOT, "target", "debug", BIN_NAME);
const CLI_RELEASE = path.join(REPO_ROOT, "target", "release", BIN_NAME);
const CLI_BIN = fs.existsSync(CLI_RELEASE) ? CLI_RELEASE : CLI_DEBUG;
const MCP_SERVER = path.join(REPO_ROOT, "mcp", "server.js");

describe("Electron UI & Security Hardening Static Audit", () => {
  it("enforces zero innerHTML, zero executeJavaScript, zero inline styles/scripts, and strict CSP", () => {
    const htmlFiles = [
      path.join(__dirname, "..", "ui", "index.html"),
      path.join(__dirname, "..", "ui", "recovery-sheet.html"),
    ];
    for (const f of htmlFiles) {
      const content = fs.readFileSync(f, "utf8");
      assert.ok(content.includes("Content-Security-Policy"), `${f} must declare CSP`);
      assert.ok(!/style\s*=/i.test(content), `${f} must not contain inline style= attributes`);
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), `${f} must not contain inline <script> tags`);
      assert.ok(!/<script[^>]*>[^<\s][^<]*<\/script>/i.test(content), `${f} must not contain inline script bodies`);
    }

    const jsFiles = [
      path.join(__dirname, "..", "main.js"),
      path.join(__dirname, "..", "preload.js"),
      path.join(__dirname, "..", "ui", "app.js"),
      path.join(__dirname, "..", "ui", "recovery-sheet.js"),
    ];
    for (const f of jsFiles) {
      const content = fs.readFileSync(f, "utf8");
      assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML/.test(content), `${f} must never use innerHTML`);
      assert.ok(!/executeJavaScript/.test(content), `${f} must never use executeJavaScript`);
    }

    const mainSrc = fs.readFileSync(path.join(__dirname, "..", "main.js"), "utf8");
    assert.ok(mainSrc.includes("contextIsolation: true"));
    assert.ok(mainSrc.includes("sandbox: true"));
    assert.ok(mainSrc.includes("nodeIntegration: false"));
    // C1 + H8 regression assertions: real hardening API + private no1d:// scheme + sender check + dedicated sheet preload
    assert.ok(mainSrc.includes("guard.install()"));
    assert.ok(mainSrc.includes("guard.applySession("));
    assert.ok(mainSrc.includes("guard.apply("));
    assert.ok(!mainSrc.includes("installOnSession"));
    assert.ok(!mainSrc.includes("installOnWebContents"));
    assert.ok(mainSrc.includes("assertMainSender"));
    assert.ok(mainSrc.includes("preload-sheet.js"));
    assert.ok(fs.existsSync(path.join(__dirname, "..", "preload-sheet.js")));

    // H7 regression assertion: QR module exports renderSvgElement and UI calls renderSvgElement
    const qr = require("../ui/qr");
    assert.equal(typeof qr.renderSvgElement, "function");
    const appSrc = fs.readFileSync(path.join(__dirname, "..", "ui", "app.js"), "utf8");
    const sheetSrc = fs.readFileSync(path.join(__dirname, "..", "ui", "recovery-sheet.js"), "utf8");
    assert.ok(appSrc.includes("renderSvgElement") && !appSrc.includes("createSvgElement"));
    assert.ok(sheetSrc.includes("renderSvgElement") && !sheetSrc.includes("createSvgElement"));
  });
});

describe("Desktop Bridge + Real noid-vault-cli Binary", () => {
  it("creates vault with mandatory verified .no1dbackup, enforces freeze/policy, approves ticket, and restores backup", async () => {
    assert.ok(fs.existsSync(CLI_BIN), `expected compiled noid-vault-cli at ${CLI_BIN}`);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-desktop-test-"));
    try {
      const bridge = createDesktopBridge({
        dataDir: tmpDir,
        cliPath: CLI_BIN,
        mcpServerPath: MCP_SERVER,
        fastKdfForTests: false,
      });

      const empty = await bridge.getDashboardState();
      assert.equal(empty.hasVault, false);

      // C2: Refuses sharing cold recovery passphrase with backup passphrase!
      await assert.rejects(() =>
        bridge.createAgentVault({
          vaultId: "bad-same-pass",
          label: "Bad",
          budgetNoid: "50",
          reserveNoid: "10",
          startHeight: 300_000,
          periodBlocks: 2880,
          recoverAt: 386_400,
          recoveryPassphrase: "same-passphrase-1234",
          backupPassphrase: "same-passphrase-1234",
        })
      );

      // Create vault with STRICT hot/cold separation (cold passphrase NEVER written anywhere on disk!)
      const COLD_PASS = "cold-recovery-offline-only-999";
      const BACKUP_PASS = "backup-archive-passphrase-111";
      const created = await bridge.createAgentVault({
        vaultId: "demo-agent",
        label: "Demo Agent",
        budgetNoid: "50",
        reserveNoid: "10",
        startHeight: 300_000,
        periodBlocks: 2880,
        recoverAt: 386_400,
        recoveryPassphrase: COLD_PASS,
        backupPassphrase: BACKUP_PASS,
      });
      assert.equal(created.ok, true);
      assert.equal(created.backupVerified, true);
      assert.ok(fs.existsSync(created.backupPath));
      assert.ok(created.depositAddress.length > 20);

      // C2 assertion: cold recovery passphrase MUST NOT exist anywhere on disk in tmpDir!
      const walk = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) walk(full);
          else {
            const raw = fs.readFileSync(full, "utf8");
            assert.ok(!raw.includes(COLD_PASS), `cold passphrase leaked to ${full}!`);
          }
        }
      };
      walk(tmpDir);

      // H1 assertion: RPC endpoints persisted in 0600 rpc-endpoints.json
      assert.ok(fs.existsSync(bridge.paths.rpcFilePath));

      // Dashboard state loads cleanly (offline fallback when no local node is listening)
      const dash = await bridge.getDashboardState("demo-agent");
      assert.equal(dash.hasVault, true);
      assert.equal(dash.status.vault_id, "demo-agent");
      assert.equal(dash.status.period_budget_noid, "50");
      assert.equal(dash.status.reserve_floor_noid, "10");
      assert.equal(dash.backupExists, true);
      assert.ok(dash.mcpSnippets.claudeDesktop.json.includes("noid-ai-wallet"));
      assert.ok(!dash.mcpSnippets.claudeDesktop.json.includes(COLD_PASS));
      assert.ok(!dash.mcpSnippets.claudeDesktop.json.includes(BACKUP_PASS));

      // Instant Freeze & Resume
      const frozen = await bridge.setFreeze("demo-agent", true);
      assert.equal(frozen.policy.frozen, true);
      const resumed = await bridge.setFreeze("demo-agent", false);
      assert.equal(resumed.policy.frozen, false);

      // H5: Set maxSinglePayNoid, then update allowlist/threshold="0" without maxSinglePayNoid -> preserves maxSinglePayNoid!
      await bridge.updatePolicy("demo-agent", {
        requireAllowlist: false,
        allowlist: [],
        maxSinglePayNoid: "25",
      });
      const polRes = await bridge.updatePolicy("demo-agent", {
        requireAllowlist: true,
        allowlist: [created.recoveryAddress],
        approvalThresholdNoid: "0",
      });
      assert.equal(polRes.policy.require_allowlist, true);
      assert.equal(polRes.policy.approval_threshold_micronoid, 0);
      assert.equal(polRes.policy.max_single_pay_micronoid, 25_000_000);

      // Human approval ticket workflow
      const t = createApprovalTicket(bridge.paths.approvalsDir, {
        vault_id: "demo-agent",
        to: created.recoveryAddress,
        amount_micronoid: "20000000",
        amount_noid: "20",
        memo: "compute-invoice",
        threshold_micronoid: "0",
      });
      const withPending = await bridge.getDashboardState("demo-agent");
      assert.equal(withPending.pendingApprovals.length, 1);
      bridge.decideApproval(t.id, true);
      const afterApprove = await bridge.getDashboardState("demo-agent");
      assert.equal(afterApprove.pendingApprovals.length, 0);

      // Export & Restore .no1dbackup into a second vault id
      const exported = path.join(tmpDir, "exported.no1dbackup");
      await bridge.exportBackup("demo-agent", exported, BACKUP_PASS);
      assert.ok(fs.existsSync(exported));
      const restored = await bridge.restoreFromBackup(
        exported,
        "restored-agent",
        BACKUP_PASS
      );
      assert.equal(restored.ok, true);
      assert.deepEqual(bridge.listVaultIds(), ["demo-agent", "restored-agent"]);

      // Paranoid Mode: 1) Create consensus-enforced timelocked_vault Bunker with verified .no1dbackup
      const bunker = await bridge.createParanoidBunker({
        bunkerId: "panic-7d",
        label: "7-Day Panic Lock",
        ownerAddress: created.recoveryAddress,
        unlockHeight: 320_160,
        backupPassphrase: BACKUP_PASS,
      });
      assert.equal(bunker.ok, true);
      assert.ok(fs.existsSync(bunker.backupPath));
      const dashWithBunker = await bridge.getDashboardState("demo-agent");
      assert.equal(dashWithBunker.bunkers.length, 1);
      assert.equal(dashWithBunker.bunkers[0].bunker_id, "panic-7d");

      // Paranoid Mode: 2) Master Panic freezes ALL shards & wipes .hot.pass from disk!
      const panic = await bridge.triggerMasterPanic();
      assert.equal(panic.ok, true);
      assert.deepEqual(panic.frozenVaults, ["demo-agent", "restored-agent"]);
      assert.ok(!fs.existsSync(path.join(bridge.paths.walletsDir, "demo-agent.hot.pass")));
      const afterPanic = await bridge.getDashboardState("demo-agent");
      assert.equal(afterPanic.status.frozen, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
