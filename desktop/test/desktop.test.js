"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const http = require("http");
const https = require("https");
const net = require("net");
const os = require("os");
const path = require("path");

const { createDesktopBridge } = require("../lib/bridge");
const { createApprovalTicket } = require("../../mcp/lib/approval-bridge");
const { saveAlertsConfig, readAlertsConfig } = require("../../mcp/lib/alerts");
const winacl = require("../../mcp/lib/winacl");
const { runBootstrap } = require("../../mcp/setup");

// L-15: Ensure desktop tests never contact external hosts (api.telegram.org, alerts.example.com).
const ORIGINAL_HTTPS_REQUEST = https.request;
function withStubbedHttps(handler, fn) {
  https.request = handler;
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      https.request = ORIGINAL_HTTPS_REQUEST;
    });
}
function blockAllOutboundHttps() {
  return () => {
    throw new Error("Unexpected outbound HTTPS request during offline desktop test");
  };
}
function startStubLoopbackRpc(tip = 300_100) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        let body = {};
        try {
          body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          // ignore
        }
        let result = null;
        if (body.method === "paranoid_blockCount") result = tip;
        else if (body.method === "paranoid_getNodeStatus") result = { synced: true, height: tip };
        else if (body.method === "paranoid_getBlockHeader") {
          result = { hash: "11".repeat(32), timestamp: Math.floor(Date.now() / 1000) };
        } else if (body.method === "paranoid_getBlockHash") result = "11".repeat(32);
        else if (body.method === "paranoid_getEpochAnchor") result = "22".repeat(32);
        else if (body.method === "paranoid_getObjectInstances") result = [];
        else if (body.method === "paranoid_estimateFeeDetailed") result = { fee_micronoid: 26_500 };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? 1, result }));
      });
    });
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => srv.close(() => r())),
      });
    });
  });
}
function getClosedLoopbackUrl() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr.port;
      srv.close(() => resolve(`http://127.0.0.1:${port}`));
    });
  });
}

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
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${f} must not contain inline on* event handlers`);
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
      assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(content), `${f} must never use raw HTML injection sinks`);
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
    assert.ok(mainSrc.includes("requestSingleInstanceLock"));
    assert.ok(mainSrc.includes("sheetWin === win"));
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
    // Bonus QR CSS regression assertion: .qr-bg and .qr-fg defined so QR codes never render solid black
    const stylesSrc = fs.readFileSync(path.join(__dirname, "..", "ui", "styles.css"), "utf8");
    const sheetCssSrc = fs.readFileSync(path.join(__dirname, "..", "ui", "recovery-sheet.css"), "utf8");
    assert.ok(stylesSrc.includes(".qr-bg") && stylesSrc.includes(".qr-fg"));
    assert.ok(sheetCssSrc.includes(".qr-bg") && sheetCssSrc.includes(".qr-fg"));

    // Live UI state & modal layout regression assertions:
    // 1) + Vault stays open across 8s polling; unsaved policy/alerts & open proof drawers survive refresh.
    assert.ok(appSrc.includes("creatingNewVault"));
    assert.ok(appSrc.includes("policyDirty") && appSrc.includes("alertsDirty"));
    assert.ok(appSrc.includes("expandedProofKeys"));
    // 2) Modal backdrop sits below macOS 48px hiddenInset titlebar & toast sits above modal backdrop.
    assert.ok(/\.modal-backdrop\s*\{[^}]*padding:\s*56px\b/.test(stylesSrc));
    assert.ok(/\.toast\s*\{[^}]*z-index:\s*120\b/.test(stylesSrc));
    // 3) Onboarding form uses novalidate so hidden Step 2 fields never block Step 1 Enter submission.
    const indexHtml = fs.readFileSync(path.join(__dirname, "..", "ui", "index.html"), "utf8");
    assert.ok(indexHtml.includes('id="create-vault-form"') && indexHtml.includes("novalidate"));
    assert.ok(indexHtml.includes('id="btn-setup-rpc-public"'));
    // BLOCKER #5, #6, #7 regression assertions:
    assert.ok(!indexHtml.includes("f-bak-pass") && !appSrc.includes("f-bak-pass"), "Step 2 unused backup passphrase inputs must be removed");
    assert.ok(indexHtml.includes("Automatic Pre-Broadcast Backup"));
    assert.ok(indexHtml.includes('id="f-lifetime-cap-note"'));
    assert.ok(appSrc.includes("MAX_PERIOD_BLOCKS = 259200"));
    assert.ok(appSrc.includes("Single-window vaults support up to 90 days (259,200 blocks)"));
    assert.ok(appSrc.includes("resetsRemaining") && appSrc.includes("Single window · No resets"));
    // L-6 + Info wording regression assertions:
    assert.ok(appSrc.includes("(?<![\\d.,])(\\d+)"));
    assert.ok(appSrc.includes("raw_detail"));
    assert.ok(!indexHtml.includes("AUTO-REFUND") && indexHtml.includes("COLD REFUND"));
    assert.ok(indexHtml.includes("MCP ARMED · 12 TOOLS") && appSrc.includes("MCP ARMED · 12 TOOLS"));
    // BLOCKER 3 + Polish regression assertions:
    assert.ok(appSrc.includes("hasSyncedLiveTipInSetup"));
    assert.ok(appSrc.includes("lastKnownLiveTip"));
    assert.ok(appSrc.includes("recH <= liveTip") && appSrc.includes("recoverAtSubmit <= submitLiveTip"));
    assert.ok(appSrc.includes("at or below the current block height"));
    assert.ok(mainSrc.includes("NOID AI Wallet (v1.0.3)"));
    const mcpProtoSrc = fs.readFileSync(path.join(REPO_ROOT, "mcp", "lib", "mcp-protocol.js"), "utf8");
    assert.ok(mcpProtoSrc.includes("NOID AI Wallet v1.0.3"));
    // L-2 regression assertion: requireMcpLib checks MODULE_NOT_FOUND and forbids fallback in packaged apps
    const bridgeSrc = fs.readFileSync(path.join(__dirname, "..", "lib", "bridge.js"), "utf8");
    const winaclShimSrc = fs.readFileSync(path.join(__dirname, "..", "lib", "winacl.js"), "utf8");
    assert.ok(bridgeSrc.includes("MODULE_NOT_FOUND") && bridgeSrc.includes("isPackagedRuntime"));
    assert.ok(winaclShimSrc.includes("MODULE_NOT_FOUND") && winaclShimSrc.includes("isPackagedRuntime"));
    // 4) Packaged macOS & Windows apps flip strict Electron V1 security fuses; macOS attaches strict entitlements + hardened runtime.
    const afterPackSrc = fs.readFileSync(path.join(__dirname, "..", "build", "afterPack.js"), "utf8");
    assert.ok(afterPackSrc.includes('"darwin"') && afterPackSrc.includes('"win32"'));
    assert.ok(afterPackSrc.includes("RunAsNode]: false"));
    assert.ok(afterPackSrc.includes("EnableNodeOptionsEnvironmentVariable]: false"));
    assert.ok(afterPackSrc.includes("EnableNodeCliInspectArguments]: false"));
    assert.ok(afterPackSrc.includes("EnableEmbeddedAsarIntegrityValidation]: true"));
    assert.ok(afterPackSrc.includes("OnlyLoadAppFromAsar]: true"));
    assert.ok(afterPackSrc.includes("GrantFileProtocolExtraPrivileges]: false"));
    assert.ok(afterPackSrc.includes('"--options", "runtime"'));
    assert.ok(afterPackSrc.includes("noid-vault-cli") && afterPackSrc.includes("noid-vault-cli.exe"));
    assert.ok(afterPackSrc.includes("entitlements.mac.adhoc.plist"));
    const adhocEnt = fs.readFileSync(path.join(__dirname, "..", "build", "entitlements.mac.adhoc.plist"), "utf8");
    assert.ok(!adhocEnt.includes("allow-dyld-environment-variables"));
    assert.ok(!adhocEnt.includes("get-task-allow"));
    // 4b) Windows x64 NSIS packaging config + multi-size icon.ico
    const desktopPkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
    assert.equal(desktopPkg.scripts["pack:win"], "electron-builder --win nsis");
    assert.equal(desktopPkg.scripts["dist:win"], "npm run build:cli && electron-builder --win nsis");
    assert.equal(desktopPkg.build.win.icon, "build/icon.ico");
    assert.equal(desktopPkg.build.win.signExecutable, false);
    assert.deepEqual(desktopPkg.build.win.target, [{ target: "nsis", arch: ["x64"] }]);
    assert.ok(
      desktopPkg.build.win.extraResources.some(
        (r) => r.from === "../target/release/noid-vault-cli.exe" && r.to === "bin/noid-vault-cli.exe"
      )
    );
    assert.equal(desktopPkg.build.nsis.oneClick, false);
    assert.equal(desktopPkg.build.nsis.allowToChangeInstallationDirectory, true);
    assert.equal(desktopPkg.build.nsis.createDesktopShortcut, true);
    assert.equal(desktopPkg.build.nsis.createStartMenuShortcut, true);
    assert.equal(desktopPkg.build.nsis.artifactName, "NOID.AI.Wallet-Setup-${version}-x64.${ext}");
    const icoBuf = fs.readFileSync(path.join(__dirname, "..", "build", "icon.ico"));
    assert.equal(icoBuf.readUInt16LE(0), 0, "icon.ico reserved header must be 0");
    assert.equal(icoBuf.readUInt16LE(2), 1, "icon.ico type header must be 1 (ICO)");
    assert.ok(icoBuf.readUInt16LE(4) >= 6, "icon.ico must embed at least 6 icon sizes");
    // 5) H-2 regression: server.json manifests must match mcp/package.json (name, mcpName, version)
    //    NOTE: Do NOT push public references to unscoped npm names until those packages are claimed/published on npm.
    const mcpPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "mcp", "package.json"), "utf8"));
    for (const mf of [
      path.join(REPO_ROOT, "server.json"),
      path.join(REPO_ROOT, "mcp", "server.json"),
      path.join(REPO_ROOT, "deploy", "site", "www", ".well-known", "mcp", "server.json"),
    ]) {
      const manifest = JSON.parse(fs.readFileSync(mf, "utf8"));
      assert.equal(manifest.name, mcpPkg.mcpName, `${mf} name must match mcp/package.json mcpName`);
      assert.ok(Array.isArray(manifest.packages) && manifest.packages.length === 1, `${mf} must declare npm package`);
      assert.equal(manifest.packages[0].registryType, "npm");
      assert.equal(manifest.packages[0].identifier, mcpPkg.name);
      assert.equal(manifest.packages[0].version, mcpPkg.version);
    }
  });
});

describe("Desktop Bridge + Real noid-vault-cli Binary", () => {
  it("creates vault with mandatory verified .no1dbackup, enforces freeze/policy, approves ticket, and restores backup", async () => {
    assert.ok(fs.existsSync(CLI_BIN), `expected compiled noid-vault-cli at ${CLI_BIN}`);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-desktop-test-"));
    const closedRpcUrl = await getClosedLoopbackUrl();
    try {
      await withStubbedHttps(blockAllOutboundHttps(), async () => {
      const bridge = createDesktopBridge({
        dataDir: tmpDir,
        cliPath: CLI_BIN,
        mcpServerPath: MCP_SERVER,
        fastKdfForTests: false,
      });
      // L-15: Never probe live 127.0.0.1:9601 during tests.
      bridge.saveSettings({ rpcUrls: [closedRpcUrl], activeVaultId: null });

      const empty = await bridge.getDashboardState();
      assert.equal(empty.hasVault, false);
      assert.equal(empty.nodeOnline, false);
      assert.equal(empty.nodeTip, null);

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

      // M-1 + L-1: Refuses implausible startHeight (e.g. 9e15), periodBlocks < 18, and >3650-day recovery span!
      await assert.rejects(() =>
        bridge.createAgentVault({
          vaultId: "bad-tip",
          label: "Bad Tip",
          budgetNoid: "50",
          reserveNoid: "10",
          startHeight: 9e15,
          periodBlocks: 2880,
          recoverAt: 9e15 + 86_400,
          recoveryPassphrase: "cold-passphrase-1234",
          backupPassphrase: "backup-passphrase-5678",
        })
      );
      await assert.rejects(() =>
        bridge.createAgentVault({
          vaultId: "bad-period",
          label: "Bad Period",
          budgetNoid: "50",
          reserveNoid: "10",
          startHeight: 300_000,
          periodBlocks: 5,
          recoverAt: 386_400,
          recoveryPassphrase: "cold-passphrase-1234",
          backupPassphrase: "backup-passphrase-5678",
        })
      );
      await assert.rejects(() =>
        bridge.createParanoidBunker({
          bunkerId: "bad-bunker",
          label: "Bad Bunker",
          ownerAddress: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
          unlockHeight: 9e15,
          backupPassphrase: "backup-passphrase-5678",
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

      // C2 + M-10 assertion: neither cold recovery passphrase nor human-typed backup passphrase may appear anywhere on disk!
      const walk = (dir) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) walk(full);
          else {
            const raw = fs.readFileSync(full, "utf8");
            assert.ok(!raw.includes(COLD_PASS), `cold passphrase leaked to ${full}!`);
            assert.ok(!raw.includes(BACKUP_PASS), `human backup passphrase stored on disk in ${full}!`);
          }
        }
      };
      walk(tmpDir);

      // H1 + cliSha256 assertion: RPC endpoints persisted in 0600 rpc-endpoints.json and cliSha256 pinned in mcp-host.json
      assert.ok(fs.existsSync(bridge.paths.rpcFilePath));
      const desktopHostCfg = JSON.parse(fs.readFileSync(bridge.paths.mcpHostConfigPath, "utf8"));
      assert.match(desktopHostCfg.cliSha256, /^[0-9a-f]{64}$/);

      // Dashboard state loads cleanly (offline fallback when no local node is listening)
      const dash = await bridge.getDashboardState("demo-agent");
      assert.equal(dash.hasVault, true);
      assert.equal(dash.status.vault_id, "demo-agent");
      assert.equal(dash.status.period_budget_noid, "50");
      assert.equal(dash.status.reserve_floor_noid, "10");
      assert.equal(dash.backupExists, true);
      assert.equal(dash.backupHealthy, true);
      assert.ok(typeof dash.lastBackupAt === "string" && dash.lastBackupAt.length > 0);
      assert.equal(dash.finalityTarget, 18);
      assert.equal(dash.strandedPastBalanceNoid, "0");
      assert.deepEqual(dash.strandedRoots, []);
      assert.equal(dash.pendingConfirmations, 0);
      assert.equal(dash.maxPeriodRiskNoid, "50");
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

      // v0.2: Consensus AI Escrow + Consensus Subscription (C-1 cold recovery custody!) + Mobile Alerts
      // L-7 regression: refuse offline escrow/subscription creation (never fall back to stale 300_000!).
      const otherPayee = (await bridge.getDashboardState("restored-agent")).status.spending_key;
      await assert.rejects(
        () =>
          bridge.createEscrowContract({
            vaultId: "demo-agent",
            payeeAddress: otherPayee,
            expiryBlocks: 120,
            memo: "Offline Escrow Must Fail",
          }),
        /Node offline/i
      );
      await assert.rejects(
        () =>
          bridge.createSubscriptionContract({
            vaultId: "demo-agent",
            providerAddress: otherPayee,
            paymentNoid: "5",
            periodBlocks: 2880,
            periods: 4,
            label: "Offline Sub Must Fail",
          }),
        /Node offline/i
      );

      // Connect to a stub loopback RPC returning a live tip so escrow/sub creation uses fresh live height.
      const stubRpc = await startStubLoopbackRpc(300_100);
      try {
        bridge.saveSettings({ rpcUrls: [stubRpc.url], activeVaultId: "demo-agent" });
        const esc = await bridge.createEscrowContract({
          vaultId: "demo-agent",
          payeeAddress: otherPayee,
          expiryBlocks: 120,
          memo: "GPU Batch Job",
        });
        assert.ok(esc.escrow_id && esc.escrow_id.startsWith("esc-"));
        assert.ok(esc.root_address && esc.root_address.length > 20);
        // C-1 assertion: escrow refund custody MUST be bound to cold recoveryAddress (NEVER hot spending key!)
        assert.equal(esc.payer_address, created.recoveryAddress);

        const sub = await bridge.createSubscriptionContract({
          vaultId: "demo-agent",
          providerAddress: otherPayee,
          paymentNoid: "5",
          periodBlocks: 2880,
          periods: 4,
          label: "Inference API",
        });
        assert.ok(sub.sub_id && sub.sub_id.startsWith("sub-"));
        assert.ok(sub.root_address && sub.root_address.length > 20);
        assert.equal(sub.payer_address, created.recoveryAddress);

        var createdEscId = esc.escrow_id;
        var createdSubId = sub.sub_id;
      } finally {
        await stubRpc.close();
        bridge.saveSettings({ rpcUrls: [closedRpcUrl], activeVaultId: "demo-agent" });
      }

      const alertSave = bridge.saveAlerts({
        enabled: true,
        telegramBotToken: "123456:SECRET_TEST_TOKEN_DO_NOT_LEAK",
        telegramChatId: "99887766",
        webhookUrl: "https://alerts.example.com/SECRET_WEBHOOK_PATH",
      });
      assert.equal(alertSave.enabled, true);
      assert.equal(alertSave.hasTelegramBotToken, true);
      assert.equal(alertSave.telegramBotToken, undefined);
      // M-4 assertion: webhook bearer URL is redacted to host only!
      assert.equal(alertSave.hasWebhookUrl, true);
      assert.equal(alertSave.webhookHost, "alerts.example.com");
      assert.equal(alertSave.webhookUrl, undefined);

      const dashV2 = await bridge.getDashboardState("demo-agent");
      assert.equal(dashV2.contracts.escrows.length, 1);
      assert.equal(dashV2.contracts.escrows[0].escrow_id, createdEscId);
      assert.equal(dashV2.contracts.subscriptions.length, 1);
      assert.equal(dashV2.contracts.subscriptions[0].sub_id, createdSubId);
      assert.equal(dashV2.alerts.hasTelegramBotToken, true);
      assert.equal(dashV2.alerts.telegramBotToken, undefined);
      assert.ok(!JSON.stringify(dashV2).includes("SECRET_TEST_TOKEN_DO_NOT_LEAK"));
      assert.ok(!JSON.stringify(dashV2).includes("SECRET_WEBHOOK_PATH"));

      // C-1 assertion: .no1dbackup bundles & verifies vault's active 699-byte escrow & subscription openings!
      const v2Export = path.join(tmpDir, "with-contracts.no1dbackup");
      const v2ExpRes = await bridge.exportBackup("demo-agent", v2Export, BACKUP_PASS);
      assert.ok(v2ExpRes.bundled_files.some((f) => f.endsWith(".escrow.json")));
      assert.ok(v2ExpRes.bundled_files.some((f) => f.endsWith(".sub.json")));

      // v1.0: Live Prompt-Injection Attack Simulator (works offline, logs real audit event)
      const sim = await bridge.simulateAttack("demo-agent", false);
      assert.equal(sim.ok, true);
      assert.equal(sim.blocked, true);
      assert.ok(sim.block_code.startsWith("blocked_"));
      const dashAfterSim = await bridge.getDashboardState("demo-agent");
      assert.ok(dashAfterSim.auditEvents.some((e) => e.event === "simulated_prompt_injection"));
      assert.equal(dashAfterSim.hotSessionArmed, false); // wiped earlier by Master Panic!
      assert.ok(dashAfterSim.shardPool && dashAfterSim.shardPool.total_shards === 2);

      // v1.0: Safe Atomic 1-Click MCP Auto-Installer (preserves existing servers, creates .bak, refuses corrupt JSON & symlinks)
      // C-3 regression: resolveMcpClientConfigPath must work cleanly without ReferenceError
      assert.ok(bridge.resolveMcpClientConfigPath("claudeDesktop").includes("claude_desktop_config.json"));
      assert.ok(bridge.resolveMcpClientConfigPath("cursor").includes("mcp.json"));

      const fakeClaudeCfg = path.join(tmpDir, "claude_desktop_config.json");
      fs.writeFileSync(
        fakeClaudeCfg,
        JSON.stringify({ mcpServers: { existingTool: { command: "npx", args: ["foo"] } } }, null, 2)
      );
      const installed = bridge.installMcpClient("claudeDesktop", fakeClaudeCfg);
      assert.equal(installed.ok, true);
      assert.ok(installed.backupPath && fs.existsSync(installed.backupPath));
      const merged = JSON.parse(fs.readFileSync(fakeClaudeCfg, "utf8"));
      assert.ok(merged.mcpServers.existingTool, "must preserve user's existing MCP servers");
      assert.ok(merged.mcpServers["noid-ai-wallet"].command.includes("node"));

      // H-4 regression: Symlink refusal (O_NOFOLLOW)
      const symTarget = path.join(tmpDir, "sym_mcp.json");
      fs.symlinkSync(fakeClaudeCfg, symTarget);
      assert.throws(() => bridge.installMcpClient("cursor", symTarget));

      // Corrupt JSON refusal (fail closed — never wipes user's broken file!)
      const badCfg = path.join(tmpDir, "bad_mcp.json");
      fs.writeFileSync(badCfg, "{not valid json");
      assert.throws(() => bridge.installMcpClient("cursor", badCfg));
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("Report 18 J3/J4 (M-1, M-2, M-3): wipes hot sessions & writes freeze markers before parallel freeze, reports honest Telegram results, isolates batch errors, honours late freeze/panic, and persists autoShardPoolIds", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-panic-tg-test-"));
    try {
      const { EventEmitter } = require("events");
      let tgUpdates = [];
      const sentReplies = [];
      const stubHttps = (opts, cb) => {
        const req = new EventEmitter();
        let body = "";
        req.write = (d) => {
          body += d;
        };
        req.destroy = () => {};
        req.end = () => {
          const res = new EventEmitter();
          res.statusCode = 200;
          cb(res);
          const method = String(opts.path || "").split("/").pop();
          const parsedBody = body ? JSON.parse(body) : {};
          if (method === "sendMessage") sentReplies.push(parsedBody.text);
          const out = method === "getUpdates" ? { ok: true, result: tgUpdates.splice(0) } : { ok: true };
          setImmediate(() => {
            res.emit("data", Buffer.from(JSON.stringify(out)));
            res.emit("end");
          });
        };
        return req;
      };

      await withStubbedHttps(stubHttps, async () => {
        let inFlight = 0;
        let maxInFlight = 0;
        let shouldFailFreeze = false;
        let failOnlyVault = null;
        const freezeObservations = [];

        const bridge = createDesktopBridge({
          dataDir: tmpDir,
          cliPath: "/fake/noid-vault-cli",
          mcpServerPath: MCP_SERVER,
          runCli: async (_cli, args) => {
            if (args[0] === "policy" && args[1] === "freeze") {
              const vp = args[args.indexOf("--vault") + 1];
              const vid = path.basename(vp, ".vault.json");
              freezeObservations.push({
                vid,
                aHotExists: fs.existsSync(path.join(bridge.paths.walletsDir, "a.hot.pass")),
                bHotExists: fs.existsSync(path.join(bridge.paths.walletsDir, "b.hot.pass")),
                aMarkerExists: fs.existsSync(`${bridge.paths.vaultsDir}/a.vault.json.freeze`),
                bMarkerExists: fs.existsSync(`${bridge.paths.vaultsDir}/b.vault.json.freeze`),
              });
              inFlight++;
              if (inFlight > maxInFlight) maxInFlight = inFlight;
              await new Promise((r) => setTimeout(r, 80));
              inFlight--;
              if (shouldFailFreeze || failOnlyVault === vid) {
                throw new Error("vault lock timeout");
              }
              return { ok: true, policy: { frozen: true } };
            }
            return { ok: true };
          },
        });
        bridge.loadSettings();
        for (const id of ["a", "b"]) {
          fs.writeFileSync(path.join(bridge.paths.vaultsDir, `${id}.vault.json`), "{}", { mode: 0o600 });
          fs.writeFileSync(path.join(bridge.paths.walletsDir, `${id}.hot.pass`), "secret-hot", { mode: 0o600 });
        }

        // J4: autoShardPoolIds persists and populates mcp-host.json shardConfigs.
        bridge.saveSettings({ rpcUrls: [], activeVaultId: "a", autoShardPoolIds: ["a", "b"] });
        const hostCfg = JSON.parse(fs.readFileSync(bridge.paths.mcpHostConfigPath, "utf8"));
        assert.equal(hostCfg.shardConfigs.length, 2);

        // J4: Master Panic wipes ALL .hot.pass files FIRST, writes ALL freeze markers FIRST, and freezes in parallel.
        const panicRes = await bridge.triggerMasterPanic();
        assert.equal(panicRes.ok, true);
        assert.equal(panicRes.wipedHotSessions, 2);
        assert.deepEqual(panicRes.frozenVaults, ["a", "b"]);
        assert.equal(maxInFlight, 2);
        for (const obs of freezeObservations) {
          assert.equal(obs.aHotExists, false);
          assert.equal(obs.bHotExists, false);
          assert.equal(obs.aMarkerExists, true);
          assert.equal(obs.bMarkerExists, true);
        }

        // J3: Honest Telegram replies + per-command error isolation + late /freeze & /panic acceptance.
        saveAlertsConfig(bridge.paths.alertsConfigPath, {
          enabled: true,
          telegramBotToken: "123456789:" + "A".repeat(30),
          telegramChatId: "1234567",
          lastUpdateId: 1,
        });
        const now = () => Math.floor(Date.now() / 1000);
        const msg = (id, text, age = 0) => ({
          update_id: id,
          message: { chat: { id: 1234567 }, from: { id: 1234567, is_bot: false }, date: now() - age, text },
        });

        // 1) Every freeze fails -> reply must say FREEZE FAILED (never FROZEN immediately).
        shouldFailFreeze = true;
        sentReplies.length = 0;
        tgUpdates = [msg(2, "/freeze")];
        await bridge.pollTelegramOnce();
        assert.match(sentReplies[0], /FREEZE FAILED/i);
        assert.ok(!/FROZEN immediately/i.test(sentReplies[0]));

        // 2) Panic with every freeze failing -> truthful failure alert AND reply & actual wipedHotSessions=0.
        sentReplies.length = 0;
        tgUpdates = [msg(3, "/panic")];
        await bridge.pollTelegramOnce();
        assert.match(sentReplies[0], /Froze 0\/2 vault\(s\) and wiped 0 hot session\(s\)/i);
        assert.match(sentReplies[0], /WARNING: 2 vault freeze call\(s\) failed/i);
        assert.match(sentReplies[1], /FREEZE FAILED/i);
        assert.match(sentReplies[1], /Wiped 0 hot session/i);
        assert.ok(sentReplies.every((r) => !/all agent shards frozen/i.test(r)));

        // 3) Batch with failing targeted freeze:a followed by /panic -> /panic MUST still run and reply.
        shouldFailFreeze = false;
        failOnlyVault = "a";
        sentReplies.length = 0;
        tgUpdates = [msg(4, "freeze:a"), msg(5, "/panic")];
        const batchRes = await bridge.pollTelegramOnce();
        assert.equal(batchRes.handled, 2);
        assert.match(sentReplies[0], /FREEZE FAILED/i);
        assert.ok(sentReplies.some((r) => /PARTIAL FREEZE \(1\/2\)/i.test(r)));
        assert.equal(readAlertsConfig(bridge.paths.alertsConfigPath).lastUpdateId, 5);

        // 4) Late /freeze (5 min old) MUST be honoured; late /approve (5 min old) MUST still be dropped.
        failOnlyVault = null;
        sentReplies.length = 0;
        tgUpdates = [msg(6, "/freeze", 300), msg(7, "/approve deadbeef", 300)];
        const lateRes = await bridge.pollTelegramOnce();
        assert.equal(lateRes.handled, 1);
        assert.match(sentReplies[0], /Frozen 2\/2 vault/i);
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("bootstraps an autonomous AI wallet with zero human GUI via mcp/setup.js while keeping cold recovery custody external", async () => {
    assert.ok(fs.existsSync(CLI_BIN), `expected compiled noid-vault-cli at ${CLI_BIN}`);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-ai-bootstrap-test-"));
    try {
      // Generate a valid external cold Parano1d address using an isolated temp dir
      const coldDir = path.join(tmpDir, "cold-owner");
      const coldBridge = createDesktopBridge({
        dataDir: coldDir,
        cliPath: CLI_BIN,
        mcpServerPath: MCP_SERVER,
        fastKdfForTests: false,
      });
      const coldCreated = await coldBridge.createAgentVault({
        vaultId: "cold-seed",
        label: "Cold Owner Seed",
        budgetNoid: "10",
        reserveNoid: "1",
        startHeight: 300_000,
        periodBlocks: 2880,
        recoverAt: 386_400,
        recoveryPassphrase: "cold-owner-only-pass-999",
        backupPassphrase: "cold-owner-backup-pass-111",
      });

      const agentDir = path.join(tmpDir, "autonomous-agent");
      const boot = await runBootstrap({
        dataDir: agentDir,
        vaultId: "openclaw-headless",
        label: "Headless OpenClaw",
        recoveryKey: coldCreated.recoveryAddress,
        budgetNoid: "25",
        periodBlocks: 2880,
        reserveNoid: "5",
        startHeight: 300_000,
        durationDays: 14,
        cliPath: CLI_BIN,
        fastKdf: false,
      });

      assert.equal(boot.ok, true);
      assert.equal(boot.vault_id, "openclaw-headless");
      assert.equal(boot.recovery_address, coldCreated.recoveryAddress);
      assert.equal(boot.backup_verified, true);
      assert.ok(fs.existsSync(boot.backup_path));
      assert.ok(fs.existsSync(boot.mcp_config_path));
      assert.ok(boot.mcp_server_entry.command.includes("node"));
      // M-2 assertion: cliSha256 recorded in mcp-host.json
      const hostCfg = JSON.parse(fs.readFileSync(boot.mcp_config_path, "utf8"));
      assert.match(hostCfg.cliSha256, /^[0-9a-f]{64}$/);
      assert.deepEqual(boot.npx_mcp_entry.args, [
        "-y",
        "@00para/noid-ai-wallet-mcp@1.0.3",
        "--config",
        boot.mcp_config_path,
      ]);

      // M-6 assertion: supplying --backup-passphrase-file MUST default auto-backup refresh to false
      const offlineSecretDir = path.join(tmpDir, "offline-secret");
      fs.mkdirSync(offlineSecretDir, { recursive: true, mode: 0o700 });
      if (process.platform === "win32") {
        winacl.makeOwnerOnlyDir(offlineSecretDir);
      }
      const offlinePassFile = path.join(offlineSecretDir, "offline-backup.pass");
      fs.writeFileSync(offlinePassFile, "offline-only-backup-secret-12345\n", { mode: 0o600 });
      const offlineDir = path.join(tmpDir, "offline-agent");
      const offlineBoot = await runBootstrap({
        dataDir: offlineDir,
        vaultId: "offline-bak-agent",
        label: "Offline Backup Agent",
        recoveryKey: coldCreated.recoveryAddress,
        budgetNoid: "25",
        periodBlocks: 2880,
        reserveNoid: "5",
        startHeight: 300_000,
        durationDays: 14,
        cliPath: CLI_BIN,
        backupPassphraseFile: offlinePassFile,
        fastKdf: false,
      });
      assert.equal(offlineBoot.ok, true);
      assert.equal(offlineBoot.auto_backup_refresh, false);
      assert.equal(
        fs.existsSync(path.join(offlineDir, "backups", "offline-bak-agent.auto-backup.pass")),
        false,
        "offline backup passphrase must NOT be copied to disk by default"
      );
      const offlineHostCfg = JSON.parse(fs.readFileSync(offlineBoot.mcp_config_path, "utf8"));
      assert.equal(offlineHostCfg.backupOut, offlineBoot.backup_path);
      assert.equal(offlineHostCfg.backupPassphraseFile, path.resolve(offlinePassFile));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("allows createAgentVault without human-typed backupPassphrase, computes exact singleWindowBudget, and passes atomic backup flags on escrow/sub create", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noid-bridge-unit-"));
    try {
      const cliCalls = [];
      let statusOverride = {
        ok: true,
        vault_id: "auto-bak",
        label: "Auto Bak",
        recovery_key: "o1ppppppppppppppppppppppppppppppppppppppppppppppppppppp234567",
        spending_key: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
        balance_micronoid: 100_000_000,
        remaining_budget_micronoid: 25_000_000,
        period_budget_micronoid: 25_000_000,
        reserve_floor_micronoid: 10_000_000,
        period_blocks: 2880,
        next_reset_height: 300_500,
        recover_at: 301_000,
        blocks_until_reset: 400,
        blocks_until_recover: 900,
        current_tip: 300_100,
        single_window_budget: true, // stale/wrong flag should be ignored in favor of next_reset_height < recover_at!
        frozen: false,
        closed: false,
      };
      const bridge = createDesktopBridge({
        dataDir: tmpDir,
        cliPath: "/fake/noid-vault-cli",
        mcpServerPath: MCP_SERVER,
        runCli: async (_cli, args) => {
          cliCalls.push(args);
          if (args[0] === "keygen") {
            const outPath = args[args.indexOf("--out") + 1];
            fs.writeFileSync(outPath, "{}", { mode: 0o600 });
            return {
              address: args.includes("recovery")
                ? "o1ppppppppppppppppppppppppppppppppppppppppppppppppppppp234567"
                : "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
            };
          }
          if (args[0] === "create") {
            const vp = args[args.indexOf("--vault") + 1];
            const bp = args[args.indexOf("--backup-out") + 1];
            fs.writeFileSync(vp, "{}", { mode: 0o600 });
            fs.writeFileSync(bp, "encrypted", { mode: 0o600 });
            return {
              ok: true,
              root_address: "o1rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr234567",
              opening_sha256: "aa".repeat(32),
              backup: { ok: true },
            };
          }
          if (args[0] === "status" || args[0] === "sync") return statusOverride;
          if (args[0] === "restore") return { ok: true };
          if (args[0] === "receipts") return { vault_id: "auto-bak", receipts: [], audit_events: [] };
          if (args[0] === "escrow" && args[1] === "create") {
            return { ok: true, escrow_id: args[args.indexOf("--escrow-id") + 1], root_address: "o1e" + "r".repeat(58) };
          }
          if (args[0] === "sub" && args[1] === "create") {
            return { ok: true, sub_id: args[args.indexOf("--sub-id") + 1], root_address: "o1s" + "r".repeat(58) };
          }
          throw new Error(`unexpected cli: ${args.join(" ")}`);
        },
      });

      // Default dedicated auto-backup key mode works cleanly with backupPassphrase: null.
      const created = await bridge.createAgentVault({
        vaultId: "auto-bak",
        label: "Auto Bak",
        budgetNoid: "25",
        reserveNoid: "10",
        startHeight: 300_000,
        periodBlocks: 2880,
        recoverAt: 320_160,
        recoveryPassphrase: "cold-only-passphrase-999",
        backupPassphrase: null,
      });
      assert.equal(created.ok, true);
      assert.equal(created.autoBackupUsesDedicatedKey, true);
      assert.ok(fs.existsSync(path.join(bridge.paths.backupsDir, "auto-bak.auto-backup.pass")));

      // Disabling auto-backup refresh still requires an explicit 8+ char backupPassphrase.
      await assert.rejects(
        () =>
          bridge.createAgentVault({
            vaultId: "no-auto-no-pass",
            label: "Bad",
            budgetNoid: "25",
            reserveNoid: "10",
            startHeight: 300_000,
            periodBlocks: 2880,
            recoverAt: 320_160,
            recoveryPassphrase: "cold-only-passphrase-999",
            backupPassphrase: null,
            enableAutoBackupRefresh: false,
          }),
        /at least 8 characters/i
      );

      // BLOCKER #5: next_reset_height (300_500) < recover_at (301_000) => singleWindowBudget MUST be false!
      const multiDash = await bridge.getDashboardState("auto-bak");
      assert.equal(multiDash.singleWindowBudget, false);

      // When next_reset_height >= recover_at => singleWindowBudget MUST be true!
      statusOverride = { ...statusOverride, next_reset_height: 301_000, recover_at: 301_000 };
      const singleDash = await bridge.getDashboardState("auto-bak");
      assert.equal(singleDash.singleWindowBudget, true);

      // L-7 + atomic backup flags on escrow create / sub create (no separate `backup` CLI call!)
      cliCalls.length = 0;
      bridge.saveSettings({ rpcUrls: [], activeVaultId: "auto-bak" });
      await assert.rejects(
        () =>
          bridge.createEscrowContract({
            vaultId: "auto-bak",
            payeeAddress: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
            expiryBlocks: 120,
          }),
        /Node offline/i
      );

      bridge.saveSettings({ rpcUrls: ["http://127.0.0.1:19999"], activeVaultId: "auto-bak" });
      const prevTip = statusOverride.current_tip;
      statusOverride = { ...statusOverride, current_tip: 0 };
      await assert.rejects(
        () =>
          bridge.createSubscriptionContract({
            vaultId: "auto-bak",
            providerAddress: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
            paymentNoid: "5",
            periodBlocks: 2880,
            periods: 2,
          }),
        /Node offline/i
      );
      statusOverride = { ...statusOverride, current_tip: prevTip };
      await bridge.createEscrowContract({
        vaultId: "auto-bak",
        payeeAddress: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
        expiryBlocks: 120,
      });
      await bridge.createSubscriptionContract({
        vaultId: "auto-bak",
        providerAddress: "o1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq234567",
        paymentNoid: "5",
        periodBlocks: 2880,
        periods: 2,
      });
      const escCall = cliCalls.find((c) => c[0] === "escrow" && c[1] === "create");
      const subCall = cliCalls.find((c) => c[0] === "sub" && c[1] === "create");
      assert.ok(escCall.includes("--vault") && escCall.includes("--backup-out") && escCall.includes("--backup-passphrase-file"));
      assert.ok(subCall.includes("--vault") && subCall.includes("--backup-out") && subCall.includes("--backup-passphrase-file"));
      assert.equal(cliCalls.filter((c) => c[0] === "backup").length, 0, "must not run separate post-create backup call");

      // BLOCKER 3: createAgentVault refuses creating an already-expired vault when live tip is known.
      await assert.rejects(
        () =>
          bridge.createAgentVault({
            vaultId: "expired-req-tip",
            label: "Expired",
            budgetNoid: "25",
            reserveNoid: "10",
            startHeight: 300_000,
            periodBlocks: 2880,
            recoverAt: 305_000,
            currentTip: 305_000,
            recoveryPassphrase: "cold-only-passphrase-999",
            backupPassphrase: null,
          }),
        /must be strictly greater than current block height/i
      );

      const liveStub = await startStubLoopbackRpc(310_000);
      try {
        bridge.saveSettings({ rpcUrls: [liveStub.url], activeVaultId: "auto-bak" });
        await assert.rejects(
          () =>
            bridge.createAgentVault({
              vaultId: "expired-rpc-tip",
              label: "Expired RPC",
              budgetNoid: "25",
              reserveNoid: "10",
              startHeight: 300_000,
              periodBlocks: 2880,
              recoverAt: 309_999,
              recoveryPassphrase: "cold-only-passphrase-999",
              backupPassphrase: null,
            }),
          /must be strictly greater than current block height \(310000\)/i
        );
      } finally {
        await liveStub.close();
      }
      bridge.saveSettings({ rpcUrls: [], activeVaultId: "auto-bak" });

      // Polish #1: restoreFromBackup resets lastExportedBackupSeqByVault & lastExportedAtByVault.
      const preRestoreSettings = bridge.loadSettings();
      preRestoreSettings.lastExportedBackupSeqByVault["auto-bak"] = 10;
      preRestoreSettings.lastExportedAtByVault["auto-bak"] = new Date().toISOString();
      bridge.saveSettings(preRestoreSettings);
      statusOverride = { ...statusOverride, backup_seq: 1 };
      const beforeRestore = await bridge.getDashboardState("auto-bak");
      assert.equal(beforeRestore.offDeviceBackupCurrent, true);

      const fakeBackup = path.join(tmpDir, "old.no1dbackup");
      fs.writeFileSync(fakeBackup, "bak", { mode: 0o600 });
      await bridge.restoreFromBackup(fakeBackup, "auto-bak", "backup-passphrase-123");
      const afterRestoreSettings = bridge.loadSettings();
      assert.equal(afterRestoreSettings.lastExportedBackupSeqByVault["auto-bak"], undefined);
      assert.equal(afterRestoreSettings.lastExportedAtByVault["auto-bak"], undefined);
      const afterRestore = await bridge.getDashboardState("auto-bak");
      assert.equal(afterRestore.offDeviceBackupCurrent, false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
