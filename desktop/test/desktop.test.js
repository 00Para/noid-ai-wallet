"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { createDesktopBridge } = require("../lib/bridge");
const { createApprovalTicket } = require("../../mcp/lib/approval-bridge");
const winacl = require("../../mcp/lib/winacl");
const { runBootstrap } = require("../../mcp/setup");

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
    // L-6 + Info wording regression assertions:
    assert.ok(appSrc.includes("(?<![\\d.,])(\\d+)"));
    assert.ok(appSrc.includes("raw_detail"));
    assert.ok(!indexHtml.includes("AUTO-REFUND") && indexHtml.includes("COLD REFUND"));
    assert.ok(indexHtml.includes("MCP ARMED · 12 TOOLS") && appSrc.includes("MCP ARMED · 12 TOOLS"));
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
    try {
      const bridge = createDesktopBridge({
        dataDir: tmpDir,
        cliPath: CLI_BIN,
        mcpServerPath: MCP_SERVER,
        fastKdfForTests: false,
      });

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
      // Use a distinct payee address (different from demo-agent's cold recovery_key).
      const otherPayee = (await bridge.getDashboardState("restored-agent")).status.spending_key;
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
      assert.equal(dashV2.contracts.escrows[0].escrow_id, esc.escrow_id);
      assert.equal(dashV2.contracts.subscriptions.length, 1);
      assert.equal(dashV2.contracts.subscriptions[0].sub_id, sub.sub_id);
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
        "@00para/noid-ai-wallet-mcp@1.0.2",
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
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
