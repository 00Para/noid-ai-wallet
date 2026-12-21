"use strict";
/**
 * Hardened Electron Main Process for NOID AI Wallet (v1.0.3).
 *
 * Security invariants:
 * - Private `no1d://app/` scheme serving ONLY an explicit static file allowlist from `desktop/ui/`.
 * - Wired properly to `lib/hardening.js` (`createGuard(electron)`, `guard.install()`, `guard.apply(...)`)
 *   blocking external navigation, popups, permissions, WebRTC, and proxy detours.
 * - Strict IPC sender check (`event.sender === mainWin.webContents`) on every privileged handler.
 * - Dedicated minimal preload (`preload-sheet.js`) for the Cold Recovery Sheet window (max 1 open),
 *   populated directly from `bridge` in main process (never trusting renderer-supplied addresses).
 * - Ignores `NOID_VAULT_CLI` override when `app.isPackaged` is true.
 */

const fs = require("fs");
const path = require("path");
const electron = require("electron");
const { app, BrowserWindow, ipcMain, clipboard, dialog, session, protocol, nativeImage } = electron;

const { createGuard } = require("./lib/hardening");
const { createDesktopBridge } = require("./lib/bridge");

const MAIN_PARTITION = "persist:noid-ai-wallet";
const APP_ORIGIN = "no1d://app";
const MAIN_PAGE_URL = `${APP_ORIGIN}/index.html`;
const SHEET_PAGE_URL = `${APP_ORIGIN}/recovery-sheet.html`;

const STATIC_ALLOWLIST = Object.freeze({
  "/index.html": { file: "index.html", mime: "text/html; charset=utf-8" },
  "/styles.css": { file: "styles.css", mime: "text/css; charset=utf-8" },
  "/app.js": { file: "app.js", mime: "application/javascript; charset=utf-8" },
  "/qr.js": { file: "qr.js", mime: "application/javascript; charset=utf-8" },
  "/icon.png": { file: "icon.png", mime: "image/png" },
  "/recovery-sheet.html": { file: "recovery-sheet.html", mime: "text/html; charset=utf-8" },
  "/recovery-sheet.css": { file: "recovery-sheet.css", mime: "text/css; charset=utf-8" },
  "/recovery-sheet.js": { file: "recovery-sheet.js", mime: "application/javascript; charset=utf-8" },
  "/fonts/InterVariable.woff2": { file: "fonts/InterVariable.woff2", mime: "font/woff2" },
  "/fonts/SpaceGrotesk-wght.woff2": { file: "fonts/SpaceGrotesk-wght.woff2", mime: "font/woff2" },
  "/fonts/JetBrainsMono-wght.woff2": { file: "fonts/JetBrainsMono-wght.woff2", mime: "font/woff2" },
});

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

protocol.registerSchemesAsPrivileged([
  {
    scheme: "no1d",
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: false,
      corsEnabled: false,
    },
  },
]);

function resolveCliPath() {
  // H8: Never honor env override in packaged production builds.
  if (!app.isPackaged && process.env.NOID_VAULT_CLI && fs.existsSync(process.env.NOID_VAULT_CLI)) {
    return process.env.NOID_VAULT_CLI;
  }
  const binName = process.platform === "win32" ? "noid-vault-cli.exe" : "noid-vault-cli";
  const candidates = [
    path.join(process.resourcesPath || "", "bin", binName),
    path.resolve(__dirname, "..", "target", "release", binName),
    path.resolve(__dirname, "..", "target", "debug", binName),
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return candidates[1];
}

function resolveMcpServerPath() {
  const candidates = [
    path.join(process.resourcesPath || "", "mcp", "server.js"),
    path.resolve(__dirname, "..", "mcp", "server.js"),
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return candidates[1];
}

function registerStaticProtocol(ses) {
  const uiDir = path.join(__dirname, "ui");
  ses.protocol.handle("no1d", (request) => {
    try {
      const parsed = new URL(request.url);
      if (parsed.hostname !== "app") {
        return new Response("Forbidden", { status: 403 });
      }
      const entry = Object.prototype.hasOwnProperty.call(STATIC_ALLOWLIST, parsed.pathname)
        ? STATIC_ALLOWLIST[parsed.pathname]
        : null;
      if (!entry) {
        return new Response("Not Found", { status: 404 });
      }
      const body = fs.readFileSync(path.join(uiDir, entry.file));
      return new Response(body, {
        status: 200,
        headers: {
          "Content-Type": entry.mime,
          "Content-Security-Policy": CSP,
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch {
      return new Response("Bad Request", { status: 400 });
    }
  });
}

function resolveAppIconPath() {
  const candidates = [
    path.join(__dirname, "build", "icon.png"),
    path.join(__dirname, "ui", "icon.png"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return undefined;
}

function createMainWindow(guard, { show = true } = {}) {
  const iconPath = resolveAppIconPath();
  const win = new BrowserWindow({
    width: 1220,
    height: 800,
    minWidth: 960,
    minHeight: 680,
    show,
    icon: iconPath,
    backgroundColor: "#050908",
    paintWhenInitiallyHidden: true,
    title: "NOID AI Wallet",
    titleBarStyle: process.platform === "darwin" ? "hiddenInset" : "default",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      partition: MAIN_PARTITION,
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
    },
  });

  guard.apply(win.webContents, {
    allowedOrigin: APP_ORIGIN,
    pageUrl: MAIN_PAGE_URL,
    allowDevtools: false,
  });

  win.loadURL(MAIN_PAGE_URL);
  return win;
}

const IS_UI_SMOKE = !app.isPackaged && process.argv.includes("--ui-smoke");

if (IS_UI_SMOKE) {
  const os = require("os");
  const idx = process.argv.indexOf("--smoke-data-dir");
  const smokeDir =
    idx !== -1 && process.argv[idx + 1]
      ? process.argv[idx + 1]
      : fs.mkdtempSync(path.join(os.tmpdir(), "noid-ui-smoke-"));
  app.setPath("userData", smokeDir);
}

if (process.argv.includes("--self-test")) {
  app.whenReady().then(() => {
    const cli = resolveCliPath();
    const mcp = resolveMcpServerPath();
    process.stdout.write(
      `${JSON.stringify({ ok: true, version: app.getVersion(), cliExists: fs.existsSync(cli), mcpExists: fs.existsSync(mcp) })}\n`
    );
    app.exit(0);
  });
} else if (!IS_UI_SMOKE && !app.requestSingleInstanceLock()) {
  // L-8: Prevent two Desktop instances from running simultaneously and both polling Telegram.
  app.quit();
} else {
  const guard = createGuard(electron);
  let mainWin = null;
  let sheetWin = null;

  app.on("second-instance", () => {
    if (mainWin && !mainWin.isDestroyed()) {
      if (mainWin.isMinimized()) mainWin.restore();
      mainWin.focus();
    }
  });

  app.whenReady().then(() => {
    guard.install();
    if (process.platform === "darwin" && app.dock) {
      const iconPath = resolveAppIconPath();
      if (iconPath) {
        const dockImg = nativeImage.createFromPath(iconPath);
        if (!dockImg.isEmpty()) app.dock.setIcon(dockImg);
      }
    }

    const dataDir = path.join(app.getPath("userData"), "vault-data");
    const bridge = createDesktopBridge({
      dataDir,
      cliPath: resolveCliPath(),
      mcpServerPath: resolveMcpServerPath(),
    });

    const ses = session.fromPartition(MAIN_PARTITION);
    guard.applySession(ses);
    registerStaticProtocol(ses);

    function assertMainSender(event) {
      if (
        !mainWin ||
        mainWin.isDestroyed() ||
        event.sender !== mainWin.webContents ||
        (event.senderFrame && event.senderFrame !== mainWin.webContents.mainFrame)
      ) {
        throw new Error("Unauthorized IPC sender");
      }
    }

    function safeObj(arg) {
      return arg && typeof arg === "object" ? arg : {};
    }

    function validId(id) {
      if (typeof id !== "string" || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) {
        throw new Error("Invalid vault ID");
      }
      return id;
    }

    ipcMain.handle("wallet:get-state", (e, vaultId) => {
      assertMainSender(e);
      return bridge.getDashboardState(vaultId ? validId(vaultId) : null);
    });
    ipcMain.handle("wallet:create-vault", (e, req) => {
      assertMainSender(e);
      return bridge.createAgentVault(safeObj(req));
    });
    ipcMain.handle("wallet:set-freeze", (e, arg) => {
      assertMainSender(e);
      const { vaultId, freeze } = safeObj(arg);
      return bridge.setFreeze(validId(vaultId), Boolean(freeze));
    });
    ipcMain.handle("wallet:update-policy", (e, arg) => {
      assertMainSender(e);
      const { vaultId, policy } = safeObj(arg);
      return bridge.updatePolicy(validId(vaultId), safeObj(policy));
    });
    ipcMain.handle("wallet:preview-recovery", (e, vaultId) => {
      assertMainSender(e);
      return bridge.previewRecovery(validId(vaultId));
    });
    ipcMain.handle("wallet:execute-recovery", (e, arg) => {
      assertMainSender(e);
      const { vaultId, passphrase } = safeObj(arg);
      return bridge.executeRecovery(validId(vaultId), String(passphrase || ""));
    });
    ipcMain.handle("wallet:save-settings", (e, settings) => {
      assertMainSender(e);
      return bridge.saveSettings(safeObj(settings));
    });
    ipcMain.handle("wallet:decide-approval", (e, arg) => {
      assertMainSender(e);
      const { ticketId, approve } = safeObj(arg);
      return bridge.decideApproval(String(ticketId || ""), Boolean(approve));
    });
    ipcMain.handle("wallet:master-panic", (e) => {
      assertMainSender(e);
      return bridge.triggerMasterPanic();
    });
    ipcMain.handle("wallet:create-bunker", (e, req) => {
      assertMainSender(e);
      return bridge.createParanoidBunker(safeObj(req));
    });
    ipcMain.handle("wallet:preview-bunker-unlock", (e, bunkerId) => {
      assertMainSender(e);
      return bridge.previewBunkerUnlock(validId(bunkerId));
    });
    ipcMain.handle("wallet:create-escrow", (e, arg) => {
      assertMainSender(e);
      const o = safeObj(arg);
      return bridge.createEscrowContract({ ...o, vaultId: validId(o.vaultId) });
    });
    ipcMain.handle("wallet:create-sub", (e, arg) => {
      assertMainSender(e);
      const o = safeObj(arg);
      return bridge.createSubscriptionContract({ ...o, vaultId: validId(o.vaultId) });
    });
    ipcMain.handle("wallet:save-alerts", (e, arg) => {
      assertMainSender(e);
      return bridge.saveAlerts(safeObj(arg));
    });
    ipcMain.handle("wallet:test-alert", (e) => {
      assertMainSender(e);
      return bridge.sendTestAlert();
    });
    ipcMain.handle("wallet:escrow-cold-refund", (e, arg) => {
      assertMainSender(e);
      const { vaultId, escrowId, passphrase } = safeObj(arg);
      return bridge.executeEscrowColdRefund(validId(vaultId), validId(escrowId), String(passphrase || ""));
    });
    ipcMain.handle("wallet:sub-cold-cancel", (e, arg) => {
      assertMainSender(e);
      const { vaultId, subId, passphrase } = safeObj(arg);
      return bridge.executeSubscriptionColdCancel(validId(vaultId), validId(subId), String(passphrase || ""));
    });
    ipcMain.handle("wallet:bunker-unlock", (e, arg) => {
      assertMainSender(e);
      const { bunkerId, vaultId, passphrase } = safeObj(arg);
      return bridge.executeBunkerUnlock(validId(bunkerId), String(passphrase || ""), vaultId ? validId(vaultId) : null);
    });
    ipcMain.handle("wallet:simulate-attack", (e, arg) => {
      assertMainSender(e);
      const { vaultId, triggerTripwire } = safeObj(arg);
      return bridge.simulateAttack(validId(vaultId), Boolean(triggerTripwire));
    });
    ipcMain.handle("wallet:install-mcp", (e, clientKey) => {
      assertMainSender(e);
      const k = String(clientKey || "");
      if (k !== "claudeDesktop" && k !== "cursor") {
        throw new Error("Unsupported MCP client");
      }
      return bridge.installMcpClient(k);
    });

    // Background Telegram 1-tap /freeze & /approve polling (every 6s when alerts enabled; non-fatal).
    // H-3: Strict in-flight mutex prevents overlapping getUpdates races.
    if (!IS_UI_SMOKE) {
      bridge.markTelegramPollerActive();
      let telegramPollInFlight = false;
      setInterval(() => {
        if (telegramPollInFlight) return;
        telegramPollInFlight = true;
        bridge
          .pollTelegramOnce()
          .catch(() => {})
          .finally(() => {
            telegramPollInFlight = false;
          });
      }, 6000);
    }
    ipcMain.handle("wallet:copy-text", (e, text) => {
      assertMainSender(e);
      clipboard.writeText(String(text || "").slice(0, 16_384));
      return { ok: true };
    });

    ipcMain.handle("wallet:export-backup", async (e, arg) => {
      assertMainSender(e);
      const { vaultId, passphrase } = safeObj(arg);
      const safeId = validId(vaultId);
      const { canceled, filePath } = await dialog.showSaveDialog(mainWin, {
        title: "Save Encrypted .no1dbackup Safety Archive",
        defaultPath: `${safeId}.no1dbackup`,
        filters: [{ name: "NOID Backup", extensions: ["no1dbackup"] }],
      });
      if (canceled || !filePath) return { canceled: true };
      return bridge.exportBackup(safeId, filePath, String(passphrase || ""));
    });

    ipcMain.handle("wallet:restore-backup", async (e, arg) => {
      assertMainSender(e);
      const { vaultId, passphrase } = safeObj(arg);
      const safeId = validId(vaultId);
      const { canceled, filePaths } = await dialog.showOpenDialog(mainWin, {
        title: "Restore Vault from .no1dbackup",
        properties: ["openFile"],
        filters: [{ name: "NOID Backup", extensions: ["no1dbackup"] }],
      });
      if (canceled || !filePaths || !filePaths[0]) return { canceled: true };
      return bridge.restoreFromBackup(filePaths[0], safeId, String(passphrase || ""));
    });

    // H8: Populate recovery sheet directly from bridge by vaultId (never trust renderer-supplied addresses),
    // cap to 1 sheet window, and use minimal preload-sheet.js.
    ipcMain.handle("wallet:open-recovery-sheet", async (e, vaultId) => {
      assertMainSender(e);
      const safeId = validId(vaultId);
      const state = await bridge.getDashboardState(safeId);
      if (!state.hasVault || !state.status) {
        throw new Error("Vault not found");
      }
      if (sheetWin && !sheetWin.isDestroyed()) {
        sheetWin.close();
      }
      const win = new BrowserWindow({
        width: 820,
        height: 980,
        backgroundColor: "#ffffff",
        title: "NOID AI Wallet — Cold Recovery Sheet",
        webPreferences: {
          preload: path.join(__dirname, "preload-sheet.js"),
          partition: MAIN_PARTITION,
          contextIsolation: true,
          sandbox: true,
          nodeIntegration: false,
          nodeIntegrationInWorker: false,
          webSecurity: true,
          allowRunningInsecureContent: false,
          webviewTag: false,
          spellcheck: false,
        },
      });
      sheetWin = win;
      // L-8: Guard recovery-sheet cleanup by comparing window reference before nulling.
      win.on("closed", () => {
        if (sheetWin === win) sheetWin = null;
      });
      guard.apply(win.webContents, {
        allowedOrigin: APP_ORIGIN,
        pageUrl: SHEET_PAGE_URL,
        allowDevtools: false,
      });
      await win.loadURL(SHEET_PAGE_URL);
      if (sheetWin !== win || win.isDestroyed()) return { ok: false };
      const st = state.status;
      win.webContents.send("recovery-sheet:data", {
        vaultId: st.vault_id,
        label: st.label,
        depositAddress: st.current_root_address,
        initialAddress: st.initial_root_address,
        recoveryAddress: st.recovery_key || "",
        recoverAt: st.recover_at,
        periodBudgetNoid: st.period_budget_noid,
        reserveFloorNoid: st.reserve_floor_noid,
      });
      return { ok: true };
    });

    const uiSmoke = IS_UI_SMOKE;
    mainWin = createMainWindow(guard, { show: !uiSmoke });

    if (uiSmoke) {
      const consoleErrors = [];
      let loadFailed = null;
      mainWin.webContents.on("console-message", (ev) => {
        if (ev && ev.level === "error") {
          consoleErrors.push(String(ev.message || "console error"));
        }
      });
      mainWin.webContents.on("did-fail-load", (_ev, code, desc, url) => {
        loadFailed = { code, desc, url };
      });
      mainWin.webContents.once("did-finish-load", () => {
        setTimeout(async () => {
          const url = mainWin.webContents.getURL();
          const shotIdx = process.argv.indexOf("--screenshot");
          if (shotIdx !== -1 && process.argv[shotIdx + 1]) {
            try {
              const img = await mainWin.webContents.capturePage();
              fs.writeFileSync(process.argv[shotIdx + 1], img.toPNG());
            } catch {
              // ignore screenshot failure
            }
          }
          const ok = !loadFailed && consoleErrors.length === 0 && url === MAIN_PAGE_URL;
          process.stdout.write(
            `${JSON.stringify({ ok, url, loadFailed, consoleErrors })}\n`
          );
          app.exit(ok ? 0 : 1);
        }, 600);
      });
    }

    app.on("activate", () => {
      if (!mainWin || mainWin.isDestroyed()) {
        mainWin = createMainWindow(guard);
      }
    });
  });

  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") app.quit();
  });
}
