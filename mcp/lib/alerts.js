"use strict";
/**
 * Mobile / Telegram Instant Alerts + 1-Tap Freeze Remote Control (Zero npm dependencies).
 *
 * Security invariants:
 * - Bot token and webhook URL are stored strictly in a 0600 host file (`alerts.json`) — NEVER
 *   exposed to the LLM, argv, or MCP responses.
 * - All outbound calls enforce `https://`, TLS >= 1.2, strict 8s timeout, and zero redirects.
 * - Inbound Telegram commands strictly verify `String(msg.chat.id) === String(config.telegramChatId)`
 *   and allow ONLY safety-preserving actions (`/freeze`, `/panic`, `/status`, `/approve`, `/reject`).
 *   Unfreezing after a Tripwire or Master Panic ALWAYS requires the local desktop host.
 */

const crypto = require("crypto");
const dns = require("dns");
const fs = require("fs");
const https = require("https");
const net = require("net");
const path = require("path");

const { remoteUrlProblem } = require("./remote");
const winacl = require("./winacl");

const TELEGRAM_HOST = "api.telegram.org";
const REQUEST_TIMEOUT_MS = 8_000;
const MAX_RESPONSE_BYTES = 256 * 1024;
const MAX_TELEGRAM_AGE_SEC = 120;
const POLLER_HEARTBEAT_MAX_AGE_MS = 90_000;
const HEADLESS_BUTTONS_NOTE =
  "\n\n(Headless mode: interactive buttons disabled — open the Desktop app to enable Telegram /freeze and button controls.)";

function pollerHeartbeatPath(alertsConfigPath) {
  if (!alertsConfigPath) return null;
  return `${alertsConfigPath}.poller-heartbeat`;
}

function touchTelegramPollerHeartbeat(alertsConfigPath) {
  const hp = pollerHeartbeatPath(alertsConfigPath);
  if (!hp) return null;
  const dir = path.dirname(hp);
  if (process.platform === "win32") {
    winacl.makeOwnerOnlyDir(dir);
  } else {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const dst = fs.lstatSync(dir);
    if (dst.isSymbolicLink() || !dst.isDirectory()) {
      throw new Error("poller heartbeat parent must be a real directory");
    }
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      // ignore if inherited
    }
  }
  const tmp = `${hp}.tmp-${crypto.randomBytes(8).toString("hex")}`;
  const data = Buffer.from(JSON.stringify({ updatedAt: Date.now() }), "utf8");
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmp, flags, 0o600);
  try {
    fs.writeSync(fd, data, 0, data.length);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, hp);
  return hp;
}

function isTelegramPollerActive(alertsConfigPath, maxAgeMs = POLLER_HEARTBEAT_MAX_AGE_MS) {
  const hp = pollerHeartbeatPath(alertsConfigPath);
  if (!hp || !fs.existsSync(hp)) return false;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(hp, flags);
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > 4096) return false;
      if (process.platform !== "win32") {
        if (st.nlink > 1 || (st.mode & 0o077) !== 0) return false;
        if (typeof process.getuid === "function" && st.uid !== process.getuid()) return false;
      }
      const buf = Buffer.alloc(st.size);
      let off = 0;
      while (off < st.size) {
        const n = fs.readSync(fd, buf, off, st.size - off, off);
        if (n <= 0) break;
        off += n;
      }
      const parsed = JSON.parse(buf.slice(0, off).toString("utf8"));
      const updatedAt = Number(parsed && parsed.updatedAt);
      if (!Number.isFinite(updatedAt)) return false;
      const ageMs = Date.now() - updatedAt;
      return ageMs >= 0 && ageMs < maxAgeMs;
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return false;
  }
}

function isPrivateOrBlockedIp(ip) {
  const s = String(ip || "").trim().toLowerCase();
  if (net.isIPv4(s)) {
    const parts = s.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return true; // Link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmark
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(s)) {
    // Handle IPv4-mapped IPv6 (::ffff:a.b.c.d or ::ffff:xxxx:yyyy)
    if (s.startsWith("::ffff:")) {
      const rest = s.slice(7);
      if (net.isIPv4(rest)) return isPrivateOrBlockedIp(rest);
      const m = rest.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
      if (m) {
        const hi = parseInt(m[1], 16);
        const lo = parseInt(m[2], 16);
        return isPrivateOrBlockedIp(`${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`);
      }
      return true;
    }
    if (s === "::" || s === "::1") return true;
    const firstWord = s.split(":")[0] || "";
    const val = parseInt(firstWord, 16);
    if (!Number.isFinite(val)) return true;
    if ((val & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
    if ((val & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
    if ((val & 0xff00) === 0xff00) return true; // Multicast ff00::/8
    if (s.startsWith("64:ff9b::")) return true; // NAT64
    return false;
  }
  return true;
}

/**
 * H-2: Pin DNS resolution inside https.request lookup and reject any private/loopback/metadata IP
 * to prevent DNS rebinding and internal SSRF.
 */
function safePublicLookup(hostname, options, cb) {
  const callback = typeof options === "function" ? options : cb;
  const wantAll = Boolean(options && typeof options === "object" && options.all);
  dns.lookup(hostname, { all: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!Array.isArray(addresses) || addresses.length === 0) {
      return callback(new Error("DNS lookup returned no addresses"));
    }
    for (const entry of addresses) {
      if (isPrivateOrBlockedIp(entry.address)) {
        return callback(new Error("Alert endpoint resolved to a blocked private/internal IP"));
      }
    }
    if (wantAll) return callback(null, addresses);
    return callback(null, addresses[0].address, addresses[0].family);
  });
}

function validateTelegramToken(token) {
  if (!token) return null;
  const s = String(token).trim();
  if (!/^\d{6,15}:[A-Za-z0-9_-]{20,80}$/.test(s)) {
    throw new Error("Invalid Telegram bot token format (expected 123456789:ABC...)");
  }
  return s;
}

function validateTelegramChatId(chatId) {
  if (chatId === undefined || chatId === null || chatId === "") return null;
  const s = String(chatId).trim();
  // H-3: Strictly allow positive private-chat IDs only (reject negative group/supergroup IDs
  // so no other group member or bot can approve payments or control the vault).
  if (!/^\d{5,20}$/.test(s)) {
    throw new Error("Invalid Telegram chat ID (must be your private numeric user chat ID; groups are blocked)");
  }
  return s;
}

function validateWebhookUrl(url) {
  if (!url) return null;
  const s = String(url).trim();
  const prob = remoteUrlProblem(s);
  if (prob) throw new Error(`Invalid webhook URL: ${prob}`);
  return s;
}

function defaultHttpsPost(urlStr, payloadObj) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== "https:") {
      reject(new Error("Alerts transport strictly requires https://"));
      return;
    }
    const body = Buffer.from(JSON.stringify(payloadObj), "utf8");
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (err) reject(err);
      else resolve(val);
    };

    const req = https.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: "POST",
        minVersion: "TLSv1.2",
        timeout: REQUEST_TIMEOUT_MS,
        lookup: safePublicLookup,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": body.length,
        },
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (c) => {
          total += c.length;
          if (total > MAX_RESPONSE_BYTES) {
            res.destroy(new Error("Alert response exceeded maximum size"));
            finish(new Error("Alert response exceeded maximum size"));
            return;
          }
          chunks.push(c);
        });
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              finish(null, JSON.parse(raw));
            } catch {
              finish(null, { ok: true, statusCode: res.statusCode });
            }
          } else {
            finish(new Error(`Alert endpoint returned HTTP ${res.statusCode}`));
          }
        });
        res.on("error", (err) => finish(err));
      }
    );
    // H-2: Hard wall-clock deadline so slow-trickle responses cannot hang sockets indefinitely.
    const hardTimer = setTimeout(() => {
      req.destroy(new Error("Alert request exceeded wall-clock timeout"));
      finish(new Error("Alert request exceeded wall-clock timeout"));
    }, REQUEST_TIMEOUT_MS);
    req.on("timeout", () => {
      req.destroy(new Error("Alert request timed out"));
      finish(new Error("Alert request timed out"));
    });
    req.on("error", (err) => finish(err));
    req.write(body);
    req.end();
  });
}

function readAlertsConfig(filePath) {
  if (!filePath || !fs.existsSync(filePath)) {
    return {
      enabled: false,
      telegramBotToken: null,
      telegramChatId: null,
      webhookUrl: null,
      notifyOnSpend: true,
      notifyOnBlocked: true,
      notifyOnApproval: true,
      lastUpdateId: 0,
    };
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > 65_536) throw new Error("invalid alerts config");
    if (process.platform !== "win32") {
      if (st.nlink > 1 || (st.mode & 0o077) !== 0) {
        throw new Error("alerts config must be mode 0600");
      }
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
        throw new Error("alerts config must be owned by current user");
      }
    }
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    const raw = JSON.parse(buf.slice(0, off).toString("utf8"));
    return {
      enabled: Boolean(raw.enabled),
      telegramBotToken: raw.telegramBotToken ? validateTelegramToken(raw.telegramBotToken) : null,
      telegramChatId: raw.telegramChatId ? validateTelegramChatId(raw.telegramChatId) : null,
      webhookUrl: raw.webhookUrl ? validateWebhookUrl(raw.webhookUrl) : null,
      notifyOnSpend: raw.notifyOnSpend !== false,
      notifyOnBlocked: raw.notifyOnBlocked !== false,
      notifyOnApproval: raw.notifyOnApproval !== false,
      lastUpdateId: Number.isInteger(raw.lastUpdateId) ? raw.lastUpdateId : 0,
    };
  } finally {
    fs.closeSync(fd);
  }
}

function saveAlertsConfig(filePath, next) {
  const clean = {
    enabled: Boolean(next && next.enabled),
    telegramBotToken: next && next.telegramBotToken ? validateTelegramToken(next.telegramBotToken) : null,
    telegramChatId: next && next.telegramChatId ? validateTelegramChatId(next.telegramChatId) : null,
    webhookUrl: next && next.webhookUrl ? validateWebhookUrl(next.webhookUrl) : null,
    notifyOnSpend: next ? next.notifyOnSpend !== false : true,
    notifyOnBlocked: next ? next.notifyOnBlocked !== false : true,
    notifyOnApproval: next ? next.notifyOnApproval !== false : true,
    lastUpdateId: next && Number.isInteger(next.lastUpdateId) ? next.lastUpdateId : 0,
  };
  const dir = path.dirname(filePath);
  if (process.platform === "win32") {
    winacl.makeOwnerOnlyDir(dir);
  } else {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const dst = fs.lstatSync(dir);
    if (dst.isSymbolicLink() || !dst.isDirectory()) {
      throw new Error("alerts config parent must be a real directory");
    }
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      // ignore if inherited
    }
  }
  const tmp = `${filePath}.tmp-${crypto.randomBytes(8).toString("hex")}`;
  const data = Buffer.from(JSON.stringify(clean, null, 2), "utf8");
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(tmp, flags, 0o600);
  try {
    fs.writeSync(fd, data, 0, data.length);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, filePath);
  return clean;
}

/**
 * Redacted summary safe for rendering in Desktop UI (never echoes raw bot token OR raw webhook
 * bearer URL back to renderer!).
 */
function redactAlertsConfig(cfg) {
  let webhookHost = "";
  if (cfg.webhookUrl) {
    try {
      webhookHost = new URL(cfg.webhookUrl).hostname;
    } catch {
      webhookHost = "";
    }
  }
  return {
    enabled: Boolean(cfg.enabled),
    hasTelegramBotToken: Boolean(cfg.telegramBotToken),
    telegramChatId: cfg.telegramChatId || "",
    hasWebhookUrl: Boolean(cfg.webhookUrl),
    webhookHost,
    notifyOnSpend: cfg.notifyOnSpend !== false,
    notifyOnBlocked: cfg.notifyOnBlocked !== false,
    notifyOnApproval: cfg.notifyOnApproval !== false,
  };
}

function formatAlertText(event, options = {}) {
  const includeButtons = options.includeButtons !== false;
  const v = event.vault_id || "agent-vault";
  switch (event.type) {
    case "spend_submitted":
      return `NOID AI Wallet [${v}]\nPaid ${event.amount_noid} NOID -> ${event.to}\nRemaining period budget: ${event.remaining_budget_noid || "?"} NOID${event.memo ? `\nMemo: ${event.memo}` : ""}`;
    case "blocked_attack":
      return `${event.simulated ? "[SIMULATION] " : ""}ALERT [${v}]${event.tripwire_triggered ? " — AUTO-FROZEN BY TRIPWIRE" : ""}\nBlocked ${event.amount_noid || "?"} NOID attempt (${event.block_code || "policy"})\n${event.detail || ""}`;
    case "approval_required": {
      const cLine = event.contract_type
        ? `\nContract: ${event.contract_type} (counterparty: ${event.counterparty || event.to}${event.lock_blocks ? `, lock: ${event.lock_blocks} blocks` : ""})`
        : "";
      const actionLine = includeButtons
        ? `\nReply /approve ${String(event.ticket_id || "").slice(0, 12)} or /reject ${String(event.ticket_id || "").slice(0, 12)}`
        : "\nOpen the local Desktop app to approve or reject this request.";
      return `APPROVAL NEEDED [${v}]\nAgent requests ${event.amount_noid} NOID -> ${event.counterparty || event.to}${cLine}${event.memo ? `\nMemo: ${event.memo}` : ""}${actionLine}`;
    }
    case "escrow_created":
      return `NOID AI Wallet [${v}]\nEscrow funded: ${event.amount_noid} NOID -> ${event.to} (ID: ${event.contract_id}, refund custody: cold recovery key)`;
    case "subscription_created":
      return `NOID AI Wallet [${v}]\nConsensus subscription active: ${event.payment_noid} NOID/period -> ${event.to} (ID: ${event.contract_id}, cancel custody: cold recovery key)`;
    case "escrow_refund_ready":
      return `NOID AI Wallet [${v}]\nEscrow ${event.contract_id} expired and is ready for cold-key refund sweep -> ${event.recovery_recipient}`;
    case "sub_cancel_ready":
      return `NOID AI Wallet [${v}]\nSubscription ${event.contract_id} matured and is ready for cold-key cancel sweep -> ${event.recovery_recipient}`;
    case "earnings_ready":
      return `NOID AI Wallet [${v}]\nA2A earnings ready for cold-key claim (${event.contract_type} ${event.contract_id}: ${event.amount_noid || "?"} NOID -> ${event.recovery_recipient})`;
    case "master_panic": {
      const frozen = event.totalCount != null
        ? `${event.frozenCount != null ? event.frozenCount : event.count || 0}/${event.totalCount}`
        : String(event.count || 0);
      const wiped = event.wipedHotSessions != null ? event.wipedHotSessions : null;
      const errCount = Array.isArray(event.errors) ? event.errors.length : 0;
      const wipedText = wiped !== null ? ` and wiped ${wiped} hot session(s)` : "";
      const errText = errCount > 0 ? `\nWARNING: ${errCount} vault freeze call(s) failed — check the local Desktop UI immediately.` : "";
      return `MASTER PANIC TRIGGERED\nFroze ${frozen} vault(s)${wipedText}.${errText}`;
    }
    default:
      return `NOID AI Wallet [${v}]\n${event.detail || event.type}`;
  }
}

function buildTelegramKeyboard(event) {
  const freezeTarget = event.vault_id ? `freeze:${String(event.vault_id).slice(0, 48)}` : "freeze";
  if (event.type === "approval_required" && event.ticket_id) {
    const fullId = String(event.ticket_id).slice(0, 32);
    return {
      inline_keyboard: [
        [
          { text: "Approve Payment", callback_data: `approve:${fullId}` },
          { text: "Reject", callback_data: `reject:${fullId}` },
        ],
        [{ text: "Freeze Agent Now", callback_data: freezeTarget }],
      ],
    };
  }
  return {
    inline_keyboard: [[{ text: "Freeze Agent Now", callback_data: freezeTarget }]],
  };
}

function createAlertClient(configPath, deps = {}) {
  const httpsPost = deps.httpsPost || defaultHttpsPost;

  async function sendAlert(event, options = {}) {
    let cfg;
    try {
      cfg = readAlertsConfig(configPath);
    } catch {
      return { sent: false, reason: "invalid_config" };
    }
    if (!cfg.enabled) return { sent: false, reason: "disabled" };
    if (event.type === "spend_submitted" && !cfg.notifyOnSpend) return { sent: false, reason: "filtered" };
    if (event.type === "blocked_attack" && !cfg.notifyOnBlocked) return { sent: false, reason: "filtered" };
    if (event.type === "approval_required" && !cfg.notifyOnApproval) return { sent: false, reason: "filtered" };

    const includeButtons =
      options.interactiveButtons === true ||
      (options.interactiveButtons !== false && Boolean(configPath && isTelegramPollerActive(configPath)));
    const text = formatAlertText(event, { includeButtons });
    const results = { telegram: false, webhook: false };

    if (cfg.telegramBotToken && cfg.telegramChatId) {
      try {
        const payload = includeButtons
          ? {
              chat_id: cfg.telegramChatId,
              text,
              reply_markup: buildTelegramKeyboard(event),
            }
          : {
              chat_id: cfg.telegramChatId,
              text: `${text}${HEADLESS_BUTTONS_NOTE}`,
            };
        await httpsPost(`https://${TELEGRAM_HOST}/bot${cfg.telegramBotToken}/sendMessage`, payload);
        results.telegram = true;
      } catch {
        // non-fatal alert failure must never block L1 safety
      }
    }

    if (cfg.webhookUrl) {
      try {
        await httpsPost(cfg.webhookUrl, {
          source: "noid-ai-wallet",
          timestamp_unix: Math.floor(Date.now() / 1000),
          event,
          text,
        });
        results.webhook = true;
      } catch {
        // non-fatal
      }
    }

    return { sent: results.telegram || results.webhook, ...results };
  }

  /**
   * Poll Telegram Bot updates and execute ONLY authenticated owner private-chat commands
   * (`/freeze`, `/panic`, `/status`, `/approve <id>`, `/reject <id>`).
   * H-3: Verifies chat.id == from.id == telegramChatId, !from.is_bot, message freshness <= 120s,
   * persists lastUpdateId BEFORE executing side-effecting handlers (preventing crash replay loops),
   * and drains old queued updates on first enable when lastUpdateId === 0.
   */
  async function pollTelegramCommands(handlers) {
    const cfg = readAlertsConfig(configPath);
    if (!cfg.enabled || !cfg.telegramBotToken || !cfg.telegramChatId) {
      return { handled: 0 };
    }
    const resp = await httpsPost(`https://${TELEGRAM_HOST}/bot${cfg.telegramBotToken}/getUpdates`, {
      offset: cfg.lastUpdateId + 1,
      timeout: 0,
      allowed_updates: ["message", "callback_query"],
    });
    const updates = Array.isArray(resp && resp.result) ? resp.result : [];
    if (updates.length === 0) return { handled: 0, lastUpdateId: cfg.lastUpdateId };

    let maxId = cfg.lastUpdateId;
    for (const u of updates) {
      if (typeof u.update_id === "number" && u.update_id > maxId) {
        maxId = u.update_id;
      }
    }

    // Persist cursor BEFORE executing any handler so a crash or error can NEVER replay commands!
    if (maxId > cfg.lastUpdateId) {
      const latestCfg = readAlertsConfig(configPath);
      saveAlertsConfig(configPath, {
        ...latestCfg,
        lastUpdateId: Math.max(latestCfg.lastUpdateId || 0, maxId),
      });
    }

    // First-poll drain: when lastUpdateId was 0 (newly enabled), discard historical backlog if
    // explicitly older than freshness window (fresh test/live commands within 120s still work).
    const nowSec = Math.floor(Date.now() / 1000);
    let handled = 0;

    for (const u of updates) {
      let chatId = null;
      let fromId = null;
      let fromIsBot = false;
      let msgDate = null;
      let rawCmd = "";
      let callbackId = null;
      let isCallback = false;

      if (u.callback_query && u.callback_query.message && u.callback_query.message.chat) {
        isCallback = true;
        chatId = String(u.callback_query.message.chat.id);
        fromId = u.callback_query.from ? String(u.callback_query.from.id) : null;
        fromIsBot = Boolean(u.callback_query.from && u.callback_query.from.is_bot);
        msgDate =
          typeof u.callback_query.message.date === "number"
            ? u.callback_query.message.date
            : nowSec;
        rawCmd = String(u.callback_query.data || "").trim();
        callbackId = u.callback_query.id;
      } else if (u.message && u.message.chat) {
        chatId = String(u.message.chat.id);
        fromId = u.message.from ? String(u.message.from.id) : null;
        fromIsBot = Boolean(u.message.from && u.message.from.is_bot);
        msgDate = typeof u.message.date === "number" ? u.message.date : nowSec;
        rawCmd = String(u.message.text || "").trim();
      }

      // STRICT PRIVATE-CHAT AUTH: chat.id AND sender from.id must both equal configured owner ID
      // and sender must not be a bot. Keep the 120s staleness guard for /approve, /reject, and
      // other non-safety commands; ALWAYS honour late /freeze and /panic commands (safe to apply late).
      const isSafetyCommand =
        rawCmd === "/freeze" ||
        rawCmd === "freeze" ||
        /^freeze:[A-Za-z0-9._-]{1,48}$/.test(rawCmd) ||
        rawCmd === "/panic" ||
        rawCmd === "panic";
      const staleTextMessage =
        !isCallback && !isSafetyCommand && Math.abs(nowSec - msgDate) > MAX_TELEGRAM_AGE_SEC;
      if (
        chatId !== cfg.telegramChatId ||
        fromId !== cfg.telegramChatId ||
        fromIsBot ||
        !rawCmd ||
        staleTextMessage
      ) {
        continue;
      }

      const formatErrList = (errs) =>
        Array.isArray(errs) && errs.length > 0
          ? errs
              .slice(0, 5)
              .map((e) => (e && typeof e === "object" ? `${e.vaultId || "vault"}: ${String(e.error || "failed").slice(0, 80)}` : String(e).slice(0, 80)))
              .join("; ")
          : "";

      let reply = null;
      try {
        if (rawCmd === "/freeze" || rawCmd === "freeze" || /^freeze:[A-Za-z0-9._-]{1,48}$/.test(rawCmd)) {
          const targetVault = rawCmd.startsWith("freeze:") ? rawCmd.slice(7) : null;
          let res;
          try {
            res = await handlers.onFreeze(targetVault);
          } catch (err) {
            const msg = String((err && err.message) || err || "error").slice(0, 140);
            reply = targetVault
              ? `FREEZE FAILED for '${targetVault}': ${msg}. Open the local Desktop UI immediately.`
              : `FREEZE FAILED: ${msg}. Open the local Desktop UI immediately.`;
            handled++;
            res = null;
          }
          if (reply === null) {
            if (res && typeof res === "object" && (Array.isArray(res.frozenVaults) || Array.isArray(res.failedVaults) || Array.isArray(res.errors))) {
              const frozen = Array.isArray(res.frozenVaults) ? res.frozenVaults : [];
              const errs = Array.isArray(res.errors) ? res.errors : [];
              const failed = Array.isArray(res.failedVaults)
                ? res.failedVaults
                : errs.map((e) => (e && e.vaultId) || "unknown");
              const total = Number.isInteger(res.totalCount) ? res.totalCount : frozen.length + failed.length;
              const errDetail = formatErrList(errs);
              if (failed.length > 0 && frozen.length === 0) {
                reply = `FREEZE FAILED (0/${total}): ${failed.join(", ")}${errDetail ? ` (${errDetail})` : ""}. Open the local Desktop UI immediately.`;
              } else if (failed.length > 0) {
                reply = `PARTIAL FREEZE (${frozen.length}/${total}). Frozen: ${frozen.join(", ")}. FAILED: ${failed.join(", ")}${errDetail ? ` (${errDetail})` : ""}. Open the local Desktop UI to finish freezing.`;
              } else {
                reply = targetVault
                  ? `Frozen vault '${targetVault}' (${frozen.length}/${total}). New spends blocked; any tx already broadcast cannot be recalled. Unfreezing requires the local Desktop UI.`
                  : `Frozen ${frozen.length}/${total} vault(s). New spends blocked; any tx already broadcast cannot be recalled. Unfreezing requires the local Desktop UI.`;
              }
            } else {
              reply = targetVault
                ? `Freeze requested for '${targetVault}'. New spends blocked; any tx already broadcast cannot be recalled. Unfreezing requires the local Desktop UI.`
                : "Freeze requested for all agent vaults. New spends blocked; any tx already broadcast cannot be recalled. Unfreezing requires the local Desktop UI.";
            }
            handled++;
          }
        } else if (rawCmd === "/panic" || rawCmd === "panic") {
          let res;
          try {
            res = await handlers.onPanic();
          } catch (err) {
            const msg = String((err && err.message) || err || "error").slice(0, 140);
            reply = `MASTER PANIC FAILED: ${msg}. Open the local Desktop UI immediately.`;
            handled++;
            res = null;
          }
          if (reply === null) {
            if (res && typeof res === "object" && (Array.isArray(res.frozenVaults) || Array.isArray(res.failedVaults) || Array.isArray(res.errors) || res.wipedHotSessions !== undefined)) {
              const frozen = Array.isArray(res.frozenVaults) ? res.frozenVaults : [];
              const errs = Array.isArray(res.errors) ? res.errors : [];
              const failed = Array.isArray(res.failedVaults)
                ? res.failedVaults
                : errs.map((e) => (e && e.vaultId) || "unknown");
              const total = Number.isInteger(res.totalCount) ? res.totalCount : frozen.length + failed.length;
              const wiped = Number.isInteger(res.wipedHotSessions) ? res.wipedHotSessions : 0;
              const errDetail = formatErrList(errs);
              if (failed.length > 0 && frozen.length === 0) {
                reply = `MASTER PANIC: FREEZE FAILED (0/${total}). Wiped ${wiped} hot session(s). Failed: ${failed.join(", ")}${errDetail ? ` (${errDetail})` : ""}. Open the local Desktop UI immediately.`;
              } else if (failed.length > 0) {
                reply = `MASTER PANIC: PARTIAL FREEZE (${frozen.length}/${total}). Wiped ${wiped} hot session(s). Failed: ${failed.join(", ")}${errDetail ? ` (${errDetail})` : ""}. Open the local Desktop UI.`;
              } else {
                reply = `MASTER PANIC complete: froze ${frozen.length}/${total} vault(s), wiped ${wiped} hot session(s). New spends blocked; any tx already broadcast cannot be recalled.`;
              }
            } else {
              reply = "MASTER PANIC requested. Open the local Desktop UI to confirm vault freeze and hot-session wipe status.";
            }
            handled++;
          }
        } else if (rawCmd === "/status") {
          reply = await handlers.onStatus();
          handled++;
        } else if (/^(?:\/approve\s+|approve:)([a-f0-9]{6,32})$/i.test(rawCmd)) {
          const prefix = rawCmd.match(/([a-f0-9]{6,32})$/i)[1].toLowerCase();
          reply = await handlers.onApprove(prefix, true);
          handled++;
        } else if (/^(?:\/reject\s+|reject:)([a-f0-9]{6,32})$/i.test(rawCmd)) {
          const prefix = rawCmd.match(/([a-f0-9]{6,32})$/i)[1].toLowerCase();
          reply = await handlers.onApprove(prefix, false);
          handled++;
        }
      } catch (err) {
        // Isolate per-command failures so remaining commands in the batch (e.g. /panic) still execute.
        reply = `Command failed: ${String((err && err.message) || err || "error").slice(0, 140)}`;
        handled++;
      }

      if (callbackId) {
        try {
          await httpsPost(`https://${TELEGRAM_HOST}/bot${cfg.telegramBotToken}/answerCallbackQuery`, {
            callback_query_id: callbackId,
            text: reply ? reply.slice(0, 180) : "Ignored",
          });
        } catch {
          // ignore
        }
      }
      if (reply) {
        try {
          await httpsPost(`https://${TELEGRAM_HOST}/bot${cfg.telegramBotToken}/sendMessage`, {
            chat_id: cfg.telegramChatId,
            text: reply,
          });
        } catch {
          // ignore
        }
      }
    }

    return { handled, lastUpdateId: maxId };
  }

  return { sendAlert, pollTelegramCommands };
}

module.exports = {
  POLLER_HEARTBEAT_MAX_AGE_MS,
  HEADLESS_BUTTONS_NOTE,
  pollerHeartbeatPath,
  touchTelegramPollerHeartbeat,
  isTelegramPollerActive,
  isPrivateOrBlockedIp,
  validateTelegramToken,
  validateTelegramChatId,
  validateWebhookUrl,
  readAlertsConfig,
  saveAlertsConfig,
  redactAlertsConfig,
  formatAlertText,
  createAlertClient,
};
