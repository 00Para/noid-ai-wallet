"use strict";
/**
 * File-backed 0600 Human Approval Queue bridging the MCP Host Policy Daemon and the Electron Control UI.
 *
 * Security invariants:
 * - Zero secrets ever enter approval tickets.
 * - Opens files with O_NOFOLLOW + fstatSync (regular file, nlink === 1, 0600, owner UID) to eliminate TOCTOU.
 * - fsyncSync before atomic rename.
 * - Caps concurrent pending tickets per vault (anti-flood DoS) and cleans up expired tickets automatically.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const winacl = require("./winacl");

const DEFAULT_TTL_MS = 120_000;
const POLL_INTERVAL_MS = 350;
const MAX_PENDING_PER_VAULT = 5;
const MAX_TICKET_BYTES = 65_536;

function ensureDir0700(dir) {
  if (process.platform === "win32") {
    winacl.makeOwnerOnlyDir(dir);
    return;
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new Error("refusing symlink or non-directory approval dir");
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error("approval dir owner uid mismatch");
  }
  if ((st.mode & 0o077) !== 0) {
    fs.chmodSync(dir, 0o700);
    st = fs.lstatSync(dir);
  }
  if (
    !st.isDirectory() ||
    st.isSymbolicLink() ||
    (typeof process.getuid === "function" && st.uid !== process.getuid()) ||
    (st.mode & 0o077) !== 0
  ) {
    throw new Error("approval dir failed ownership or 0700 mode check");
  }
}

function writeAtomic0600(filePath, obj) {
  ensureDir0700(path.dirname(filePath));
  const tmp = `${filePath}.tmp-${crypto.randomBytes(8).toString("hex")}`;
  const data = Buffer.from(JSON.stringify(obj, null, 2), "utf8");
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
}

function readJson0600(filePath) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > MAX_TICKET_BYTES) {
      throw new Error("invalid ticket file type or size");
    }
    if (process.platform !== "win32") {
      if (st.nlink > 1) throw new Error("hardlinked ticket file refused");
      if ((st.mode & 0o077) !== 0) throw new Error("ticket file mode is too permissive");
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
        throw new Error("ticket file owner uid mismatch");
      }
    }
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    return JSON.parse(buf.slice(0, off).toString("utf8"));
  } finally {
    fs.closeSync(fd);
  }
}

function ticketPath(approvalDir, id) {
  if (!/^[a-f0-9]{32}$/.test(id)) {
    throw new Error("invalid approval ticket id");
  }
  return path.join(approvalDir, `${id}.json`);
}

function pruneExpiredTickets(approvalDir, nowMs = Date.now()) {
  if (!approvalDir || !fs.existsSync(approvalDir)) return;
  for (const name of fs.readdirSync(approvalDir)) {
    if (!/^[a-f0-9]{32}\.json$/.test(name)) continue;
    const fp = path.join(approvalDir, name);
    try {
      const t = readJson0600(fp);
      if (!t || t.expires_at_ms <= nowMs || t.status !== "pending") {
        // Keep decided tickets briefly for polling (5s) then remove; delete expired immediately.
        if (!t || t.expires_at_ms <= nowMs || (t.decided_at_ms && nowMs - t.decided_at_ms > 5_000)) {
          fs.unlinkSync(fp);
        }
      }
    } catch {
      try {
        fs.unlinkSync(fp);
      } catch {
        // ignore
      }
    }
  }
}

function listPendingTickets(approvalDir, nowMs = Date.now()) {
  if (!approvalDir || !fs.existsSync(approvalDir)) return [];
  pruneExpiredTickets(approvalDir, nowMs);
  const entries = fs.readdirSync(approvalDir);
  const out = [];
  for (const name of entries) {
    if (!/^[a-f0-9]{32}\.json$/.test(name)) continue;
    const fp = path.join(approvalDir, name);
    try {
      const t = readJson0600(fp);
      if (t && t.v === 1 && t.status === "pending" && t.expires_at_ms > nowMs) {
        out.push(t);
      }
    } catch {
      // ignore invalid
    }
  }
  out.sort((a, b) => a.created_at_ms - b.created_at_ms);
  return out;
}

function createApprovalTicket(
  approvalDir,
  {
    vault_id,
    to,
    amount_micronoid,
    amount_noid,
    memo,
    threshold_micronoid,
    contract_type = null,
    counterparty = null,
    lock_blocks = null,
    ttlMs = DEFAULT_TTL_MS,
  }
) {
  ensureDir0700(approvalDir);
  const existing = listPendingTickets(approvalDir).filter((t) => t.vault_id === String(vault_id));
  if (existing.length >= MAX_PENDING_PER_VAULT) {
    throw new Error(
      `Too many pending human approval requests for vault ${vault_id} (max ${MAX_PENDING_PER_VAULT}); approve or reject existing requests first.`
    );
  }
  const id = crypto.randomBytes(16).toString("hex");
  const now = Date.now();
  const ticket = {
    v: 1,
    id,
    vault_id: String(vault_id),
    to: String(to),
    amount_micronoid: String(amount_micronoid),
    amount_noid: String(amount_noid),
    memo: String(memo || ""),
    threshold_micronoid: String(threshold_micronoid),
    ...(contract_type ? { contract_type: String(contract_type) } : {}),
    ...(counterparty ? { counterparty: String(counterparty) } : {}),
    ...(lock_blocks != null ? { lock_blocks: Number(lock_blocks) } : {}),
    status: "pending",
    created_at_ms: now,
    expires_at_ms: now + Math.max(5_000, Math.min(ttlMs, 600_000)),
    decided_at_ms: null,
  };
  writeAtomic0600(ticketPath(approvalDir, id), ticket);
  return ticket;
}

function decideApprovalTicket(approvalDir, id, approve) {
  const fp = ticketPath(approvalDir, id);
  const t = readJson0600(fp);
  if (t.status !== "pending") {
    throw new Error(`ticket already ${t.status}`);
  }
  if (Date.now() > t.expires_at_ms) {
    try {
      fs.unlinkSync(fp);
    } catch {
      // ignore
    }
    throw new Error("approval ticket expired");
  }
  t.status = approve ? "approved" : "rejected";
  t.decided_at_ms = Date.now();
  writeAtomic0600(fp, t);
  return t;
}

async function waitForHumanDecision(approvalDir, ticket, { pollMs = POLL_INTERVAL_MS } = {}) {
  const fp = ticketPath(approvalDir, ticket.id);
  while (Date.now() < ticket.expires_at_ms) {
    try {
      const cur = readJson0600(fp);
      if (
        cur.id === ticket.id &&
        cur.vault_id === ticket.vault_id &&
        cur.to === ticket.to &&
        cur.amount_micronoid === ticket.amount_micronoid &&
        cur.memo === ticket.memo
      ) {
        if (cur.status === "approved") {
          try {
            fs.unlinkSync(fp);
          } catch {
            // ignore
          }
          return { approved: true, status: "approved" };
        }
        if (cur.status === "rejected") {
          try {
            fs.unlinkSync(fp);
          } catch {
            // ignore
          }
          return { approved: false, status: "rejected" };
        }
      }
    } catch {
      // retry until expiry
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  try {
    fs.unlinkSync(fp);
  } catch {
    // ignore cleanup error
  }
  return { approved: false, status: "expired" };
}

module.exports = {
  DEFAULT_TTL_MS,
  MAX_PENDING_PER_VAULT,
  createApprovalTicket,
  listPendingTickets,
  decideApprovalTicket,
  waitForHumanDecision,
};
