"use strict";
/**
 * Parano1d Native x402 Machine-Readable Invoice Protocol (`no1dpay:`).
 *
 * Enables any HTTP 402 API, MCP tool, or peer AI agent to emit a standard, strictly validated
 * payment request URI or JSON invoice:
 *   no1dpay:<parano1d_addr>?amount=<noid>[&memo=<text>][&escrow_blocks=<20..259200>]
 *   no1dpay:<parano1d_addr>?amount=<noid>&sub_period=<18..259200>&sub_cycles=<1..52>[&memo=<text>]
 *
 * Security invariants:
 * - Restricts Bech32m HRP strictly to Parano1d addresses (`o1`, `noid1`, `t1`, `tnoid1`).
 * - Rejects malformed percent-encoding, empty `&` segments, whitespace smuggling, unknown keys,
 *   duplicate keys, conflicting aliases, inherited prototype keys, and non-primitive fields.
 */

const { parseNoidToMicro, formatMicroToNoid } = require("./amount");

const MAX_INVOICE_LEN = 1024;
const ALLOWED_URI_PARAMS = new Set(["amount", "memo", "escrow_blocks", "sub_period", "sub_cycles"]);
const ALLOWED_OBJ_KEYS = new Set([
  "to",
  "payee",
  "provider",
  "amount",
  "amount_noid",
  "memo",
  "label",
  "escrow_blocks",
  "sub_period",
  "sub_cycles",
]);

function validateInvoiceAddress(raw) {
  if (typeof raw !== "string") {
    throw new Error("Invoice destination address must be a string");
  }
  if (raw.length > 140 || raw !== raw.trim()) {
    throw new Error("Invalid Parano1d destination address in no1dpay invoice");
  }
  if (!/^(?:o1|noid1|t1|tnoid1)[ac-hj-np-z02-9]{20,120}$/.test(raw)) {
    throw new Error("Invalid Parano1d destination address in no1dpay invoice");
  }
  return raw;
}

const FORBIDDEN_UNICODE_FORMAT_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u2028\u2029]|\p{Cf}/u;

function validateInvoiceMemo(raw) {
  if (raw === undefined || raw === null || raw === "") return "";
  if (typeof raw !== "string") {
    throw new Error("Invoice memo must be a plain string");
  }
  if (Buffer.byteLength(raw, "utf8") > 128) {
    throw new Error("Invoice memo exceeds 128 bytes");
  }
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error("Invoice memo contains forbidden control characters");
    }
  }
  if (FORBIDDEN_UNICODE_FORMAT_RE.test(raw)) {
    throw new Error("Invoice memo contains forbidden invisible, bidirectional, or line-separator characters");
  }
  return raw;
}

function parseIntInRange(raw, name, min, max) {
  if (typeof raw !== "string" && typeof raw !== "number") {
    throw new Error(`Invalid integer for ${name}`);
  }
  const s = String(raw);
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid integer for ${name}`);
  }
  const n = Number(s);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return n;
}

function safeDecode(part, label) {
  try {
    return decodeURIComponent(part);
  } catch {
    throw new Error(`Malformed percent-encoding in no1dpay ${label}`);
  }
}

/**
 * Parse either a `no1dpay:` URI string OR a structured invoice object into a normalized execution plan.
 */
function parseNo1dPayInvoice(input) {
  let to;
  let amountRaw;
  let memoRaw = "";
  let escrowBlocksRaw = null;
  let subPeriodRaw = null;
  let subCyclesRaw = null;

  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed || Buffer.byteLength(trimmed, "utf8") > MAX_INVOICE_LEN) {
      throw new Error("no1dpay invoice URI empty or exceeds 1024 bytes");
    }
    if (!trimmed.startsWith("no1dpay:")) {
      throw new Error("Invoice URI must start with 'no1dpay:'");
    }
    const rest = trimmed.slice("no1dpay:".length);
    if (rest.startsWith("//") || rest.includes("@") || rest.includes("#")) {
      throw new Error("Malformed no1dpay URI (authority/userinfo/fragment forbidden)");
    }
    const qIdx = rest.indexOf("?");
    if (qIdx === -1) {
      throw new Error("no1dpay URI missing required query parameters (?amount=...)");
    }
    to = validateInvoiceAddress(rest.slice(0, qIdx));
    const queryStr = rest.slice(qIdx + 1);
    if (!queryStr) {
      throw new Error("no1dpay URI query string is empty");
    }
    const seen = new Set();
    for (const part of queryStr.split("&")) {
      if (!part) {
        throw new Error("Empty query segment in no1dpay URI");
      }
      const eq = part.indexOf("=");
      if (eq === -1) throw new Error("Malformed query parameter in no1dpay URI");
      const k = safeDecode(part.slice(0, eq), "parameter key");
      const v = safeDecode(part.slice(eq + 1).replace(/\+/g, " "), `parameter '${k}'`);
      if (!ALLOWED_URI_PARAMS.has(k)) {
        throw new Error(`Unsupported no1dpay parameter: ${k}`);
      }
      if (seen.has(k)) {
        throw new Error(`Duplicate no1dpay parameter: ${k}`);
      }
      seen.add(k);
      if (k === "amount") amountRaw = v;
      else if (k === "memo") memoRaw = v;
      else if (k === "escrow_blocks") escrowBlocksRaw = v;
      else if (k === "sub_period") subPeriodRaw = v;
      else if (k === "sub_cycles") subCyclesRaw = v;
    }
  } else if (input && typeof input === "object" && !Array.isArray(input)) {
    const ownKeys = Object.keys(input);
    if (ownKeys.length === 0 || ownKeys.length > 10) {
      throw new Error("Invalid invoice object shape");
    }
    for (const k of ownKeys) {
      if (!ALLOWED_OBJ_KEYS.has(k)) {
        throw new Error(`Unsupported invoice field: ${k}`);
      }
    }
    const has = (k) => Object.prototype.hasOwnProperty.call(input, k) && input[k] !== undefined && input[k] !== null;
    const destKeys = ["to", "payee", "provider"].filter(has);
    if (destKeys.length !== 1) {
      throw new Error("Invoice object must specify exactly one of 'to', 'payee', or 'provider'");
    }
    const amtKeys = ["amount", "amount_noid"].filter(has);
    if (amtKeys.length !== 1) {
      throw new Error("Invoice object must specify exactly one of 'amount' or 'amount_noid'");
    }
    const memoKeys = ["memo", "label"].filter(has);
    if (memoKeys.length > 1) {
      throw new Error("Invoice object cannot specify both 'memo' and 'label'");
    }
    to = validateInvoiceAddress(input[destKeys[0]]);
    amountRaw = input[amtKeys[0]];
    if (typeof amountRaw !== "string" && typeof amountRaw !== "number") {
      throw new Error("Invoice amount must be a string or number");
    }
    memoRaw = memoKeys.length === 1 ? input[memoKeys[0]] : "";
    if (has("escrow_blocks")) escrowBlocksRaw = input.escrow_blocks;
    if (has("sub_period")) subPeriodRaw = input.sub_period;
    if (has("sub_cycles")) subCyclesRaw = input.sub_cycles;
  } else {
    throw new Error("Invoice must be a no1dpay: URI string or structured invoice object");
  }

  if (amountRaw === undefined || amountRaw === null || String(amountRaw).trim() === "") {
    throw new Error("Invoice missing required 'amount'");
  }
  const amountMicro = parseNoidToMicro(amountRaw);
  const amountNoid = formatMicroToNoid(amountMicro);
  const memo = validateInvoiceMemo(memoRaw);

  const hasEscrow = escrowBlocksRaw !== null;
  const hasSub = subPeriodRaw !== null || subCyclesRaw !== null;
  if (hasEscrow && hasSub) {
    throw new Error("Invoice cannot specify both escrow_blocks and subscription parameters");
  }

  if (hasEscrow) {
    const escrowBlocks = parseIntInRange(escrowBlocksRaw, "escrow_blocks", 20, 259_200);
    return {
      mode: "escrow",
      to,
      amount_noid: amountNoid,
      amount_micronoid: amountMicro,
      total_micronoid: amountMicro,
      memo,
      escrow_blocks: escrowBlocks,
    };
  }

  if (hasSub) {
    if (subPeriodRaw === null || subCyclesRaw === null) {
      throw new Error("Subscription invoice requires both sub_period and sub_cycles");
    }
    const periodBlocks = parseIntInRange(subPeriodRaw, "sub_period", 18, 259_200);
    const periods = parseIntInRange(subCyclesRaw, "sub_cycles", 1, 52);
    const totalMicro = BigInt(amountMicro) * BigInt(periods) + BigInt(periods + 1) * 26_500n;
    return {
      mode: "subscribe",
      to,
      amount_noid: amountNoid,
      amount_micronoid: amountMicro,
      total_micronoid: totalMicro.toString(),
      memo: memo || "AI Subscription",
      period_blocks: periodBlocks,
      periods,
    };
  }

  return {
    mode: "pay",
    to,
    amount_noid: amountNoid,
    amount_micronoid: amountMicro,
    total_micronoid: amountMicro,
    memo,
  };
}

function buildNo1dPayInvoice({ to, amount_noid, memo, escrow_blocks, sub_period, sub_cycles }) {
  const cleanTo = validateInvoiceAddress(to);
  const amountNoid = formatMicroToNoid(parseNoidToMicro(amount_noid));
  const params = [`amount=${encodeURIComponent(amountNoid)}`];
  if (memo) params.push(`memo=${encodeURIComponent(validateInvoiceMemo(memo))}`);
  if (escrow_blocks != null) {
    params.push(`escrow_blocks=${parseIntInRange(escrow_blocks, "escrow_blocks", 20, 259_200)}`);
  }
  if (sub_period != null) {
    params.push(`sub_period=${parseIntInRange(sub_period, "sub_period", 18, 259_200)}`);
  }
  if (sub_cycles != null) {
    params.push(`sub_cycles=${parseIntInRange(sub_cycles, "sub_cycles", 1, 52)}`);
  }
  const uri = `no1dpay:${cleanTo}?${params.join("&")}`;
  parseNo1dPayInvoice(uri);
  return uri;
}

module.exports = {
  parseNo1dPayInvoice,
  buildNo1dPayInvoice,
};
