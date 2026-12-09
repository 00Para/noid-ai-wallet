"use strict";
/**
 * Exact decimal NOID <-> integer μNOID (1 NOID = 1,000,000 μNOID) parser and formatter.
 * Never uses floating-point multiplication to avoid precision drift or rounding exploits.
 */

const MICRONOID_PER_NOID = 1_000_000n;
const MAX_U64 = 18446744073709551615n;
const MAX_SAFE_JS_NOID_NUMBER = 9_000_000_000;

function parseNoidToMicroInternal(input, allowZero) {
  let raw;
  if (typeof input === "number") {
    if (!Number.isFinite(input) || (allowZero ? input < 0 : input <= 0)) {
      throw new Error(allowZero ? "amount_noid must be a non-negative finite number" : "amount_noid must be a positive finite number");
    }
    if (input > MAX_SAFE_JS_NOID_NUMBER) {
      throw new Error("Large NOID amounts (> 9,000,000,000) must be passed as a decimal string to preserve exact μNOID precision");
    }
    raw = String(input);
    if (/[eE]/.test(raw)) {
      throw new Error("amount_noid must be a plain decimal (no scientific notation)");
    }
  } else if (typeof input === "string") {
    raw = input.trim();
  } else {
    throw new Error("amount_noid must be a decimal string or number");
  }

  if (!/^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,6})?$/.test(raw)) {
    throw new Error(
      "amount_noid must be a plain decimal with up to 6 decimal places (e.g. '12.5' or '0.25')"
    );
  }

  const [wholeStr, fracStr = ""] = raw.split(".");
  const paddedFrac = fracStr.padEnd(6, "0");
  const micro = BigInt(wholeStr) * MICRONOID_PER_NOID + BigInt(paddedFrac);

  if (!allowZero && micro <= 0n) {
    throw new Error("amount_noid must be greater than zero");
  }
  if (micro > MAX_U64) {
    throw new Error("amount_noid exceeds maximum u64 μNOID value");
  }
  return micro.toString();
}

function parseNoidToMicro(input) {
  return parseNoidToMicroInternal(input, false);
}

function parseNoidToMicroAllowZero(input) {
  return parseNoidToMicroInternal(input, true);
}

/**
 * Format an integer μNOID value (number, bigint, or decimal string) into a clean NOID string.
 */
function formatMicroToNoid(microInput) {
  const micro = BigInt(microInput);
  if (micro < 0n) throw new Error("negative μNOID not supported");
  const whole = micro / MICRONOID_PER_NOID;
  const frac = (micro % MICRONOID_PER_NOID).toString().padStart(6, "0").replace(/0+$/, "");
  return frac.length > 0 ? `${whole}.${frac}` : `${whole}`;
}

/**
 * Format an approximate human-readable duration from a block count using `blockTimeSec`.
 */
function formatApproxBlocksTime(blocks, blockTimeSec) {
  const b = Number(blocks);
  if (!Number.isFinite(b) || b <= 0) return "now";
  const secs = Math.round(b * blockTimeSec);
  if (secs < 60) return `~${secs}s`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `~${mins} min`;
  const hours = mins / 60;
  if (hours < 48) return `~${hours.toFixed(1).replace(/\.0$/, "")} hr`;
  const days = hours / 24;
  return `~${days.toFixed(1).replace(/\.0$/, "")} days`;
}

module.exports = {
  MICRONOID_PER_NOID,
  parseNoidToMicro,
  parseNoidToMicroAllowZero,
  formatMicroToNoid,
  formatApproxBlocksTime,
};
