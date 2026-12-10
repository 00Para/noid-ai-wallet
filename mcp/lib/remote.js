"use strict";
/**
 * Remote Parano1d dual-RPC URL validator & mainnet checkpoint constants.
 * Mirrors noid-swap's ui/app/lib/noidremote.js and desktop/lib/nodecheck.js.
 */

const MAX_URL = 2048;
const NOID_BEHIND_S = 600;
const NOID_SKEW_MAX = 2;
const CHECKPOINT = Object.freeze({
  height: 279370,
  hash: "a7768d60f66e1d62cab08351a0ec38b7bf6df5554129e59574d566b727a7c654",
  timestampSec: 1793764010,
});
const MIN_PERIOD_BLOCKS = 18;
const MAX_PERIOD_BLOCKS = 259_200; // ~90 days
const MAX_RECOVERY_SPAN_BLOCKS = 3650 * 2880; // ~10 years
const MIN_BUNKER_LOCK_BLOCKS = 20;
const MAX_BUNKER_LOCK_BLOCKS = 3650 * 2880; // ~10 years

/**
 * M-1: Upper bound on plausible Parano1d mainnet tip height derived from the pinned v2.1
 * checkpoint timestamp (+15% block-rate headroom + 50,000-block margin) so a lying or
 * intercepted RPC returning e.g. 9e15 can never permanently trap deposits.
 */
function maxPlausibleTipHeight(nowSec = Math.floor(Date.now() / 1000)) {
  const elapsed = Math.max(0, Math.floor(nowSec) - CHECKPOINT.timestampSec);
  return CHECKPOINT.height + Math.ceil((elapsed / 30) * 1.15) + 50_000;
}

const PRIVATE_SUFFIX =
  /\.(?:localhost|local|localdomain|internal|intranet|lan|home|home\.arpa|corp|private)$/;

function hostKey(url) {
  if (typeof url !== "string") return null;
  try {
    const h = new URL(url).hostname.toLowerCase().replace(/\.$/, "");
    return h || null;
  } catch {
    return null;
  }
}

function publicHostProblem(h) {
  if (h === null) return "not a valid address";
  if (h.includes(":") || h.startsWith("[")) return "a host name, not an IP address";
  if (/^[0-9.]+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return "a host name, not an IP address";
  if (h === "localhost" || PRIVATE_SUFFIX.test(h)) {
    return "a public host name, not a machine-local or LAN address";
  }
  if (
    !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
      h
    )
  ) {
    return "not a plain public host name";
  }
  // Reject mixed-radix IPv4 SSRF (e.g. 127.0.0.0x1 or 169.254.169.0xfe) by requiring
  // an alphabetic or valid punycode TLD.
  const tld = h.split(".").pop() || "";
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) {
    return "host name must end with a valid public DNS TLD";
  }
  return null;
}

function remoteUrlProblem(s) {
  if (typeof s !== "string") return "text expected";
  if (s.length === 0 || s.length > MAX_URL) return `1 to ${MAX_URL} characters`;
  if (/[\x00-\x20\x7f-\uffff\\"]/.test(s)) {
    return "no whitespace, control, quote, non-ASCII or backslash characters";
  }
  if (/^http:/i.test(s)) {
    return "must use https:// — public Parano1d nodes are never reached over plain http://";
  }
  const m = /^https:\/\/([^/?#]*)([^#]*)$/i.exec(s);
  if (!m) return "an https:// address";
  const authority = m[1];
  if (authority.includes("@")) return "no userinfo part allowed";
  const a = /^([^:]*)(?::(\d{1,5}))?$/.exec(authority);
  if (!a) return "not a plain host name";
  if (a[2] !== undefined && (Number(a[2]) < 1 || Number(a[2]) > 65535)) return "port out of range";
  const host = hostKey(s);
  if (host === null || host !== a[1].toLowerCase().replace(/\.$/, "")) {
    return "not a plain host name";
  }
  return publicHostProblem(host);
}

function isLoopbackHttpUrl(s) {
  if (typeof s !== "string" || !/^http:\/\//i.test(s)) return false;
  const h = hostKey(s);
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function pairProblem(first, second) {
  if (!first) return { key: "first", why: "remote mode requires two public https:// nodes" };
  if (!second) return { key: "second", why: "remote mode requires two public https:// nodes, never one" };
  const w1 = remoteUrlProblem(first);
  if (w1) return { key: "first", why: w1 };
  const w2 = remoteUrlProblem(second);
  if (w2) return { key: "second", why: w2 };
  if (hostKey(first) === hostKey(second)) {
    return { key: "second", why: "must be a second independent host name" };
  }
  return null;
}

function validateRpcEndpoints(urls) {
  if (!Array.isArray(urls) || urls.length === 0) {
    return "At least one Parano1d RPC endpoint is required (1 local loopback http:// OR 2 public https:// nodes).";
  }
  if (urls.length === 1) {
    if (!isLoopbackHttpUrl(urls[0])) {
      return "Single-node mode is restricted to local loopback (http://127.0.0.1:... or http://localhost:...). For remote nodes, provide 2 independent https:// endpoints.";
    }
    return null;
  }
  if (urls.length === 2) {
    const p = pairProblem(urls[0], urls[1]);
    return p ? `${p.key}: ${p.why}` : null;
  }
  return "Provide either 1 local loopback node or exactly 2 remote https:// nodes.";
}

module.exports = {
  MAX_URL,
  NOID_BEHIND_S,
  NOID_SKEW_MAX,
  CHECKPOINT,
  MIN_PERIOD_BLOCKS,
  MAX_PERIOD_BLOCKS,
  MAX_RECOVERY_SPAN_BLOCKS,
  MIN_BUNKER_LOCK_BLOCKS,
  MAX_BUNKER_LOCK_BLOCKS,
  maxPlausibleTipHeight,
  hostKey,
  remoteUrlProblem,
  isLoopbackHttpUrl,
  pairProblem,
  validateRpcEndpoints,
};
