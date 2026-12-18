"use strict";
/**
 * Minimal allowlisted child-process environment for spawning `noid-vault-cli`.
 *
 * Security invariant: strips all LLM API keys, cloud credentials, tokens, and `NODE_OPTIONS`
 * while preserving the minimum OS variables required by `noid-vault-cli` (and `System32\curl.exe`
 * + WinSock/Schannel on Windows).
 */

const WIN32_SAFE_KEYS = Object.freeze([
  "PATH",
  "SYSTEMROOT",
  "WINDIR",
  "SYSTEMDRIVE",
  "TEMP",
  "TMP",
  "USERPROFILE",
  "PATHEXT",
  "COMSPEC",
]);

function buildMinimalCliEnv(sourceEnv = process.env, platform = process.platform) {
  const env = sourceEnv && typeof sourceEnv === "object" ? sourceEnv : {};
  if (platform === "win32") {
    const out = {};
    const upperToActual = new Map();
    for (const k of Object.keys(env)) {
      const up = k.toUpperCase();
      if (!upperToActual.has(up)) {
        upperToActual.set(up, k);
      }
    }
    for (const safeKey of WIN32_SAFE_KEYS) {
      const actualKey = upperToActual.get(safeKey);
      if (actualKey && typeof env[actualKey] === "string" && env[actualKey].length > 0) {
        // Canonical casing expected by Windows / Node / Rust std
        const canonical =
          safeKey === "SYSTEMROOT"
            ? "SystemRoot"
            : safeKey === "SYSTEMDRIVE"
            ? "SystemDrive"
            : safeKey === "COMSPEC"
            ? "ComSpec"
            : safeKey;
        out[canonical] = env[actualKey];
      }
    }
    if (!out.PATH) {
      out.PATH = "C:\\Windows\\System32;C:\\Windows";
    }
    return out;
  }

  return {
    PATH: env.PATH || "/usr/local/bin:/usr/bin:/bin",
    HOME: env.HOME || "",
    TMPDIR: env.TMPDIR || "/tmp",
  };
}

module.exports = { buildMinimalCliEnv, WIN32_SAFE_KEYS };
