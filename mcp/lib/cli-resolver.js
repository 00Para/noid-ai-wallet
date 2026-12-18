"use strict";
/**
 * Fail-closed binary resolver for `noid-vault-cli`.
 *
 * Resolution order (zero network downloads, zero postinstall scripts, zero PATH fallback):
 *  1. Explicit `cliPath` override (when set and !== "auto"): MUST exist as a regular non-symlink
 *     file or throws immediately (never falls back to auto-discovery or PATH).
 *  2. Platform npm `optionalDependencies` package (`@00para/noid-vault-cli-<platform>-<arch>`)
 *  3. Local package / Electron / monorepo bundle (`resourcesPath/bin`, `mcp/bin`; monorepo
 *     `../../target/release` and `../../bin` ONLY when NOT running inside `node_modules`).
 *     `target/debug` and `PATH` are never searched.
 */

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PLATFORM_PACKAGES = Object.freeze({
  "darwin-arm64": "@00para/noid-vault-cli-darwin-arm64",
  "darwin-x64": "@00para/noid-vault-cli-darwin-x64",
  "linux-x64": "@00para/noid-vault-cli-linux-x64",
  "win32-x64": "@00para/noid-vault-cli-win32-x64",
});

const SHA256_RE = /^[0-9a-f]{64}$/i;

function binaryNameFor(platform = process.platform) {
  return platform === "win32" ? "noid-vault-cli.exe" : "noid-vault-cli";
}

function currentPlatformPackage(platform = process.platform, arch = process.arch) {
  return PLATFORM_PACKAGES[`${platform}-${arch}`] || null;
}

function isUsableBinary(fp) {
  try {
    const st = fs.lstatSync(fp);
    return !st.isSymbolicLink() && st.isFile();
  } catch {
    return false;
  }
}

function isInsideNodeModules(dir) {
  return String(dir || "")
    .split(/[\\/]+/)
    .includes("node_modules");
}

function sha256File(fp) {
  if (!isUsableBinary(fp)) {
    throw new Error(`Refusing non-regular or symlinked binary: ${fp}`);
  }
  return crypto.createHash("sha256").update(fs.readFileSync(fp)).digest("hex");
}

function verifyBinarySha256(fp, expectedSha256) {
  if (typeof expectedSha256 !== "string" || !SHA256_RE.test(expectedSha256)) {
    throw new Error("Invalid expected binary SHA-256 (must be 64 hex chars)");
  }
  const actual = sha256File(fp);
  const expectedBuf = Buffer.from(expectedSha256.toLowerCase(), "hex");
  const actualBuf = Buffer.from(actual.toLowerCase(), "hex");
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    throw new Error(`noid-vault-cli SHA-256 mismatch (expected ${expectedSha256.toLowerCase()}, got ${actual})`);
  }
  return actual;
}

function tryResolveOptionalPackage(pkgName, binName, resolveFn = require.resolve) {
  if (!pkgName) return null;
  try {
    const direct = resolveFn(`${pkgName}/bin/${binName}`);
    if (isUsableBinary(direct)) return direct;
  } catch {
    // fallback to package.json resolution
  }
  try {
    const pkgJson = resolveFn(`${pkgName}/package.json`);
    const candidate = path.join(path.dirname(pkgJson), "bin", binName);
    if (isUsableBinary(candidate)) return candidate;
  } catch {
    // optional dependency not installed for this platform
  }
  return null;
}

function resolveExpectedSha256(opts, expectedPackage, binName) {
  if (opts.expectedSha256) return opts.expectedSha256;
  const manifest = opts.checksumManifest;
  if (manifest && typeof manifest === "object") {
    if (expectedPackage && manifest[expectedPackage]) return manifest[expectedPackage];
    if (manifest[binName]) return manifest[binName];
  }
  return null;
}

function resolveVaultCliBinary(opts = {}) {
  const platform = opts.platform || process.platform;
  const arch = opts.arch || process.arch;
  const binName = binaryNameFor(platform);
  const expectedPackage = currentPlatformPackage(platform, arch);
  const expectedSha256 = resolveExpectedSha256(opts, expectedPackage, binName);
  const baseDir = opts.baseDir || __dirname;

  if (opts.cliPath !== undefined && opts.cliPath !== null && opts.cliPath !== "" && opts.cliPath !== "auto") {
    if (typeof opts.cliPath !== "string") {
      throw new Error("Pinned cliPath must be a string path or 'auto'");
    }
    const resolved = path.resolve(opts.cliPath);
    if (!isUsableBinary(resolved)) {
      throw new Error(`Pinned cliPath is missing, non-regular, or a symlink: ${resolved}`);
    }
    const sha256 = expectedSha256 ? verifyBinarySha256(resolved, expectedSha256) : null;
    return { found: true, path: resolved, source: "explicit", expectedPackage, ...(sha256 ? { sha256 } : {}) };
  }

  const pkgBin = tryResolveOptionalPackage(expectedPackage, binName, opts.resolveFn);
  if (pkgBin) {
    const sha256 = expectedSha256 ? verifyBinarySha256(pkgBin, expectedSha256) : null;
    return { found: true, path: pkgBin, source: "optional_dependency", expectedPackage, ...(sha256 ? { sha256 } : {}) };
  }

  const localCandidates = [path.resolve(baseDir, "..", "bin", binName)];
  if (!isInsideNodeModules(baseDir)) {
    localCandidates.push(
      path.resolve(baseDir, "..", "..", "target", "release", binName),
      path.resolve(baseDir, "..", "..", "bin", binName)
    );
  }
  if (process.resourcesPath) {
    localCandidates.unshift(path.join(process.resourcesPath, "bin", binName));
  }
  for (const c of localCandidates) {
    if (isUsableBinary(c)) {
      const sha256 = expectedSha256 ? verifyBinarySha256(c, expectedSha256) : null;
      return { found: true, path: c, source: "local_bundle", expectedPackage, ...(sha256 ? { sha256 } : {}) };
    }
  }

  const hint = expectedPackage
    ? `Expected prebuilt binary package '${expectedPackage}'. Install '@00para/noid-ai-wallet-mcp' without --omit=optional or pass an explicit --cli-path (PATH fallback is disabled).`
    : `No prebuilt '${binName}' package for ${platform}-${arch}. Build from source with 'cargo build --release --bin noid-vault-cli' and pass an explicit --cli-path.`;

  return {
    found: false,
    path: null,
    source: null,
    expectedPackage,
    hint,
  };
}

module.exports = {
  PLATFORM_PACKAGES,
  SHA256_RE,
  binaryNameFor,
  currentPlatformPackage,
  isUsableBinary,
  isInsideNodeModules,
  sha256File,
  verifyBinarySha256,
  resolveVaultCliBinary,
};
