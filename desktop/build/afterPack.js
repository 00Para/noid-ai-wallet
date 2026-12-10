"use strict";
/**
 * electron-builder afterPack hook (M-4):
 * 1. Flips Electron V1 security fuses before signing / DMG creation.
 * 2. On macOS when `identity: null` (public open-source build without personal certs),
 *    signs bottom-up with ad-hoc `--options runtime` (Hardened Runtime):
 *    - `Contents/Resources/bin/noid-vault-cli` signed explicitly WITHOUT JIT entitlements.
 *    - Frameworks, nested dylibs/helpers, helper `.app` bundles, and the outer `.app`
 *      signed bottom-up (no `--deep`) with strict `entitlements.mac.plist`.
 */

const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const { flipFuses, FuseVersion, FuseV1Options } = require("@electron/fuses");

function codesignAdHoc(targetPath, entitlementsPath = null) {
  const args = ["--force", "--options", "runtime", "--sign", "-"];
  if (entitlementsPath) {
    args.push("--entitlements", entitlementsPath);
  }
  args.push(targetPath);
  execFileSync("codesign", args, { stdio: "inherit" });
}

function collectInnerSignTargets(dir, out) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (entry.name.endsWith(".framework")) {
        collectInnerSignTargets(full, out);
        out.frameworks.push(full);
      } else if (entry.name.endsWith(".app")) {
        out.helperApps.push(full);
      } else {
        collectInnerSignTargets(full, out);
      }
    } else if (entry.isFile()) {
      const mode = fs.statSync(full).mode;
      const isDylib = entry.name.endsWith(".dylib") || entry.name.endsWith(".so");
      const inHelpers = full.includes(`${path.sep}Helpers${path.sep}`) || entry.name === "ShipIt";
      if (isDylib || (inHelpers && (mode & 0o111) !== 0)) {
        out.binaries.push(full);
      }
    }
  }
}

module.exports = async function afterPack(context) {
  if (context.electronPlatformName !== "darwin") {
    return;
  }

  const appPath = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.app`);
  await flipFuses(appPath, {
    version: FuseVersion.V1,
    resetAdHocDarwinSignature: false,
    [FuseV1Options.RunAsNode]: false,
    [FuseV1Options.EnableCookieEncryption]: true,
    [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
    [FuseV1Options.EnableNodeCliInspectArguments]: false,
    [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
    [FuseV1Options.OnlyLoadAppFromAsar]: true,
    [FuseV1Options.GrantFileProtocolExtraPrivileges]: false,
  });

  const macOpts = context.packager.platformSpecificBuildOptions || {};
  const hasExternalCert = Boolean(process.env.CSC_LINK || process.env.CSC_NAME);
  if (macOpts.identity === null && !hasExternalCert) {
    const entitlementsPath = path.resolve(__dirname, "entitlements.mac.adhoc.plist");
    const frameworksDir = path.join(appPath, "Contents", "Frameworks");
    const cliPath = path.join(appPath, "Contents", "Resources", "bin", "noid-vault-cli");

    const targets = { binaries: [], frameworks: [], helperApps: [] };
    collectInnerSignTargets(frameworksDir, targets);

    // 1. Nested dylibs & helper executables (runtime only, no JIT entitlements)
    for (const bin of targets.binaries) {
      codesignAdHoc(bin, null);
    }
    // 2. Bundled Rust CLI binary explicitly signed with hardened runtime & ZERO JIT entitlements
    if (fs.existsSync(cliPath)) {
      codesignAdHoc(cliPath, null);
    }
    // 3. Frameworks
    for (const fw of targets.frameworks) {
      codesignAdHoc(fw, null);
    }
    // 4. Electron Helper .app bundles (with strict entitlements.mac.plist)
    for (const helper of targets.helperApps) {
      codesignAdHoc(helper, entitlementsPath);
    }
    // 5. Outer .app bundle (no --deep so inner signatures remain intact)
    codesignAdHoc(appPath, entitlementsPath);
  }
};
