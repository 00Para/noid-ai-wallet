#!/usr/bin/env node
"use strict";
/**
 * Builds deterministic, zero-script platform npm packages for `noid-vault-cli`
 * (`@00para/noid-vault-cli-<platform>-<arch>`) matching `mcp/package.json`'s `optionalDependencies`.
 *
 * Usage:
 *   node scripts/pack-cli-pkg.js --target darwin-arm64 --binary target/release/noid-vault-cli --out-dir dist-npm [--pack]
 */

const { execFileSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const TARGETS = Object.freeze({
  "darwin-arm64": {
    name: "@00para/noid-vault-cli-darwin-arm64",
    os: ["darwin"],
    cpu: ["arm64"],
    bin: "noid-vault-cli",
    label: "macOS Apple Silicon (arm64)",
  },
  "darwin-x64": {
    name: "@00para/noid-vault-cli-darwin-x64",
    os: ["darwin"],
    cpu: ["x64"],
    bin: "noid-vault-cli",
    label: "macOS Intel (x64)",
  },
  "linux-x64": {
    name: "@00para/noid-vault-cli-linux-x64",
    os: ["linux"],
    cpu: ["x64"],
    bin: "noid-vault-cli",
    label: "Linux x86_64 (x64)",
  },
  "win32-x64": {
    name: "@00para/noid-vault-cli-win32-x64",
    os: ["win32"],
    cpu: ["x64"],
    bin: "noid-vault-cli.exe",
    label: "Windows x86_64 (x64)",
  },
});

function packageSlug(pkgName) {
  return String(pkgName).replace(/^@/, "").replace("/", "-");
}

function tarballNameFor(pkgName, version) {
  return `${packageSlug(pkgName)}-${version}.tgz`;
}

function sha256File(fp) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(fp));
  return hash.digest("hex");
}

function parseArgs(argv) {
  const out = { pack: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--target") out.target = argv[++i];
    else if (a === "--binary") out.binary = argv[++i];
    else if (a === "--out-dir") out.outDir = argv[++i];
    else if (a === "--pack") out.pack = true;
    else if (a === "-h" || a === "--help") {
      process.stdout.write(
        "Usage: node scripts/pack-cli-pkg.js --target <darwin-arm64|darwin-x64|linux-x64|win32-x64> --binary <path> --out-dir <dir> [--pack]\n"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }
  if (!out.target || !Object.prototype.hasOwnProperty.call(TARGETS, out.target)) {
    throw new Error(`Invalid --target; expected one of: ${Object.keys(TARGETS).join(", ")}`);
  }
  if (!out.binary) throw new Error("Missing --binary <path>");
  if (!out.outDir) throw new Error("Missing --out-dir <dir>");
  return out;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const repoRoot = path.resolve(__dirname, "..");
  const mcpPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "mcp", "package.json"), "utf8"));
  const spec = TARGETS[opts.target];
  const version = mcpPkg.version;

  const optDeps = mcpPkg.optionalDependencies || {};
  if (optDeps[spec.name] !== version) {
    throw new Error(
      `Version mismatch: mcp/package.json optionalDependencies["${spec.name}"] is "${optDeps[spec.name]}", expected "${version}"`
    );
  }

  const binarySrc = path.resolve(opts.binary);
  if (!fs.existsSync(binarySrc) || !fs.statSync(binarySrc).isFile()) {
    throw new Error(`Binary not found: ${binarySrc}`);
  }

  const outRoot = path.resolve(opts.outDir);
  const pkgSlug = packageSlug(spec.name);
  const pkgDir = path.join(outRoot, pkgSlug);
  const binDir = path.join(pkgDir, "bin");
  fs.rmSync(pkgDir, { recursive: true, force: true });
  fs.mkdirSync(binDir, { recursive: true });

  const binDest = path.join(binDir, spec.bin);
  fs.copyFileSync(binarySrc, binDest);
  if (opts.target !== "win32-x64") {
    fs.chmodSync(binDest, 0o755);
  }

  const licenseSrc = path.join(repoRoot, "LICENSE");
  if (!fs.existsSync(licenseSrc)) {
    throw new Error("Root LICENSE file is required");
  }
  fs.copyFileSync(licenseSrc, path.join(pkgDir, "LICENSE"));

  const pkgJson = {
    name: spec.name,
    version,
    description: `Prebuilt noid-vault-cli binary for ${spec.label} (used by @00para/noid-ai-wallet-mcp).`,
    license: "MIT",
    author: "00 (Parano1d)",
    homepage: "https://no1dwallet.tech",
    repository: {
      type: "git",
      url: "git+https://github.com/00Para/noid-ai-wallet.git",
    },
    os: spec.os,
    cpu: spec.cpu,
    files: ["bin/*", "LICENSE", "README.md"],
    publishConfig: {
      access: "public",
    },
  };
  fs.writeFileSync(path.join(pkgDir, "package.json"), `${JSON.stringify(pkgJson, null, 2)}\n`);
  fs.writeFileSync(
    path.join(pkgDir, "README.md"),
    `# \`${spec.name}\`\n\nPrebuilt \`${spec.bin}\` binary for **${spec.label}**, installed automatically as an optional dependency of \`@00para/noid-ai-wallet-mcp\`.\n\n- Zero postinstall scripts.\n- Source & verification: https://github.com/00Para/noid-ai-wallet\n`
  );

  const report = {
    ok: true,
    package: spec.name,
    version,
    target: opts.target,
    binaryPath: binDest,
    binarySha256: sha256File(binDest),
    tarballPath: null,
    tarballSha256: null,
  };

  if (opts.pack) {
    const tgzName = tarballNameFor(spec.name, version);
    if (process.env.npm_execpath) {
      execFileSync(process.execPath, [process.env.npm_execpath, "pack", "--pack-destination", outRoot], {
        cwd: pkgDir,
        stdio: "inherit",
      });
    } else if (process.platform === "win32") {
      execFileSync(
        process.env.ComSpec || "cmd.exe",
        ["/d", "/s", "/c", "npm", "pack", "--pack-destination", outRoot],
        {
          cwd: pkgDir,
          stdio: "inherit",
        }
      );
    } else {
      execFileSync("npm", ["pack", "--pack-destination", outRoot], {
        cwd: pkgDir,
        stdio: "inherit",
      });
    }
    const tgzPath = path.join(outRoot, tgzName);
    if (!fs.existsSync(tgzPath)) {
      throw new Error(`Expected tarball not created: ${tgzPath}`);
    }
    report.tarballPath = tgzPath;
    report.tarballSha256 = sha256File(tgzPath);
  }

  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}

if (require.main === module) {
  main();
}

module.exports = { TARGETS, packageSlug, tarballNameFor };
