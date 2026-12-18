#!/usr/bin/env node
"use strict";
/**
 * Release guard verifying all 5 `@00para/*` npm package definitions, version pins,
 * and MCP Registry manifests stay consistent (and optionally checking live npm publication status).
 *
 * Offline by default (safe for local tests & CI). Pass `--check-registry` before announcing
 * a public release to verify every scoped package version is live on registry.npmjs.org.
 *
 * Usage:
 *   node scripts/verify-npm-release.js [--check-registry]
 */

const fs = require("fs");
const path = require("path");

const REQUIRED_SCOPE = "@00para/";
const REQUIRED_TARGETS = ["darwin-arm64", "darwin-x64", "linux-x64", "win32-x64"];

function verifyLocalManifests(repoRoot = path.resolve(__dirname, "..")) {
  const errors = [];
  const mcpPkgPath = path.join(repoRoot, "mcp", "package.json");
  const mcpPkg = JSON.parse(fs.readFileSync(mcpPkgPath, "utf8"));
  const version = mcpPkg.version;
  const expectedMcpName = "@00para/noid-ai-wallet-mcp";
  const expectedSpec = `${expectedMcpName}@${version}`;

  if (mcpPkg.name !== expectedMcpName) {
    errors.push(`mcp/package.json name must be "${expectedMcpName}", got "${mcpPkg.name}"`);
  }
  if (!mcpPkg.name.startsWith(REQUIRED_SCOPE)) {
    errors.push(`mcp/package.json name must be scoped under ${REQUIRED_SCOPE}`);
  }

  const packages = [mcpPkg.name];
  const optDeps = mcpPkg.optionalDependencies || {};
  for (const target of REQUIRED_TARGETS) {
    const expectedPkg = `@00para/noid-vault-cli-${target}`;
    packages.push(expectedPkg);
    if (optDeps[expectedPkg] !== version) {
      errors.push(`optionalDependencies["${expectedPkg}"] must be "${version}", got "${optDeps[expectedPkg]}"`);
    }
  }
  for (const depName of Object.keys(optDeps)) {
    if (!depName.startsWith(REQUIRED_SCOPE)) {
      errors.push(`Unscoped optionalDependency refused: "${depName}"`);
    }
  }

  for (const rel of [
    "server.json",
    "mcp/server.json",
    "deploy/site/www/.well-known/mcp/server.json",
  ]) {
    const manifest = JSON.parse(fs.readFileSync(path.join(repoRoot, rel), "utf8"));
    if (manifest.packages?.[0]?.identifier !== expectedMcpName) {
      errors.push(`${rel} identifier must be "${expectedMcpName}"`);
    }
    if (manifest.packages?.[0]?.version !== version) {
      errors.push(`${rel} version must be "${version}"`);
    }
  }

  for (const rel of [
    "README.md",
    "mcp/README.md",
    "SKILL.md",
    "deploy/site/www/SKILL.md",
    "llms.txt",
    "deploy/site/www/llms.txt",
    "deploy/site/www/index.html",
    "smithery.yaml",
  ]) {
    const text = fs.readFileSync(path.join(repoRoot, rel), "utf8");
    if (!text.includes(expectedSpec)) {
      errors.push(`${rel} must pin exact npm spec "${expectedSpec}"`);
    }
    if (/(?<![/@a-z0-9-])noid-ai-wallet-mcp(?![a-z0-9-])/.test(text)) {
      errors.push(`${rel} contains an unscoped noid-ai-wallet-mcp reference`);
    }
  }

  return {
    ok: errors.length === 0,
    version,
    expectedSpec,
    packages,
    errors,
  };
}

async function checkRegistryStatus(packages, version, fetchFn = globalThis.fetch) {
  if (typeof fetchFn !== "function") {
    throw new Error("Global fetch unavailable; Node >= 20 is required for --check-registry");
  }
  const results = [];
  for (const pkg of packages) {
    const url = `https://registry.npmjs.org/${encodeURIComponent(pkg)}`;
    const res = await fetchFn(url, { method: "GET", headers: { Accept: "application/json" } });
    let published = false;
    if (res.status === 200) {
      const data = await res.json();
      published = Boolean(data && data.versions && Object.prototype.hasOwnProperty.call(data.versions, version));
    }
    results.push({ package: pkg, version, status: res.status, published });
  }
  return results;
}

async function main(argv = process.argv.slice(2)) {
  const checkRegistry = argv.includes("--check-registry");
  const local = verifyLocalManifests();
  if (!local.ok) {
    process.stderr.write(`${JSON.stringify(local, null, 2)}\n`);
    process.exit(1);
  }
  if (!checkRegistry) {
    process.stdout.write(`${JSON.stringify({ ...local, registryChecked: false }, null, 2)}\n`);
    return;
  }
  const registry = await checkRegistryStatus(local.packages, local.version);
  const allPublished = registry.every((r) => r.published);
  process.stdout.write(
    `${JSON.stringify({ ...local, registryChecked: true, allPublished, registry }, null, 2)}\n`
  );
  if (!allPublished) process.exit(1);
}

if (require.main === module) {
  main().catch((err) => {
    process.stderr.write(`verify-npm-release error: ${err.message || err}\n`);
    process.exit(1);
  });
}

module.exports = { verifyLocalManifests, checkRegistryStatus, REQUIRED_TARGETS };
