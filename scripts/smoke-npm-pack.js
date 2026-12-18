#!/usr/bin/env node
"use strict";
/**
 * Offline isolated npm tarball smoke test (runs identically on Linux, macOS, and Windows).
 *
 * Unpacks both `@00para/noid-ai-wallet-mcp-<ver>.tgz` and `@00para/noid-vault-cli-<target>-<ver>.tgz` into
 * a fresh temp directory OUTSIDE the monorepo (proving zero `../desktop/` or `../target/`
 * coupling), then verifies:
 *  1. `cli-resolver.js` resolves `noid-vault-cli` via `optional_dependency`.
 *  2. `server.js` starts in unconfigured discovery mode (no `--config`), responds to
 *     `initialize` + `tools/list` (all 12 tools), and fails closed on `tools/call`.
 *  3. `server.js setup` bootstraps a real guarded vault + verified `.no1dbackup` + `mcp-host.json`
 *     with `cliPath: "auto"` and recorded `cliSha256`.
 *  4. `server.js --config <mcp-host.json> --doctor` succeeds against the SHA-256 verified binary.
 */

const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { tarballNameFor } = require("./pack-cli-pkg");

function runNpmPack(cwd, outDir) {
  if (process.env.npm_execpath) {
    execFileSync(process.execPath, [process.env.npm_execpath, "pack", "--pack-destination", outDir], {
      cwd,
      stdio: "pipe",
    });
  } else if (process.platform === "win32") {
    execFileSync(
      process.env.ComSpec || "cmd.exe",
      ["/d", "/s", "/c", "npm", "pack", "--pack-destination", outDir],
      { cwd, stdio: "pipe" }
    );
  } else {
    execFileSync("npm", ["pack", "--pack-destination", outDir], { cwd, stdio: "pipe" });
  }
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--cli-tgz") out.cliTgz = argv[++i];
    else if (a === "--cli-dir") out.cliDir = argv[++i];
    else if (a === "--mcp-tgz") out.mcpTgz = argv[++i];
    else if (a === "--target") out.target = argv[++i];
  }
  return out;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const repoRoot = path.resolve(__dirname, "..");
  const mcpPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "mcp", "package.json"), "utf8"));
  const version = mcpPkg.version;
  const target = opts.target || `${process.platform}-${process.arch}`;
  const cliPkgName = `@00para/noid-vault-cli-${target}`;
  const cliTgzName = tarballNameFor(cliPkgName, version);
  const mcpTgzName = tarballNameFor(mcpPkg.name, version);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "noid-mcp-pack-smoke-"));
  try {
    let mcpTgz = opts.mcpTgz ? path.resolve(opts.mcpTgz) : null;
    if (!mcpTgz) {
      runNpmPack(path.join(repoRoot, "mcp"), tmpRoot);
      mcpTgz = path.join(tmpRoot, mcpTgzName);
    }
    assert.ok(fs.existsSync(mcpTgz), `Missing MCP tarball: ${mcpTgz}`);

    let cliTgz = opts.cliTgz
      ? path.resolve(opts.cliTgz)
      : opts.cliDir
      ? path.resolve(opts.cliDir, cliTgzName)
      : null;
    if (!cliTgz) {
      const binName = process.platform === "win32" ? "noid-vault-cli.exe" : "noid-vault-cli";
      const relBin = path.join(repoRoot, "target", "release", binName);
      const dbgBin = path.join(repoRoot, "target", "debug", binName);
      const binPath = fs.existsSync(relBin) ? relBin : dbgBin;
      assert.ok(fs.existsSync(binPath), `Compile noid-vault-cli first (${relBin})`);
      execFileSync(
        process.execPath,
        [
          path.join(repoRoot, "scripts", "pack-cli-pkg.js"),
          "--target",
          target,
          "--binary",
          binPath,
          "--out-dir",
          tmpRoot,
          "--pack",
        ],
        { stdio: "pipe" }
      );
      cliTgz = path.join(tmpRoot, cliTgzName);
    }
    assert.ok(fs.existsSync(cliTgz), `Missing CLI tarball: ${cliTgz}`);

    const installRoot = path.join(tmpRoot, "isolated-app");
    const mcpDest = path.join(installRoot, "node_modules", "@00para", "noid-ai-wallet-mcp");
    const cliDest = path.join(installRoot, "node_modules", "@00para", `noid-vault-cli-${target}`);
    fs.mkdirSync(mcpDest, { recursive: true });
    fs.mkdirSync(cliDest, { recursive: true });

    execFileSync("tar", ["-xzf", mcpTgz, "--strip-components=1", "-C", mcpDest], { stdio: "pipe" });
    execFileSync("tar", ["-xzf", cliTgz, "--strip-components=1", "-C", cliDest], { stdio: "pipe" });

    // 1. Verify optional_dependency binary resolution inside isolated node_modules
    const { resolveVaultCliBinary } = require(path.join(mcpDest, "lib", "cli-resolver"));
    const resolved = resolveVaultCliBinary({ pathEnv: "" });
    assert.equal(resolved.found, true, `CLI binary must resolve from ${cliPkgName}`);
    assert.equal(resolved.source, "optional_dependency");

    // 2. Verify zero-config discovery mode (initialize + tools/list succeed, tools/call fails closed)
    const fakeHome = path.join(tmpRoot, "home");
    fs.mkdirSync(fakeHome, { recursive: true });
    const serverJs = path.join(mcpDest, "server.js");
    const envIsolated = {
      ...process.env,
      HOME: fakeHome,
      USERPROFILE: fakeHome,
      NOID_MCP_CONFIG: "",
    };
    const rpcInput = [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "wallet_balance", arguments: {} } }),
    ].join("\n") + "\n";

    const disc = spawnSync(process.execPath, [serverJs], {
      input: rpcInput,
      encoding: "utf8",
      env: envIsolated,
      timeout: 15_000,
    });
    assert.equal(disc.status, 0, `Discovery mode exited ${disc.status}: ${disc.stderr}`);
    const lines = disc.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.equal(lines.length, 3);
    assert.equal(lines[0].result.serverInfo.name, "noid-ai-wallet");
    assert.equal(lines[1].result.tools.length, 12);
    assert.equal(lines[2].result.isError, true);
    const callErr = JSON.parse(lines[2].result.content[0].text);
    assert.equal(callErr.status, "unconfigured");

    // 3. Verify `noid-ai-wallet-mcp setup` runs standalone from unpacked tarball & writes cliPath: "auto"
    const keyOut = path.join(tmpRoot, "cold-owner.wallet.json");
    const coldKey = JSON.parse(
      execFileSync(
        resolved.path,
        ["keygen", "--role", "recovery", "--out", keyOut, "--passphrase-stdin"],
        { input: "cold-smoke-passphrase-123\n", encoding: "utf8" }
      )
    );
    const dataDir = path.join(tmpRoot, "agent-data");
    const setupRes = spawnSync(
      process.execPath,
      [
        serverJs,
        "setup",
        "--data-dir",
        dataDir,
        "--recovery-key",
        coldKey.address,
        "--start-height",
        "382000",
        "--budget-noid",
        "25",
        "--reserve-noid",
        "5",
      ],
      {
        encoding: "utf8",
        env: envIsolated,
        timeout: 60_000,
      }
    );
    assert.equal(setupRes.status, 0, `Standalone setup failed: ${setupRes.stderr}`);
    const boot = JSON.parse(setupRes.stdout);
    assert.equal(boot.ok, true);
    assert.equal(boot.backup_verified, true);
    assert.ok(fs.existsSync(boot.mcp_config_path));
    const hostCfg = JSON.parse(fs.readFileSync(boot.mcp_config_path, "utf8"));
    assert.equal(hostCfg.cliPath, "auto", "optional_dependency setup should persist cliPath: auto");
    assert.match(hostCfg.cliSha256, /^[0-9a-f]{64}$/, "setup should persist binary cliSha256");

    // 4. Verify `--config <mcp-host.json> --doctor` works offline with auto-resolved binary
    const docRes = spawnSync(
      process.execPath,
      [serverJs, "--config", boot.mcp_config_path, "--doctor"],
      {
        encoding: "utf8",
        env: envIsolated,
        timeout: 15_000,
      }
    );
    assert.equal(docRes.status, 0, `Doctor failed: ${docRes.stderr}`);
    const doc = JSON.parse(docRes.stdout);
    assert.equal(doc.ok, true);
    assert.equal(doc.vault_id, "agent-01");

    process.stdout.write(
      `${JSON.stringify({ ok: true, target, cliPkgName, version, resolvedSource: resolved.source, tools: lines[1].result.tools.length }, null, 2)}\n`
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main();
