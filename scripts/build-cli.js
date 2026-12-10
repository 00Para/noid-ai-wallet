#!/usr/bin/env node
"use strict";
/**
 * Cross-platform release build helper for `noid-vault-cli` (L-7).
 * Uses `CARGO_ENCODED_RUSTFLAGS` with `--remap-path-prefix` so local usernames,
 * `$HOME`, `$CARGO_HOME`, and repo checkout paths NEVER leak into shipped binaries.
 */

const { execFileSync } = require("child_process");
const os = require("os");
const path = require("path");

const repoRoot = path.resolve(__dirname, "..");
const homeDir = os.homedir();
const cargoHome = process.env.CARGO_HOME || path.join(homeDir, ".cargo");

const remapFlags = [
  `--remap-path-prefix=${cargoHome}=/cargo`,
  `--remap-path-prefix=${homeDir}=/home`,
  `--remap-path-prefix=${repoRoot}=/src`,
];

const existing = process.env.CARGO_ENCODED_RUSTFLAGS
  ? process.env.CARGO_ENCODED_RUSTFLAGS.split("\x1f").filter(Boolean)
  : [];

const env = {
  ...process.env,
  CARGO_ENCODED_RUSTFLAGS: [...existing, ...remapFlags].join("\x1f"),
};
delete env.RUSTFLAGS;

const extraArgs = process.argv.slice(2);
execFileSync("cargo", ["build", "--release", "--bin", "noid-vault-cli", ...extraArgs], {
  cwd: repoRoot,
  env,
  stdio: "inherit",
});
