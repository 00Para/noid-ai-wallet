# NOID AI Wallet (`v0.1`)

**The first post-quantum, consensus-enforced spending-limit wallet for AI agents. Prompt-injection proof. Zero custodian.**

## Why NOID AI Wallet

Connecting AI agents (Claude, Cursor, Antigravity, OpenClaw, or custom bots) to real funds normally forces a bad choice: hand the agent an unconstrained hot key (one prompt injection = 100% drain) or trust a centralized custodial API.

**NOID AI Wallet** uses Parano1d's native L1 `period_budget_wallet` with post-quantum signatureless authorization (`noid_gkr`) and zero admin keys:

- **Layer 1 (Unbypassable Parano1d L1 Consensus):** Hard per-period μNOID spending cap, mandatory reserve floor, and cold-key recovery sweep (`RECOVERY_CLOSE` at `recover_at`). Even if the AI agent is 100% compromised and its hot key is stolen, Parano1d L1 consensus rejects any spend above the cap or below the reserve.
- **Layer 2 (Local Host Policy Daemon — Outside the LLM):** Hot spending keys & passphrases never enter the LLM context or environment. Supports instant **Freeze Agent** kill-switch, recipient allowlist, human pop-up approval above `X` NOID, and local audit log.
- **Silent Mandatory `.no1dbackup` Safety Net:** Every vault's 699-byte Parano1d contract opening, successor log, policy, and verifiable receipts are automatically encrypted with **Argon2id + XChaCha20-Poly1305** and round-trip verified before displaying the deposit address — solving Parano1d's 42-block pruning hazard silently.

## Architecture

- `crates/noid-vault-core` — Parano1d L1 `period_budget_wallet` compiler, parameter/opening invariant guard, and real `noid_gkr` V3/V4 prove/verify with volatile in-place secret zeroization.
- `crates/noid-vault-cli` — Crash-safe vault store (`0600`, `O_NOFOLLOW`, `flock`), torn-tail-safe successor log, `.no1dbackup` archive engine, host policy engine, and local loopback / dual-HTTPS Parano1d RPC client.
- `mcp/` — Zero-dependency drop-in stdio MCP server exposing 3 tools (`wallet_balance`, `wallet_pay`, `wallet_receipts`) + human approval bridge + 1-click configs for Claude Desktop, Cursor, Antigravity, and OpenClaw.
- `desktop/` — Hardened 1-screen Electron control UI (`contextIsolation`, `sandbox`, strict CSP, zero `innerHTML`, inline SVG deposit QR, printable 1-page Cold Recovery Sheet).

## Quick Verification

```bash
# 1. Build & test Rust core + CLI (real post-quantum GKR proofs + chaos tests)
cargo test --offline

# 2. Build release CLI binary
cargo build --release --offline --bin noid-vault-cli

# 3. Test zero-dependency MCP server & host policy daemon
node --test mcp/test/

# 4. Test Electron desktop bridge & static CSP/hardening checks against the real binary
node --test desktop/test/
```
