# NOID AI Wallet (`v0.2`)

**The first post-quantum, consensus-enforced spending-limit wallet for AI agents. Prompt-injection proof. Zero custodian. Autonomous-ready.**

## Why NOID AI Wallet

Connecting AI agents (Claude, Cursor, Antigravity, OpenClaw, or headless autonomous bots) to real funds normally forces a bad choice: hand the agent an unconstrained hot key (one prompt injection = 100% drain) or trust a centralized custodial API.

**NOID AI Wallet** uses Parano1d's native L1 programmable contracts with post-quantum signatureless authorization (`noid_gkr`) and zero admin keys:

- **Layer 1 (Unbypassable Parano1d L1 Consensus):** Hard per-period μNOID spending cap (`period_budget_wallet`), mandatory reserve floor, and cold-key recovery sweep (`RECOVERY_CLOSE` at `recover_at`). Even if the AI agent is 100% compromised and its hot key is stolen, Parano1d L1 consensus rejects any spend above the cap or below the reserve.
- **Layer 2 (Local Host Policy Daemon — Outside the LLM):** Hot spending keys & passphrases never enter the LLM context or environment. Supports instant **Freeze Agent** kill-switch, **Prompt-Injection Auto-Freeze Tripwire**, recipient allowlist, human pop-up approval above `X` NOID, and local audit log.
- **Paranoid Mode:**
  - **Master Panic (0s Lockdown):** Freezes every shard and atomically zero-wipes active `.hot.pass` sessions while preserving all `.vault.json`, `.no1dbackup`, and Cold Recovery custody.
  - **Paranoid Bunker (`timelocked_vault`):** Consensus-enforced time-lock with zero early unlock — even by the owner — until `unlock_height`.
- **v0.2 Autonomous L1 Contracts (Cold-Custodied Refunds & Auto-Backed-Up):**
  - **AI Agent Escrow (`refundable_payment`):** Agents create & fund trustless escrows for untrusted vendors/APIs/other agents within their vault cap. Payee claims before expiry; expired escrows sweep directly back to the owner's cold `recovery_key`.
  - **Consensus Subscriptions (`recurring_payment`):** Providers can pull ONLY the exact fixed rate once per `period_blocks` (L1 consensus rejects overcharging & double-billing). Automatic payer-side successor resync + cold-key cancellation sweep at `recover_at`.
  - **Mobile / Telegram Instant Alerts & 1-Tap Freeze:** Strictly authenticated private-chat alerts (`TLS >= 1.2`, DNS-pinned SSRF protection) with `/freeze`, `/panic`, `/status`, `/approve`, and `/reject` (unfreezing ALWAYS requires the local Desktop host).
- **Zero-Touch AI Self-Bootstrap (`mcp/setup.js`):** Any AI agent can self-provision a Parano1d L1 guarded wallet, verified `.no1dbackup`, and `mcp-host.json` in one command while keeping cold recovery custody strictly with the owner's external cold address.
- **Silent Mandatory `.no1dbackup` Safety Net:** Every vault's 699-byte Parano1d contract opening, successor log, active escrow/subscription openings, policy, and verifiable receipts are automatically encrypted with **Argon2id + XChaCha20-Poly1305** and round-trip verified — solving Parano1d's 42-block pruning hazard silently.

## Architecture

- `crates/noid-vault-core` — Parano1d L1 `period_budget_wallet`, `timelocked_vault`, `refundable_payment`, and `recurring_payment` compilers, canonical opening guards, payer successor derivation, and real `noid_gkr` V3/V4 prove/verify with volatile in-place secret zeroization.
- `crates/noid-vault-cli` — Crash-safe vault & contract stores (`0600`, `O_NOFOLLOW`, `flock`), torn-tail-safe successor log, `.no1dbackup` archive engine (bundling vaults + contracts), host policy engine with cryptographic `--contract-file` allowlist verification, and local loopback / dual-HTTPS Parano1d RPC client.
- `mcp/` — Zero-dependency drop-in stdio MCP server exposing 8 autonomous tools (`wallet_balance`, `wallet_pay`, `wallet_receipts`, `wallet_escrow_create`, `wallet_escrow_refund`, `wallet_subscribe`, `wallet_subscription_cancel`, `wallet_contracts`), headless bootstrap CLI (`mcp/setup.js`), Telegram/webhook alerts, human approval bridge, and 1-click configs for Claude Desktop, Cursor, Antigravity, and OpenClaw.
- `desktop/` — Hardened consumer-grade Electron control UI (`no1d://app/`, `contextIsolation`, `sandbox`, strict CSP, zero `innerHTML`, guided 2-step onboarding, Escrow & Subs, Mobile Alerts, inline SVG deposit QR, printable 1-page Cold Recovery Sheet).

## Zero-Touch AI Agent Self-Setup

```bash
node mcp/setup.js \
  --data-dir ~/.noid-agent \
  --recovery-key <YOUR_COLD_PARANO1D_ADDRESS> \
  --rpc http://127.0.0.1:18545 \
  --budget-noid 50 \
  --reserve-noid 10
```

## Quick Verification

```bash
# 1. Build & test Rust core + CLI (real post-quantum GKR proofs + chaos & contract tests)
cargo test --offline

# 2. Build release CLI binary
cargo build --release --offline --bin noid-vault-cli

# 3. Test zero-dependency MCP server, policy daemon & alerts
node --test mcp/test/

# 4. Test Electron desktop bridge, headless setup & static CSP/hardening checks against the real binary
node --test desktop/test/
```
