# NOID AI Wallet (`v1.0`)

![NOID AI Wallet](assets/hero-vault.jpg)

**The first post-quantum, Parano1d L1 consensus-enforced spending-limit wallet for AI agents. Limits what a misled agent or stolen hot key can spend. Zero custodian. Autonomous-ready.**

- **Website & Agent Discovery:** `https://no1dwallet.tech` (`/SKILL.md`, `/llms.txt`, `/.well-known/mcp/server.json`)
- **Releases & Checksums:** `https://github.com/00Para/noid-ai-wallet/releases/tag/v1.0.3`

## Why NOID AI Wallet

Connecting AI agents (Claude, Cursor, Antigravity, OpenClaw, or headless autonomous bots) to real funds normally forces a bad choice: hand the agent an unconstrained hot key (one prompt injection = 100% drain) or trust a centralized custodial API.

**NOID AI Wallet** uses Parano1d's native L1 programmable contracts with post-quantum signatureless authorization (`noid_gkr`) and zero admin keys:

- **Layer 1 (Unbypassable Parano1d L1 Consensus):** Hard per-period μNOID spending cap (`period_budget_wallet`), mandatory reserve floor, and cold-key recovery sweep (`RECOVERY_CLOSE` at `recover_at`). Even if the AI agent is 100% compromised and its hot key is stolen, Parano1d L1 consensus rejects any spend above the cap or below the reserve.
- **Layer 2 (Local Host Policy Daemon — Outside the LLM):** Hot spending keys & passphrases never enter the LLM context or environment. Supports **Freeze Agent** kill-switch (blocks new spends & aborts in-flight proving before broadcast), **Prompt-Injection Auto-Freeze Tripwire**, recipient allowlist, human pop-up approval above `X` NOID, and local audit log.
- **Paranoid Mode:**
  - **Master Panic (Hot-Session Wipe & Freeze):** Zero-wipes all active `.hot.pass` files first, writes lock-free freeze markers so in-flight proving aborts before broadcast, and freezes all vaults in parallel while preserving all `.vault.json`, `.no1dbackup`, and Cold Recovery custody. Any transaction already broadcast cannot be recalled.
  - **Paranoid Bunker (`timelocked_vault`):** Consensus-enforced time-lock with zero early unlock — even by the owner — until `unlock_height`.
- **Single-Use Deposit Addresses & Cold Recovery:** Every spend rotates the vault to a new deposit address. Treat each deposit address as single-use and do not reuse old/saved addresses; coins sent to a previous address stay recoverable by the cold recovery key at or after `recover_at`. Keep the vault folder and every `.no1dbackup` archive (including older snapshots).
- **v1.0 Autonomous L1 Commerce & Protocols:**
  - **Auto-Sharding Parallel Pool:** Opt-in shard pools let AI agents route around 18-block (~9 min) finality waits across ready shards with zero downtime while strictly preserving primary policy, cap, and fleet-wide freeze invariants.
  - **Parano1d Native x402 (`no1dpay:`):** Standard machine-readable invoice URI (`no1dpay:<addr>?amount=<noid>[&escrow_blocks=... | &sub_period=...&sub_cycles=...]`) settled via `wallet_pay_invoice` with optional `max_total_noid` cap protection.
  - **Agent-to-Agent (A2A) Commerce (`wallet_receive_address`, `wallet_escrow_claim`, `wallet_subscription_pull`):** AI agents can earn AND spend NOID via L1 escrows & subscriptions with cold recovery custody immune to Master Panic.
  - **AI Agent Escrow (`refundable_payment`):** Agents create & fund trustless escrows within their vault cap. Expired escrows sweep directly back to cold `recovery_key`.
  - **Consensus Subscriptions (`recurring_payment`):** Providers can pull ONLY the exact fixed rate once per `period_blocks`. Automatic payer-side successor resync + cold-key cancellation sweep at `recover_at`.
  - **Mobile / Telegram Alerts & Remote Freeze:** Strictly authenticated private-chat alerts (`TLS >= 1.2`, DNS-pinned SSRF protection) with `/freeze`, `/panic`, `/status`, `/approve`, and `/reject` (unfreezing ALWAYS requires the local Desktop host). Remote commands are processed while the polling host is running; late `/freeze` and `/panic` commands are always honoured when polling resumes.
  - **1-Click MCP Auto-Installer & Live Guardrail Simulator:** Safely installs into Claude Desktop / Cursor (with timestamped `.bak` backup, `O_NOFOLLOW`, zero symlink/JSON corruption risk) + live `Test Guardrail` prompt-injection simulator + built-in **No1d Swap** top-up funnel.
- **Zero-Touch AI Self-Bootstrap (`mcp/setup.js`):** Any AI agent can self-provision a Parano1d L1 guarded wallet, verified `.no1dbackup`, and `mcp-host.json` in one command while keeping cold recovery custody strictly with the owner's external cold address.
- **Silent Mandatory `.no1dbackup` Safety Net:** Every vault's 699-byte Parano1d contract opening, successor log, active escrow/subscription openings, policy, and verifiable receipts are automatically encrypted with **Argon2id + XChaCha20-Poly1305** and round-trip verified — solving Parano1d's 42-block pruning hazard silently.

## Architecture

- `crates/noid-vault-core` — Parano1d L1 `period_budget_wallet`, `timelocked_vault`, `refundable_payment`, and `recurring_payment` compilers, canonical opening guards, payer successor derivation, and real `noid_gkr` V3/V4 prove/verify with volatile in-place secret zeroization.
- `crates/noid-vault-cli` — Crash-safe vault & contract stores (`0600`, `O_NOFOLLOW`, `flock`), torn-tail-safe successor log, `.no1dbackup` archive engine (bundling vaults + contracts), host policy engine with cryptographic `--contract-file` allowlist verification, and local loopback / dual-HTTPS Parano1d RPC client.
- `mcp/` — Zero-dependency drop-in stdio MCP server exposing 12 autonomous tools (`wallet_balance`, `wallet_pay`, `wallet_pay_invoice`, `wallet_receive_address`, `wallet_receipts`, `wallet_escrow_create`, `wallet_escrow_claim`, `wallet_escrow_refund`, `wallet_subscribe`, `wallet_subscription_pull`, `wallet_subscription_cancel`, `wallet_contracts`), `no1dpay:` x402 invoice parser, headless bootstrap CLI (`mcp/setup.js`), Telegram/webhook alerts, human approval bridge, and 1-click configs for Claude Desktop, Cursor, Antigravity, and OpenClaw.
- `desktop/` — Hardened T1 institutional Electron terminal UI (`no1d://app/`, self-hosted Space Grotesk / Inter / JetBrains Mono, `contextIsolation`, `sandbox`, strict CSP, zero `innerHTML`, split-pane Vault Provisioner, 4-cell telemetry strip, expandable L1 receipt proof drawers, 1-click Cold Refund/Cancel/Unlock, 1-click MCP Auto-Installer, No1d Swap top-up funnel, and standalone macOS `.dmg` `electron-builder` config with strict Hardened Runtime entitlements).

## Zero-Touch AI Agent Self-Setup (1-Line `npx` or Source)

```bash
# Option A: One-line npx setup (after npm publish)
npx -y @00para/noid-ai-wallet-mcp@1.0.3 setup \
  --data-dir ~/.noid-agent \
  --recovery-key <YOUR_COLD_PARANO1D_ADDRESS> \
  --rpc https://rpc1.no1dwallet.tech \
  --rpc https://rpc2.no1dwallet.tech \
  --budget-noid 50 \
  --reserve-noid 10

# Option B: From local source checkout
node mcp/setup.js \
  --data-dir ~/.noid-agent \
  --recovery-key <YOUR_COLD_PARANO1D_ADDRESS> \
  --rpc https://rpc1.no1dwallet.tech \
  --rpc https://rpc2.no1dwallet.tech \
  --budget-noid 50 \
  --reserve-noid 10
```
*(Or pass `--rpc http://127.0.0.1:9601` to bind exclusively to your own local Parano1d node. Agent discovery & docs: `https://no1dwallet.tech` · MCP Registry ID: `io.github.00Para/noid-ai-wallet`.)*

## Quick Verification

```bash
# 1. Build & test Rust core + CLI (real post-quantum GKR proofs + chaos & contract tests)
cargo test --offline

# 2. Build release CLI binary
cargo build --release --offline --bin noid-vault-cli

# 3. Test zero-dependency MCP server, policy daemon & alerts
node --test mcp/test/*.test.js

# 4. Test Electron desktop bridge, headless setup & static CSP/hardening checks against the real binary
node --test desktop/test/*.test.js

# 5. Test public HTTPS RPC allowlist proxy
node --test deploy/public-rpc/*.test.js
```
