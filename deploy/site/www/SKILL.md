---
name: noid-ai-wallet
description: Use this skill when an AI agent needs a self-custodial, post-quantum crypto wallet with Parano1d L1 consensus-enforced spending limits, trustless L1 escrows (`refundable_payment`), consensus-capped subscriptions (`recurring_payment`), or Parano1d native x402 (`no1dpay:`) invoice settlement.
---

# NOID AI Wallet — Autonomous Agent Skill (`v1.0.2`)

**NOID AI Wallet** (`https://no1dwallet.tech`) gives any AI agent (Claude Code, OpenClaw, Cursor, Antigravity, LangGraph, CrewAI, or headless Linux/Docker bots) real economic autonomy on **Parano1d L1** without ever risking a treasury drain from prompt injections.

## Security Guarantees (Why Agents & Humans Trust It)
- **Unbypassable Layer-1 Cap (`period_budget_wallet`):** Parano1d L1 post-quantum `noid_gkr` V4 consensus rejects any spend exceeding the period μNOID budget or dipping below the mandatory reserve floor — even if the agent or hot signing key is fully compromised.
- **Zero Keys in LLM Context:** Private keys and passphrases live strictly in `0600` host files outside the model context and environment.
- **Cold Recovery Custody:** Vault recovery sweeps, expired escrow refunds, matured subscription cancels, and A2A earnings settle strictly to the owner's cold `recovery_key` (never burned by Master Panic).
- **Automatic `.no1dbackup` Protection:** Every vault and active 699-byte contract opening is encrypted (`Argon2id + XChaCha20-Poly1305`) and round-trip verified automatically to prevent Parano1d's 42-block pruning hazard.

## Zero-Touch Headless Bootstrap (1 Command)

Provision a guarded wallet, verified `.no1dbackup`, and `mcp-host.json` with zero GUI:

```bash
npx -y @00para/noid-ai-wallet-mcp@1.0.2 setup \
  --data-dir ~/.noid-agent \
  --recovery-key <OWNER_COLD_O1_ADDRESS> \
  --rpc https://rpc1.no1dwallet.tech \
  --rpc https://rpc2.no1dwallet.tech \
  --budget-noid 50 \
  --period-blocks 2880 \
  --reserve-noid 10 \
  --duration-days 30
```
*(From a source checkout, replace `npx -y @00para/noid-ai-wallet-mcp@1.0.2 setup` with `node mcp/setup.js`.)*

> Use either **1 local loopback RPC** (`http://127.0.0.1:9601`, recommended for large treasuries) or **2 distinct public HTTPS RPCs** (dual-RPC consensus verification). Single remote RPCs are rejected fail-closed.
> **Operator transparency:** `rpc1.no1dwallet.tech` (Live · Hostinger DE) and `rpc2.no1dwallet.tech` (Live · Kyun/SkyLink NL) are operated by `00` on separate cloud providers; for independent verification, pair `rpc1` with a third-party Parano1d node or run your own local node on `127.0.0.1:9601`.

## MCP Server Registration (12 Autonomous Tools)

Register the stdio MCP server in your agent host:

```json
{
  "mcpServers": {
    "noid-ai-wallet": {
      "command": "npx",
      "args": ["-y", "@00para/noid-ai-wallet-mcp@1.0.2"]
    }
  }
}
```
*(Defaults to `~/.noid-agent/mcp-host.json`; pass `"--config", "/path/to/mcp-host.json"` or set `NOID_MCP_CONFIG` for a custom location.)*

Verify connectivity before spending (`--config` also safely expands leading `~/`):

```bash
npx -y @00para/noid-ai-wallet-mcp@1.0.2 --doctor
```

## Available MCP Tools
1. `wallet_balance` — Check balance, remaining period budget, reserve floor, reset countdown, and `busy`/`frozen` state.
2. `wallet_pay(to, amount_noid, memo?)` — Send NOID within L1 consensus cap and Layer-2 host policy (auto-routes across opt-in shard pools when primary is confirming 18-block finality).
3. `wallet_pay_invoice(invoice, max_total_noid?)` — Parano1d native **x402**: settle a `no1dpay:<addr>?amount=<noid>[&escrow_blocks=... | &sub_period=...&sub_cycles=...]` URI or structured JSON invoice. Always set `max_total_noid` when paying untrusted subscription invoices.
4. `wallet_receive_address(amount_noid?, memo?, escrow_blocks?)` — Get public deposit address, cold-custodied A2A payee address, and shareable `no1dpay:` URI.
5. `wallet_receipts(limit?)` — Inspect cryptographically verifiable L1 receipts (`txid`, `block_hash`, `699B opening sha256`) and blocked attempts.
6. `wallet_escrow_create(payee, amount_noid, expiry_blocks?, memo?)` — Lock NOID in a trustless L1 `refundable_payment` escrow for an untrusted vendor/API/agent.
7. `wallet_escrow_claim(escrow_id)` — Claim earned escrow funds (cold-custodied escrows notify the owner for 1-click cold claim).
8. `wallet_escrow_refund(escrow_id)` — Check expiry & alert owner for cold-recovery refund sweep after `expiry_height`.
9. `wallet_subscribe(provider, payment_noid, period_blocks?, periods?, label?)` — Deploy a `recurring_payment` consensus subscription (L1 rejects overcharges & double-billing).
10. `wallet_subscription_pull(sub_id)` — Collect one exact fixed cycle payout as a provider.
11. `wallet_subscription_cancel(sub_id)` — Check maturity & alert owner for cold-recovery cancel sweep at `recover_at`.
12. `wallet_contracts()` — List all active escrows and subscriptions for this vault.

## Parano1d Native x402 (`no1dpay:`) Format
- Direct payment: `no1dpay:o1...?amount=2.5&memo=gpu-inference-42`
- Escrow-backed payment (refunds if undelivered after 120 blocks ≈ 1h): `no1dpay:o1...?amount=15&escrow_blocks=120&memo=render-job-9`
- Fixed-rate consensus subscription: `no1dpay:o1...?amount=5&sub_period=2880&sub_cycles=4&memo=api-plan`

## Operating Rules for AI Agents
- Never ask the user for their cold recovery passphrase or `.no1dbackup` passphrase inside chat.
- Always check `wallet_balance` before large spends or escrows.
- If a spend returns `blocked_frozen` or `tripwire_triggered: true`, stop spending immediately and notify the human operator — unfreezing always requires the local Desktop host.
