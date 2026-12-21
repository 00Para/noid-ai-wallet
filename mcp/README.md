# `@00para/noid-ai-wallet-mcp`

**Post-quantum, Parano1d L1 consensus-enforced spending-limit wallet for autonomous AI agents.**

Consensus-capped spending limits for AI agents — limits what a misled agent or stolen hot key can spend. Zero custodian. Zero runtime JS dependencies. Local host custody (keys and passphrases never enter the LLM context or cloud hosts).

Deposit addresses rotate on every spend and should be treated as single-use. Any funds sent to a previous address remain recoverable with the cold recovery key at or after `recover_at`.

- Website & Agent Discovery: `https://no1dwallet.tech` (`/SKILL.md`, `/llms.txt`, `/.well-known/mcp/server.json`)
- Source & Desktop App: `https://github.com/00Para/noid-ai-wallet`

## 1. Zero-Touch Setup (1 Command)

Provision a guarded Parano1d L1 `period_budget_wallet`, verified `.no1dbackup`, and `0600` `mcp-host.json` while keeping cold recovery custody strictly with your own external cold address:

```bash
npx -y @00para/noid-ai-wallet-mcp@1.0.3 setup \
  --data-dir ~/.noid-agent \
  --recovery-key <YOUR_COLD_PARANO1D_O1_ADDRESS> \
  --rpc https://rpc1.no1dwallet.tech \
  --rpc https://rpc2.no1dwallet.tech \
  --budget-noid 50 \
  --reserve-noid 10
```

*(For large treasuries, pass `--rpc http://127.0.0.1:9601` to bind exclusively to your own local Parano1d node. Single remote RPCs are rejected fail-closed.)*

Verify connectivity before spending:

```bash
npx -y @00para/noid-ai-wallet-mcp@1.0.3 --doctor
```

## 2. Register in Your MCP Client

Add to Claude Desktop (`claude_desktop_config.json`), Cursor (`~/.cursor/mcp.json`), Antigravity (`~/.gemini/antigravity/mcp_config.json`), or OpenClaw (`~/.openclaw/mcp.json`):

```json
{
  "mcpServers": {
    "noid-ai-wallet": {
      "command": "npx",
      "args": ["-y", "@00para/noid-ai-wallet-mcp@1.0.3"]
    }
  }
}
```

By default, the server reads `~/.noid-agent/mcp-host.json`. To point to a custom location (such as the Electron Desktop app's vault data directory), pass `--config /path/to/mcp-host.json` or set `NOID_MCP_CONFIG`.

## 12 Autonomous MCP Tools

1. `wallet_balance` — Balance, remaining period allowance, reserve floor, reset countdown, and `busy`/`frozen` state.
2. `wallet_pay` — Send NOID within L1 consensus cap and Layer-2 host policy (with auto-sharding failover when primary is confirming finality).
3. `wallet_pay_invoice` — Parano1d native **x402** (`no1dpay:`) invoice settlement with optional `max_total_noid` cap.
4. `wallet_receive_address` — Deposit address, cold-custodied A2A payee address, and shareable `no1dpay:` URI.
5. `wallet_receipts` — Verifiable L1 receipts (`txid`, `block_hash`, `699B opening sha256`) and blocked-attempt audit log.
6. `wallet_escrow_create` — Trustless L1 `refundable_payment` escrow (expired refunds sweep to cold recovery).
7. `wallet_escrow_claim` — Claim earned escrow funds (cold-custodied earnings alert owner for 1-click cold claim).
8. `wallet_escrow_refund` — Check expiry & trigger cold-recovery refund sweep after `expiry_height`.
9. `wallet_subscribe` — Consensus-capped `recurring_payment` subscription (L1 forbids overcharging/double-billing).
10. `wallet_subscription_pull` — Collect one exact fixed cycle payout as a provider.
11. `wallet_subscription_cancel` — Check maturity & alert owner for cold-recovery cancel sweep at `recover_at`.
12. `wallet_contracts` — List active escrows and subscriptions.

## Prebuilt Platform Binaries & Security

`@00para/noid-ai-wallet-mcp` bundles zero postinstall scripts. Prebuilt `noid-vault-cli` binaries are distributed via platform-specific npm `optionalDependencies` (`@00para/noid-vault-cli-darwin-arm64`, `@00para/noid-vault-cli-darwin-x64`, `@00para/noid-vault-cli-linux-x64`, `@00para/noid-vault-cli-win32-x64`) built in CI with path-remapping and SLSA provenance. You can also build `noid-vault-cli` from source with Rust (`cargo build --release --locked --bin noid-vault-cli`) and pass `--cli-path`.

## License

MIT
