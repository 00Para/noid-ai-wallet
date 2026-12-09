"use strict";
/**
 * Standard MCP (Model Context Protocol) JSON-RPC 2.0 handler for NOID AI Wallet v0.2.
 *
 * Exposes 8 autonomous, Parano1d L1 consensus-guarded tools:
 *   1. wallet_balance
 *   2. wallet_pay(to, amount_noid, memo?)
 *   3. wallet_receipts(limit?)
 *   4. wallet_escrow_create(payee, amount_noid, expiry_blocks?, memo?)
 *   5. wallet_escrow_refund(escrow_id)
 *   6. wallet_subscribe(provider, payment_noid, period_blocks?, periods?, label?)
 *   7. wallet_subscription_cancel(sub_id)
 *   8. wallet_contracts()
 *
 * Security invariants:
 * - Unknown tools / malformed JSON-RPC fail closed.
 * - Agent can NEVER unfreeze itself, disable Tripwire, alter host policy, or access cold keys.
 * - All unexpected exceptions are scrubbed via `sanitizeForLlm`.
 */

const { sanitizeForLlm } = require("./policy-daemon");

const PROTOCOL_VERSION = "2024-11-05";
const SERVER_INFO = Object.freeze({
  name: "noid-ai-wallet",
  version: "0.2.0",
});

const TOOLS = Object.freeze([
  {
    name: "wallet_balance",
    description:
      "Check the AI agent's Parano1d L1 period_budget_wallet balance, remaining budget for this block period, mandatory reserve floor, next period reset height, and busy/frozen status.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "wallet_pay",
    description:
      "Send NOID from the agent vault within Parano1d L1 consensus spending limits and host policy. Returns a verifiable txid or explains why the L1 cap / host policy blocked the payment.",
    inputSchema: {
      type: "object",
      properties: {
        to: {
          type: "string",
          description: "Recipient Parano1d bech32m address (e.g. o1... or noid1...).",
        },
        amount_noid: {
          type: ["string", "number"],
          description: "Amount in NOID with up to 6 decimal places (e.g. '5.25').",
        },
        memo: {
          type: "string",
          description: "Optional short plain-text memo (max 128 bytes, no control characters).",
        },
      },
      required: ["to", "amount_noid"],
      additionalProperties: false,
    },
  },
  {
    name: "wallet_receipts",
    description:
      "List recent cryptographically verifiable payout receipts (with txid, block hash, and 699-byte opening sha256) and recent blocked-spend alerts.",
    inputSchema: {
      type: "object",
      properties: {
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "Maximum number of recent receipts to return (default 20).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "wallet_escrow_create",
    description:
      "Create and fund a Parano1d L1 refundable_payment escrow for paying an untrusted API, vendor, or other AI agent. Payee collects before expiry; expired funds sweep to cold recovery custody.",
    inputSchema: {
      type: "object",
      properties: {
        payee: {
          type: "string",
          description: "Vendor / counterparty Parano1d address.",
        },
        amount_noid: {
          type: ["string", "number"],
          description: "Escrow amount in NOID (subject to vault L1 cap & host policy).",
        },
        expiry_blocks: {
          type: "integer",
          minimum: 20,
          maximum: 259200,
          description: "Blocks until refund unlocks (~30s/block; default 120 ≈ 1 hr).",
        },
        memo: {
          type: "string",
          description: "Short task / invoice reference.",
        },
      },
      required: ["payee", "amount_noid"],
      additionalProperties: false,
    },
  },
  {
    name: "wallet_escrow_refund",
    description:
      "Check expiry & trigger cold-recovery refund alert (or reclaim) for an expired Parano1d L1 escrow after expiry_height.",
    inputSchema: {
      type: "object",
      properties: {
        escrow_id: {
          type: "string",
          description: "The escrow_id returned by wallet_escrow_create.",
        },
      },
      required: ["escrow_id"],
      additionalProperties: false,
    },
  },
  {
    name: "wallet_subscribe",
    description:
      "Create and prefund a Parano1d L1 recurring_payment consensus subscription. Provider can pull ONLY the exact fixed payment_noid once per period_blocks — consensus forbids overcharging or double-billing.",
    inputSchema: {
      type: "object",
      properties: {
        provider: {
          type: "string",
          description: "Service provider Parano1d address.",
        },
        payment_noid: {
          type: ["string", "number"],
          description: "Exact fixed NOID payment per period.",
        },
        period_blocks: {
          type: "integer",
          minimum: 18,
          maximum: 259200,
          description: "Blocks between provider pulls (~30s/block; 2880 ≈ 24h, 20160 ≈ 7d).",
        },
        periods: {
          type: "integer",
          minimum: 1,
          maximum: 52,
          description: "Number of billing periods to prefund (1-52).",
        },
        label: {
          type: "string",
          description: "Short subscription label (e.g. 'GPU Inference').",
        },
      },
      required: ["provider", "payment_noid"],
      additionalProperties: false,
    },
  },
  {
    name: "wallet_subscription_cancel",
    description:
      "Autonomously close a consensus subscription at/after its recover_at height and sweep unused remaining NOID back.",
    inputSchema: {
      type: "object",
      properties: {
        sub_id: {
          type: "string",
          description: "The sub_id returned by wallet_subscribe.",
        },
      },
      required: ["sub_id"],
      additionalProperties: false,
    },
  },
  {
    name: "wallet_contracts",
    description:
      "List all active Parano1d L1 escrows and consensus subscriptions managed by this agent, including balances and refund/cancel readiness.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
]);

function createMcpHandler(daemon) {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: msg && msg.id !== undefined ? msg.id : null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    const { id, method, params } = msg;
    const isNotification = id === undefined;

    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return null;
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
      };
    }

    if (method === "ping") {
      return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: TOOLS },
      };
    }

    if (method === "tools/call") {
      const toolName = params && typeof params.name === "string" ? params.name : "";
      const args = params && params.arguments && typeof params.arguments === "object" ? params.arguments : {};

      try {
        let data;
        if (toolName === "wallet_balance") {
          data = await daemon.walletBalance();
        } else if (toolName === "wallet_pay") {
          data = await daemon.walletPay(args);
        } else if (toolName === "wallet_receipts") {
          data = await daemon.walletReceipts(args);
        } else if (toolName === "wallet_escrow_create") {
          data = await daemon.walletEscrowCreate(args);
        } else if (toolName === "wallet_escrow_refund") {
          data = await daemon.walletEscrowRefund(args);
        } else if (toolName === "wallet_subscribe") {
          data = await daemon.walletSubscribe(args);
        } else if (toolName === "wallet_subscription_cancel") {
          data = await daemon.walletSubscriptionCancel(args);
        } else if (toolName === "wallet_contracts") {
          data = await daemon.walletContracts();
        } else {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown tool: ${sanitizeForLlm(toolName)}` },
          };
        }

        const isError = data && data.ok === false;
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
            isError,
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({ ok: false, error: sanitizeForLlm(err.message || err) }, null, 2),
              },
            ],
            isError: true,
          },
        };
      }
    }

    if (isNotification) return null;
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${sanitizeForLlm(method)}` },
    };
  };
}

module.exports = {
  PROTOCOL_VERSION,
  SERVER_INFO,
  TOOLS,
  createMcpHandler,
};
