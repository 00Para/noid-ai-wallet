"use strict";
/**
 * Standard MCP (Model Context Protocol) JSON-RPC 2.0 handler exposing ONLY 3 core tools:
 *   - wallet_balance
 *   - wallet_pay(to, amount_noid, memo?)
 *   - wallet_receipts(limit?)
 *
 * Security invariants:
 * - Unknown tools / malformed JSON-RPC fail closed.
 * - All unexpected exceptions are scrubbed via `sanitizeForLlm` so host paths, URLs, or secrets
 *   can never leak into an LLM's context window.
 */

const { sanitizeForLlm } = require("./policy-daemon");

const PROTOCOL_VERSION = "2024-11-05";
const SERVER_INFO = Object.freeze({
  name: "noid-ai-wallet",
  version: "0.1.0",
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
    // Notifications (no id) require no response.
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
      const args = (params && params.arguments && typeof params.arguments === "object") ? params.arguments : {};

      try {
        let data;
        if (toolName === "wallet_balance") {
          data = await daemon.walletBalance();
        } else if (toolName === "wallet_pay") {
          data = await daemon.walletPay(args);
        } else if (toolName === "wallet_receipts") {
          data = await daemon.walletReceipts(args);
        } else {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown tool: ${sanitizeForLlm(toolName)}` },
          };
        }

        const isError = toolName === "wallet_pay" && data && data.ok === false;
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
