export const SLUICE_HEADERS = {
  DECISION: "X-Sluice-Decision",
  THREAT: "X-Sluice-Threat",
  TICKET_ID: "X-Sluice-Ticket-Id",
  APPROVAL_TOKEN: "X-Sluice-Approval-Token",
} as const;

export const MCP_HEADERS = {
  METHOD: "Mcp-Method",
  NAME: "Mcp-Name",
  PROTOCOL_VERSION: "Mcp-Protocol-Version",
} as const;

export const REDIS_KEYS = {
  hold: (ticketId: string): string => `sw:hold:${ticketId}`,
  approve: (approvalToken: string): string => `sw:approve:${approvalToken}`,
  toolPin: (serverSlug: string, toolName: string): string =>
    `sw:toolpin:${serverSlug}:${toolName}`,
} as const;

export const JSONRPC_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  POLICY_OR_DLP_BLOCKED: -32003,
  PROMPT_INJECTION: -32004,
  APPROVAL_REQUIRED: -32010,
  HITL_TOKEN_INVALID: -32011,
} as const;

export const GENESIS_HASH = "0".repeat(64);

export const SUPPORTED_MCP_PROTOCOLS = ["2026-07-28", "2025-03-26"] as const;
