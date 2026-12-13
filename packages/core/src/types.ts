import { z } from "zod";

export const JsonRpcRequestSchema = z.object({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  method: z.string().min(1).max(128),
  params: z.record(z.string(), z.unknown()).optional(),
});
export type JsonRpcRequest = z.infer<typeof JsonRpcRequestSchema>;

export const McpToolCallParamsSchema = z
  .object({
    name: z.string().min(1).max(256),
    arguments: z.record(z.string(), z.unknown()).optional().default({}),
  })
  .strict();
export type McpToolCallParams = z.infer<typeof McpToolCallParamsSchema>;

export type PolicyAction = "ALLOW" | "BLOCK" | "HOLD_FOR_APPROVAL";

export const PolicyRuleSchema = z.object({
  id: z.string().min(1),
  description: z.string().min(1),
  serverPattern: z.string().default("*"),
  toolPattern: z.string().min(1),
  argRegexBlock: z.string().optional(),
  action: z.enum(["ALLOW", "BLOCK", "HOLD_FOR_APPROVAL"]),
  priority: z.number().int().default(100),
});
export type PolicyRule = z.infer<typeof PolicyRuleSchema>;

export const PolicyBundleSchema = z.object({
  version: z.literal("1.0"),
  defaultAction: z.enum(["ALLOW", "BLOCK", "HOLD_FOR_APPROVAL"]).default("BLOCK"),
  rules: z.array(PolicyRuleSchema),
});
export type PolicyBundle = z.infer<typeof PolicyBundleSchema>;

export type ThreatCategory =
  | "ORIGIN_DENIED"
  | "HEADER_SMUGGLING"
  | "TOOL_RUG_PULL"
  | "POLICY_BLOCKED"
  | "DLP_SECRET_EXFIL"
  | "PROMPT_INJECTION"
  | "HITL_HOLD_REQUIRED"
  | "HITL_DENIED"
  | "HITL_TOKEN_INVALID";

export interface FirewallVerdict {
  decision: PolicyAction;
  ruleId?: string;
  threatCategory?: ThreatCategory;
  reason: string;
  matchedFindings: string[];
  argsDigestSha256: string;
}

export const McpToolDefinitionSchema = z.object({
  name: z.string().min(1).max(256),
  description: z.string().optional().default(""),
  inputSchema: z.record(z.string(), z.unknown()).optional().default({}),
});
export type McpToolDefinition = z.infer<typeof McpToolDefinitionSchema>;

export type HitlTicketStatus = "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";

export interface HitlTicket {
  ticketId: string;
  serverSlug: string;
  toolName: string;
  argsDigestSha256: string;
  redactedArgsPreview: string;
  status: HitlTicketStatus;
  createdAtIso: string;
  expiresAtIso: string;
}

export interface ApprovalTokenGrant {
  approvalToken: string;
  ticketId: string;
  serverSlug: string;
  toolName: string;
  argsDigestSha256: string;
  expiresAtIso: string;
}

export interface AuditEventRecord {
  id: string;
  seq: number;
  serverSlug: string;
  mcpMethod: string;
  toolName: string | null;
  decision: PolicyAction;
  threatCategory: ThreatCategory | null;
  ruleId: string | null;
  argsDigestSha256: string;
  findings: string[];
  latencyMs: number;
  prevHash: string;
  entryHash: string;
  createdAtIso: string;
}

export type AuditChainVerificationResult =
  | {
      valid: true;
      totalEntries: number;
      headHash: string;
    }
  | {
      valid: false;
      brokenAtSeq: number;
      expectedHash: string;
      actualHash: string;
    };
