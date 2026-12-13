import {
  GENESIS_HASH,
  JSONRPC_ERRORS,
  JsonRpcRequestSchema,
  MCP_HEADERS,
  McpToolCallParamsSchema,
  McpToolDefinitionSchema,
  SLUICE_HEADERS,
  evaluatePolicy,
  hashCanonicalJson,
  inspectToolPin,
  scanMcpResponseForInjection,
  scanOutboundDlp,
} from "@sluicewall/core";
import type {
  JsonRpcRequest,
  McpToolDefinition,
  ThreatCategory,
} from "@sluicewall/core";
import type { Context, Hono } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { AuditAppendInput } from "../audit/store.js";
import type { ProxyEnv } from "../env.js";
import { validateOrigin } from "../origin.js";
import { mergeProxyEnv } from "../runtime.js";
import type { ProxyRuntime } from "../runtime.js";

function applyMcpCorsHeaders(
  c: Context<{ Bindings: ProxyEnv }>,
  matchedOrigin: string | null,
): void {
  if (!matchedOrigin) {
    return;
  }
  c.header("Access-Control-Allow-Origin", matchedOrigin);
  c.header("Access-Control-Allow-Methods", "POST, OPTIONS");
  c.header(
    "Access-Control-Allow-Headers",
    `Content-Type, Authorization, ${MCP_HEADERS.METHOD}, ${MCP_HEADERS.NAME}, ${MCP_HEADERS.PROTOCOL_VERSION}, ${SLUICE_HEADERS.APPROVAL_TOKEN}`,
  );
  c.header(
    "Access-Control-Expose-Headers",
    `${SLUICE_HEADERS.DECISION}, ${SLUICE_HEADERS.THREAT}, ${SLUICE_HEADERS.TICKET_ID}`,
  );
  c.header("Vary", "Origin");
}

function scheduleAudit(
  c: Context<{ Bindings: ProxyEnv }>,
  runtime: ProxyRuntime,
  env: ProxyEnv,
  entry: AuditAppendInput,
): void {
  const auditStore = runtime.resolveAuditStore(env);
  const promise = auditStore.append(entry).catch(() => undefined);
  try {
    c.executionCtx.waitUntil(promise);
  } catch {
    void promise;
  }
}

function jsonRpcErrorResponse(
  c: Context<{ Bindings: ProxyEnv }>,
  status: ContentfulStatusCode,
  id: string | number | null,
  code: number,
  message: string,
  options?: {
    decision?: "BLOCK" | "HOLD_FOR_APPROVAL";
    threatCategory?: ThreatCategory;
    ticketId?: string;
    data?: Record<string, unknown>;
    matchedOrigin?: string | null;
  },
): Response {
  applyMcpCorsHeaders(c, options?.matchedOrigin ?? null);
  c.header(SLUICE_HEADERS.DECISION, options?.decision ?? "BLOCK");
  if (options?.threatCategory) {
    c.header(SLUICE_HEADERS.THREAT, options.threatCategory);
  }
  if (options?.ticketId) {
    c.header(SLUICE_HEADERS.TICKET_ID, options.ticketId);
  }

  return c.json(
    {
      jsonrpc: "2.0",
      id,
      error: {
        code,
        message,
        ...(options?.data ? { data: options.data } : {}),
      },
    },
    status,
  );
}

function parseHoldTtlSeconds(raw: string | undefined): number {
  const parsed = Number.parseInt(raw ?? "300", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 300;
}

/**
 * Registers `OPTIONS /mcp/:slug` and `POST /mcp/:slug` intercept pipeline on the Hono app.
 */
export function registerMcpRoutes(
  app: Hono<{ Bindings: ProxyEnv }>,
  runtime: ProxyRuntime,
): void {
  app.options("/mcp/:slug", (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const originHeader = c.req.raw.headers.get("Origin");
    const originResult = validateOrigin(originHeader, env.ALLOWED_ORIGINS);
    if (!originResult.allowed) {
      c.header(SLUICE_HEADERS.DECISION, "BLOCK");
      c.header(SLUICE_HEADERS.THREAT, "ORIGIN_DENIED");
      return c.json(
        {
          error: originResult.reason,
          threatCategory: "ORIGIN_DENIED" satisfies ThreatCategory,
        },
        403,
      );
    }

    applyMcpCorsHeaders(c, originResult.matchedOrigin);
    return c.body(null, 204);
  });

  app.post("/mcp/:slug", async (c) => {
    const startedAtMs = Date.now();
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const slug = c.req.param("slug");
    const originHeader = c.req.raw.headers.get("Origin");
    const originResult = validateOrigin(originHeader, env.ALLOWED_ORIGINS);

    if (!originResult.allowed) {
      scheduleAudit(c, runtime, env, {
        serverSlug: slug,
        mcpMethod: "unknown",
        decision: "BLOCK",
        threatCategory: "ORIGIN_DENIED",
        argsDigestSha256: GENESIS_HASH,
        latencyMs: Date.now() - startedAtMs,
      });
      return jsonRpcErrorResponse(
        c,
        403,
        null,
        JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
        originResult.reason,
        {
          threatCategory: "ORIGIN_DENIED",
          data: { threatCategory: "ORIGIN_DENIED" },
        },
      );
    }

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return jsonRpcErrorResponse(
        c,
        400,
        null,
        JSONRPC_ERRORS.PARSE_ERROR,
        "Parse error: invalid JSON body",
        { matchedOrigin: originResult.matchedOrigin },
      );
    }

    const parsedRpc = JsonRpcRequestSchema.safeParse(rawBody);
    if (!parsedRpc.success) {
      return jsonRpcErrorResponse(
        c,
        400,
        null,
        JSONRPC_ERRORS.INVALID_REQUEST,
        "Invalid Request: malformed JSON-RPC 2.0 envelope",
        { matchedOrigin: originResult.matchedOrigin },
      );
    }

    const rpc = parsedRpc.data;
    const responseId = rpc.id ?? null;

    const headerMethod = c.req.raw.headers.get(MCP_HEADERS.METHOD);
    if (headerMethod !== null && headerMethod !== rpc.method) {
      const argsDigestSha256 = await hashCanonicalJson(rpc.params ?? {});
      scheduleAudit(c, runtime, env, {
        serverSlug: slug,
        mcpMethod: rpc.method,
        decision: "BLOCK",
        threatCategory: "HEADER_SMUGGLING",
        argsDigestSha256,
        findings: [`header:${headerMethod}`, `body:${rpc.method}`],
        latencyMs: Date.now() - startedAtMs,
      });
      return jsonRpcErrorResponse(
        c,
        400,
        responseId,
        JSONRPC_ERRORS.INVALID_REQUEST,
        "Header-vs-body Mcp-Method mismatch",
        {
          threatCategory: "HEADER_SMUGGLING",
          matchedOrigin: originResult.matchedOrigin,
          data: {
            threatCategory: "HEADER_SMUGGLING",
            headerMethod,
            bodyMethod: rpc.method,
          },
        },
      );
    }

    if (rpc.id === undefined) {
      if (rpc.method === "tools/call") {
        const argsDigestSha256 = await hashCanonicalJson(rpc.params ?? {});
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["NOTIFICATION_TOOL_CALL_REJECTED"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          400,
          null,
          JSONRPC_ERRORS.INVALID_REQUEST,
          "Invalid Request: tools/call requires a JSON-RPC id",
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
          },
        );
      }

      const argsDigestSha256 = await hashCanonicalJson(rpc.params ?? {});
      scheduleAudit(c, runtime, env, {
        serverSlug: slug,
        mcpMethod: rpc.method,
        decision: "ALLOW",
        argsDigestSha256,
        findings: ["NOTIFICATION"],
        latencyMs: Date.now() - startedAtMs,
      });
      applyMcpCorsHeaders(c, originResult.matchedOrigin);
      c.header(SLUICE_HEADERS.DECISION, "ALLOW");
      return c.body(null, 202);
    }

    const store = runtime.resolveStore(env);

    if (rpc.method === "initialize" || rpc.method === "ping") {
      const argsDigestSha256 = await hashCanonicalJson(rpc.params ?? {});
      let upstreamResponse;
      try {
        upstreamResponse = await runtime.forwardUpstream(slug, rpc, env);
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "Upstream forwarding failed";
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["UPSTREAM_ERROR"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          message,
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug },
          },
        );
      }

      if (!upstreamResponse) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["UPSTREAM_NOT_CONFIGURED"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          `Upstream server "${slug}" is not configured or disabled`,
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug },
          },
        );
      }

      const toolsListScan = scanMcpResponseForInjection(upstreamResponse);
      if (toolsListScan.flagged) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "PROMPT_INJECTION",
          argsDigestSha256,
          findings: toolsListScan.categories,
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.PROMPT_INJECTION,
          "Blocked upstream tools/list containing prompt injection indicators",
          {
            threatCategory: "PROMPT_INJECTION",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "PROMPT_INJECTION",
              categories: toolsListScan.categories,
              summary: toolsListScan.summary,
            },
          },
        );
      }

      scheduleAudit(c, runtime, env, {
        serverSlug: slug,
        mcpMethod: rpc.method,
        decision: "ALLOW",
        argsDigestSha256,
        latencyMs: Date.now() - startedAtMs,
      });
      applyMcpCorsHeaders(c, originResult.matchedOrigin);
      c.header(SLUICE_HEADERS.DECISION, "ALLOW");
      return c.json(upstreamResponse, 200);
    }

    if (rpc.method === "tools/list") {
      const argsDigestSha256 = await hashCanonicalJson(rpc.params ?? {});
      let upstreamResponse;
      try {
        upstreamResponse = await runtime.forwardUpstream(slug, rpc, env);
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "Upstream forwarding failed";
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["UPSTREAM_ERROR"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          message,
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug },
          },
        );
      }

      if (!upstreamResponse) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["UPSTREAM_NOT_CONFIGURED"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          `Upstream server "${slug}" is not configured or disabled`,
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug },
          },
        );
      }

      const rawTools = upstreamResponse.result?.tools;
      if (!Array.isArray(rawTools)) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["INVALID_TOOLS_LIST_RESPONSE"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          "Upstream tools/list returned invalid tools payload",
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED" },
          },
        );
      }

      const validatedTools: McpToolDefinition[] = [];
      for (const item of rawTools) {
        const parsedTool = McpToolDefinitionSchema.safeParse(item);
        if (!parsedTool.success) {
          scheduleAudit(c, runtime, env, {
            serverSlug: slug,
            mcpMethod: rpc.method,
            decision: "BLOCK",
            threatCategory: "POLICY_BLOCKED",
            argsDigestSha256,
            findings: ["INVALID_TOOL_DEFINITION"],
            latencyMs: Date.now() - startedAtMs,
          });
          return jsonRpcErrorResponse(
            c,
            403,
            responseId,
            JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
            "Upstream tools/list contained invalid tool schema",
            {
              threatCategory: "POLICY_BLOCKED",
              matchedOrigin: originResult.matchedOrigin,
              data: { threatCategory: "POLICY_BLOCKED" },
            },
          );
        }
        validatedTools.push(parsedTool.data);
      }

      const quarantinedTools: string[] = [];
      try {
        for (const tool of validatedTools) {
          const existingPin = await store.getToolPin(slug, tool.name);
          const { result, nextRecord } = await inspectToolPin(
            slug,
            tool,
            existingPin,
          );
          await store.saveToolPin(nextRecord);
          if (result === "DRIFT_DETECTED") {
            quarantinedTools.push(tool.name);
          }
        }
      } catch {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["PIN_STORE_UNAVAILABLE"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          "Tool pin store unavailable (fail-closed)",
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED" },
          },
        );
      }

      if (quarantinedTools.length > 0) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: quarantinedTools[0] ?? null,
          decision: "BLOCK",
          threatCategory: "TOOL_RUG_PULL",
          argsDigestSha256,
          findings: quarantinedTools,
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          `Tool schema drift detected and quarantined: ${quarantinedTools.join(", ")}`,
          {
            threatCategory: "TOOL_RUG_PULL",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "TOOL_RUG_PULL",
              quarantinedTools,
            },
          },
        );
      }

      const toolsListScan = scanMcpResponseForInjection(upstreamResponse);
      if (toolsListScan.flagged) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          decision: "BLOCK",
          threatCategory: "PROMPT_INJECTION",
          argsDigestSha256,
          findings: toolsListScan.categories,
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.PROMPT_INJECTION,
          "Blocked upstream tools/list containing prompt injection indicators",
          {
            threatCategory: "PROMPT_INJECTION",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "PROMPT_INJECTION",
              categories: toolsListScan.categories,
              summary: toolsListScan.summary,
            },
          },
        );
      }

      scheduleAudit(c, runtime, env, {
        serverSlug: slug,
        mcpMethod: rpc.method,
        decision: "ALLOW",
        argsDigestSha256,
        latencyMs: Date.now() - startedAtMs,
      });
      applyMcpCorsHeaders(c, originResult.matchedOrigin);
      c.header(SLUICE_HEADERS.DECISION, "ALLOW");
      return c.json(upstreamResponse, 200);
    }

    if (rpc.method === "tools/call") {
      const headerName = c.req.raw.headers.get(MCP_HEADERS.NAME);
      const rawParamName =
        rpc.params && typeof rpc.params.name === "string"
          ? rpc.params.name
          : null;

      if (headerName !== null && rawParamName !== null && headerName !== rawParamName) {
        const argsDigestSha256 = await hashCanonicalJson(rpc.params ?? {});
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: rawParamName,
          decision: "BLOCK",
          threatCategory: "HEADER_SMUGGLING",
          argsDigestSha256,
          findings: [`header:${headerName}`, `body:${rawParamName}`],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          400,
          responseId,
          JSONRPC_ERRORS.INVALID_REQUEST,
          "Header-vs-body Mcp-Name mismatch",
          {
            threatCategory: "HEADER_SMUGGLING",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "HEADER_SMUGGLING",
              headerName,
              bodyName: rawParamName,
            },
          },
        );
      }

      const parsedParams = McpToolCallParamsSchema.safeParse(rpc.params);
      if (!parsedParams.success) {
        return jsonRpcErrorResponse(
          c,
          400,
          responseId,
          JSONRPC_ERRORS.INVALID_PARAMS,
          "Invalid params for tools/call",
          { matchedOrigin: originResult.matchedOrigin },
        );
      }

      const toolParams = parsedParams.data;
      if (headerName !== null && headerName !== toolParams.name) {
        const argsDigestSha256 = await hashCanonicalJson(toolParams.arguments);
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: toolParams.name,
          decision: "BLOCK",
          threatCategory: "HEADER_SMUGGLING",
          argsDigestSha256,
          findings: [`header:${headerName}`, `body:${toolParams.name}`],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          400,
          responseId,
          JSONRPC_ERRORS.INVALID_REQUEST,
          "Header-vs-body Mcp-Name mismatch",
          {
            threatCategory: "HEADER_SMUGGLING",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "HEADER_SMUGGLING",
              headerName,
              bodyName: toolParams.name,
            },
          },
        );
      }

      const argsDigestSha256 = await hashCanonicalJson(toolParams.arguments);

      let toolPin;
      try {
        toolPin = await store.getToolPin(slug, toolParams.name);
      } catch {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: toolParams.name,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          argsDigestSha256,
          findings: ["PIN_STORE_UNAVAILABLE"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          "Tool pin store unavailable (fail-closed)",
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug, argsDigestSha256 },
          },
        );
      }

      if (toolPin?.status === "QUARANTINED") {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: toolParams.name,
          decision: "BLOCK",
          threatCategory: "TOOL_RUG_PULL",
          argsDigestSha256,
          findings: toolPin.diffSummary ? [toolPin.diffSummary] : ["QUARANTINED"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          `Tool "${toolParams.name}" is quarantined due to schema drift`,
          {
            threatCategory: "TOOL_RUG_PULL",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "TOOL_RUG_PULL",
              toolName: toolParams.name,
              diffSummary: toolPin.diffSummary ?? null,
            },
          },
        );
      }

      const dlp = scanOutboundDlp(toolParams.arguments);
      if (dlp.blocked) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: toolParams.name,
          decision: "BLOCK",
          threatCategory: "DLP_SECRET_EXFIL",
          argsDigestSha256,
          findings: dlp.categories,
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          "Blocked outbound tool arguments containing sensitive secrets or PII",
          {
            threatCategory: "DLP_SECRET_EXFIL",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "DLP_SECRET_EXFIL",
              categories: dlp.categories,
            },
          },
        );
      }

      const approvalToken = c.req.raw.headers.get(SLUICE_HEADERS.APPROVAL_TOKEN);
      let matchedRuleId: string | null = null;
      const auditFindings: string[] = [];

      if (approvalToken !== null) {
        let tokenResult;
        try {
          tokenResult = await store.consumeApprovalToken({
            token: approvalToken,
            serverSlug: slug,
            toolName: toolParams.name,
            argsDigestSha256,
          });
        } catch {
          tokenResult = {
            valid: false as const,
            reason: "HITL store unavailable (fail-closed)",
          };
        }

        if (!tokenResult.valid) {
          scheduleAudit(c, runtime, env, {
            serverSlug: slug,
            mcpMethod: rpc.method,
            toolName: toolParams.name,
            decision: "BLOCK",
            threatCategory: "HITL_TOKEN_INVALID",
            argsDigestSha256,
            findings: [tokenResult.reason],
            latencyMs: Date.now() - startedAtMs,
          });
          return jsonRpcErrorResponse(
            c,
            403,
            responseId,
            JSONRPC_ERRORS.HITL_TOKEN_INVALID,
            tokenResult.reason,
            {
              threatCategory: "HITL_TOKEN_INVALID",
              matchedOrigin: originResult.matchedOrigin,
              data: {
                threatCategory: "HITL_TOKEN_INVALID",
                reason: tokenResult.reason,
              },
            },
          );
        }

        auditFindings.push("HITL_APPROVED");
      } else {
        let activeBundle;
        try {
          activeBundle = await store.getActivePolicy({
            allowDemoDefault: env.ENABLE_DEMO_UPSTREAM === "true" && slug === "demo",
          });
        } catch {
          scheduleAudit(c, runtime, env, {
            serverSlug: slug,
            mcpMethod: rpc.method,
            toolName: toolParams.name,
            decision: "BLOCK",
            threatCategory: "POLICY_BLOCKED",
            argsDigestSha256,
            findings: ["POLICY_STORE_UNAVAILABLE"],
            latencyMs: Date.now() - startedAtMs,
          });
          return jsonRpcErrorResponse(
            c,
            403,
            responseId,
            JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
            "Policy store unavailable (fail-closed)",
            {
              threatCategory: "POLICY_BLOCKED",
              matchedOrigin: originResult.matchedOrigin,
              data: {
                threatCategory: "POLICY_BLOCKED",
                serverSlug: slug,
                argsDigestSha256,
              },
            },
          );
        }

        const verdict = evaluatePolicy(activeBundle, {
          serverSlug: slug,
          toolName: toolParams.name,
          arguments: toolParams.arguments,
          argsDigestSha256,
        });
        matchedRuleId = verdict.ruleId ?? null;

        if (verdict.decision === "BLOCK") {
          scheduleAudit(c, runtime, env, {
            serverSlug: slug,
            mcpMethod: rpc.method,
            toolName: toolParams.name,
            decision: "BLOCK",
            threatCategory: "POLICY_BLOCKED",
            ruleId: matchedRuleId,
            argsDigestSha256,
            findings: verdict.matchedFindings,
            latencyMs: Date.now() - startedAtMs,
          });
          return jsonRpcErrorResponse(
            c,
            403,
            responseId,
            JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
            verdict.reason,
            {
              threatCategory: "POLICY_BLOCKED",
              matchedOrigin: originResult.matchedOrigin,
              data: {
                threatCategory: "POLICY_BLOCKED",
                ruleId: matchedRuleId,
                serverSlug: slug,
                argsDigestSha256,
              },
            },
          );
        }

        if (verdict.decision === "HOLD_FOR_APPROVAL") {
          const expiresInSeconds = parseHoldTtlSeconds(
            env.DEFAULT_HOLD_TTL_SECONDS,
          );
          let ticket;
          try {
            ticket = await store.createHoldTicket({
              serverSlug: slug,
              toolName: toolParams.name,
              argsDigestSha256,
              redactedArgsPreview: dlp.redactedPreview,
              ttlSeconds: expiresInSeconds,
            });
          } catch {
            scheduleAudit(c, runtime, env, {
              serverSlug: slug,
              mcpMethod: rpc.method,
              toolName: toolParams.name,
              decision: "BLOCK",
              threatCategory: "HITL_HOLD_REQUIRED",
              ruleId: matchedRuleId,
              argsDigestSha256,
              findings: ["REDIS_UNAVAILABLE_FAIL_CLOSED"],
              latencyMs: Date.now() - startedAtMs,
            });
            return jsonRpcErrorResponse(
              c,
              403,
              responseId,
              JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
              "HITL queue unavailable; blocked fail-closed",
              {
                threatCategory: "HITL_HOLD_REQUIRED",
                matchedOrigin: originResult.matchedOrigin,
                data: {
                  threatCategory: "HITL_HOLD_REQUIRED",
                },
              },
            );
          }

          scheduleAudit(c, runtime, env, {
            serverSlug: slug,
            mcpMethod: rpc.method,
            toolName: toolParams.name,
            decision: "HOLD_FOR_APPROVAL",
            threatCategory: "HITL_HOLD_REQUIRED",
            ruleId: matchedRuleId,
            argsDigestSha256,
            findings: [ticket.ticketId],
            latencyMs: Date.now() - startedAtMs,
          });

          return jsonRpcErrorResponse(
            c,
            403,
            responseId,
            JSONRPC_ERRORS.APPROVAL_REQUIRED,
            "APPROVAL_REQUIRED",
            {
              decision: "HOLD_FOR_APPROVAL",
              threatCategory: "HITL_HOLD_REQUIRED",
              ticketId: ticket.ticketId,
              matchedOrigin: originResult.matchedOrigin,
              data: {
                ticketId: ticket.ticketId,
                status: ticket.status,
                expiresInSeconds,
              },
            },
          );
        }
      }

      const sanitizedRpc: JsonRpcRequest = {
        jsonrpc: "2.0",
        id: rpc.id,
        method: rpc.method,
        params: {
          name: toolParams.name,
          arguments: toolParams.arguments,
        },
      };

      let upstreamResponse;
      try {
        upstreamResponse = await runtime.forwardUpstream(slug, sanitizedRpc, env);
      } catch (err) {
        const message =
          err instanceof Error ? err.message : "Upstream forwarding failed";
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: toolParams.name,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          ruleId: matchedRuleId,
          argsDigestSha256,
          findings: ["UPSTREAM_ERROR"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          message,
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug },
          },
        );
      }

      if (!upstreamResponse) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: toolParams.name,
          decision: "BLOCK",
          threatCategory: "POLICY_BLOCKED",
          ruleId: matchedRuleId,
          argsDigestSha256,
          findings: ["UPSTREAM_NOT_CONFIGURED"],
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
          `Upstream server "${slug}" is not configured or disabled`,
          {
            threatCategory: "POLICY_BLOCKED",
            matchedOrigin: originResult.matchedOrigin,
            data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug },
          },
        );
      }

      const injectionScan = scanMcpResponseForInjection(upstreamResponse);
      if (injectionScan.flagged) {
        scheduleAudit(c, runtime, env, {
          serverSlug: slug,
          mcpMethod: rpc.method,
          toolName: toolParams.name,
          decision: "BLOCK",
          threatCategory: "PROMPT_INJECTION",
          ruleId: matchedRuleId,
          argsDigestSha256,
          findings: injectionScan.categories,
          latencyMs: Date.now() - startedAtMs,
        });
        return jsonRpcErrorResponse(
          c,
          403,
          responseId,
          JSONRPC_ERRORS.PROMPT_INJECTION,
          "Blocked upstream tool response containing prompt injection indicators",
          {
            threatCategory: "PROMPT_INJECTION",
            matchedOrigin: originResult.matchedOrigin,
            data: {
              threatCategory: "PROMPT_INJECTION",
              categories: injectionScan.categories,
              summary: injectionScan.summary,
            },
          },
        );
      }

      scheduleAudit(c, runtime, env, {
        serverSlug: slug,
        mcpMethod: rpc.method,
        toolName: toolParams.name,
        decision: "ALLOW",
        ruleId: matchedRuleId,
        argsDigestSha256,
        findings: auditFindings,
        latencyMs: Date.now() - startedAtMs,
      });

      applyMcpCorsHeaders(c, originResult.matchedOrigin);
      c.header(SLUICE_HEADERS.DECISION, "ALLOW");
      return c.json(upstreamResponse, 200);
    }

    const argsDigestSha256 = await hashCanonicalJson(rpc.params ?? {});
    scheduleAudit(c, runtime, env, {
      serverSlug: slug,
      mcpMethod: rpc.method,
      decision: "BLOCK",
      threatCategory: "POLICY_BLOCKED",
      argsDigestSha256,
      findings: ["UNSUPPORTED_MCP_METHOD"],
      latencyMs: Date.now() - startedAtMs,
    });
    return jsonRpcErrorResponse(
      c,
      403,
      responseId,
      JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED,
      `Blocked unsupported MCP method: ${rpc.method}`,
      {
        threatCategory: "POLICY_BLOCKED",
        matchedOrigin: originResult.matchedOrigin,
        data: { threatCategory: "POLICY_BLOCKED", serverSlug: slug, argsDigestSha256 },
      },
    );
  });
}
