import {
  DEFAULT_DEMO_POLICY_BUNDLE,
  JSONRPC_ERRORS,
  JsonRpcRequestSchema,
  PolicyBundleSchema,
  SLUICE_HEADERS,
  SUPPORTED_MCP_PROTOCOLS,
  sha256Hex,
  validateSafeRegex,
} from "@sluicewall/core";
import type { PolicyAction, ThreatCategory } from "@sluicewall/core";
import type { Context, Hono } from "hono";
import type { ProxyEnv } from "../env.js";
import { HitlTicketError } from "../hitl/queue.js";
import { validateOrigin } from "../origin.js";
import { mergeProxyEnv } from "../runtime.js";
import type { ProxyRuntime } from "../runtime.js";

const textEncoder = new TextEncoder();

function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = textEncoder.encode(a);
  const bBytes = textEncoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;

  for (let i = 0; i < maxLen; i++) {
    const aVal = aBytes[i] ?? 0;
    const bVal = bBytes[i] ?? 0;
    diff |= aVal ^ bVal;
  }

  return diff === 0;
}

function applyApiCorsHeaders(
  c: Context<{ Bindings: ProxyEnv }>,
  matchedOrigin: string | null,
): void {
  if (!matchedOrigin) {
    return;
  }
  c.header("Access-Control-Allow-Origin", matchedOrigin);
  c.header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS");
  c.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  c.header("Vary", "Origin");
}

function parseBearerToken(authHeader: string | null): string | null {
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return null;
  }
  const token = authHeader.slice("Bearer ".length).trim();
  return token.length > 0 ? token : null;
}

function isPolicyAction(value: string): value is PolicyAction {
  return (
    value === "ALLOW" || value === "BLOCK" || value === "HOLD_FOR_APPROVAL"
  );
}

function isPublicDemoMode(env: ProxyEnv): boolean {
  return (
    env.ENABLE_DEMO_UPSTREAM === "true" && env.DEMO_PUBLIC_ACCESS === "true"
  );
}

async function deriveDemoSessionToken(adminToken: string): Promise<string> {
  const digest = await sha256Hex(`${adminToken}|sluicewall-public-demo-v1`);
  return `sw_demo_${digest.slice(0, 40)}`;
}

/**
 * Registers `/health`, `/demo-mcp`, `/demo/session`, and Bearer-protected `/api/*` management routes.
 */
export function registerApiRoutes(
  app: Hono<{ Bindings: ProxyEnv }>,
  runtime: ProxyRuntime,
): void {
  app.get("/health", (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const originHeader = c.req.raw.headers.get("Origin");
    if (originHeader !== null) {
      const originResult = validateOrigin(originHeader, env.ALLOWED_ORIGINS);
      if (originResult.allowed) {
        applyApiCorsHeaders(c, originResult.matchedOrigin);
      }
    }
    return c.json({
      status: "ok",
      protocol: SUPPORTED_MCP_PROTOCOLS[0],
      version: "1.0.0",
      ...(isPublicDemoMode(env) ? { demoMode: true } : {}),
    });
  });

  app.options("/demo/session", (c) => {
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
    applyApiCorsHeaders(c, originResult.matchedOrigin);
    return c.body(null, 204);
  });

  app.post("/demo/session", async (c) => {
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
    applyApiCorsHeaders(c, originResult.matchedOrigin);

    const expectedToken = env.ADMIN_API_TOKEN?.trim() ?? "";
    if (!isPublicDemoMode(env) || expectedToken.length === 0) {
      return c.json({ error: "Public demo mode is disabled" }, 404);
    }

    const demoToken = await deriveDemoSessionToken(expectedToken);
    return c.json({
      demoMode: true,
      demoToken,
    });
  });

  const enforceAdminAccess = async (
    c: Context<{ Bindings: ProxyEnv }>,
  ): Promise<Response | null> => {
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

    applyApiCorsHeaders(c, originResult.matchedOrigin);

    if (c.req.method === "OPTIONS") {
      return c.body(null, 204);
    }

    const expectedToken = env.ADMIN_API_TOKEN?.trim() ?? "";
    const providedToken = parseBearerToken(
      c.req.raw.headers.get("Authorization"),
    );

    if (expectedToken.length === 0 || providedToken === null) {
      return c.json({ error: "Unauthorized" }, 401);
    }

    const matchesAdmin = constantTimeEqual(providedToken, expectedToken);
    let matchesDemo = false;
    if (!matchesAdmin && isPublicDemoMode(env)) {
      const expectedDemoToken = await deriveDemoSessionToken(expectedToken);
      matchesDemo = constantTimeEqual(providedToken, expectedDemoToken);
    }

    if (!matchesAdmin && !matchesDemo) {
      return c.json({ error: "Unauthorized" }, 401);
    }

    return null;
  };

  app.options("/demo-mcp", async (c) => {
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
    applyApiCorsHeaders(c, originResult.matchedOrigin);
    return c.body(null, 204);
  });

  app.post("/demo-mcp", async (c) => {
    const authFailure = await enforceAdminAccess(c);
    if (authFailure) {
      return authFailure;
    }

    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    if (env.ENABLE_DEMO_UPSTREAM !== "true") {
      return c.json({ error: "Demo upstream is disabled" }, 404);
    }

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json(
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: JSONRPC_ERRORS.PARSE_ERROR,
            message: "Parse error: invalid JSON body",
          },
        },
        400,
      );
    }

    const parsed = JsonRpcRequestSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: JSONRPC_ERRORS.INVALID_REQUEST,
            message: "Invalid Request: malformed JSON-RPC 2.0 envelope",
          },
        },
        400,
      );
    }

    if (parsed.data.id === undefined) {
      return c.body(null, 202);
    }

    return c.json(runtime.demoServer.handleJsonRpc(parsed.data), 200);
  });

  app.use("/api/*", async (c, next) => {
    const authFailure = await enforceAdminAccess(c);
    if (authFailure) {
      return authFailure;
    }
    await next();
  });

  app.get("/api/approvals", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);
    const tickets = await store.listHoldTickets();
    return c.json({ tickets });
  });

  app.post("/api/approvals/:ticketId/approve", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);
    const ticketId = c.req.param("ticketId");

    try {
      const { ticket, grant } = await store.approveHoldTicket(ticketId, 120);
      return c.json({
        ticket,
        approvalToken: grant.approvalToken,
        expiresAtIso: grant.expiresAtIso,
      });
    } catch (err) {
      if (err instanceof HitlTicketError) {
        return c.json(
          { error: err.message },
          err.code === "NOT_FOUND" ? 404 : 409,
        );
      }
      throw err;
    }
  });

  app.post("/api/approvals/:ticketId/deny", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);
    const auditStore = runtime.resolveAuditStore(env);
    const ticketId = c.req.param("ticketId");

    try {
      const ticket = await store.denyHoldTicket(ticketId);
      await auditStore.append({
        serverSlug: ticket.serverSlug,
        mcpMethod: "tools/call",
        toolName: ticket.toolName,
        decision: "BLOCK",
        threatCategory: "HITL_DENIED",
        argsDigestSha256: ticket.argsDigestSha256,
        findings: [ticket.ticketId],
      });
      return c.json({ ticket });
    } catch (err) {
      if (err instanceof HitlTicketError) {
        return c.json(
          { error: err.message },
          err.code === "NOT_FOUND" ? 404 : 409,
        );
      }
      throw err;
    }
  });

  app.get("/api/tools", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);
    const tools = await store.listToolPins();
    return c.json({ tools });
  });

  app.post("/api/tools/:slug/:toolName/repin", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);
    const slug = c.req.param("slug");
    const toolName = c.req.param("toolName");

    const latestTool =
      slug === "demo"
        ? runtime.demoServer.getTools().find((t) => t.name === toolName)
        : undefined;

    let tool;
    try {
      tool = await store.repinTool(slug, toolName, latestTool);
    } catch {
      return c.json({ error: "Tool pin store unavailable (fail-closed)" }, 503);
    }
    if (!tool) {
      return c.json({ error: `Tool pin "${slug}/${toolName}" not found` }, 404);
    }

    return c.json({ tool });
  });

  app.get("/api/policy", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);
    const bundle = await store.getActivePolicy({
      allowDemoDefault: env.ENABLE_DEMO_UPSTREAM === "true",
    });
    return c.json(bundle);
  });

  app.put("/api/policy", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    const parsed = PolicyBundleSchema.safeParse(rawBody);
    if (!parsed.success) {
      return c.json(
        {
          error: "Invalid PolicyBundle schema",
          issues: parsed.error.issues,
        },
        400,
      );
    }

    for (const rule of parsed.data.rules) {
      if (rule.argRegexBlock !== undefined) {
        const regexCheck = validateSafeRegex(rule.argRegexBlock);
        if (!regexCheck.valid) {
          return c.json(
            {
              error: `Unsafe or invalid argRegexBlock in rule "${rule.id}": ${regexCheck.reason}`,
            },
            400,
          );
        }
      }
    }

    await store.setActivePolicy(parsed.data);
    return c.json(parsed.data);
  });

  app.get("/api/audit", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const auditStore = runtime.resolveAuditStore(env);

    const limitRaw = c.req.query("limit");
    const offsetRaw = c.req.query("offset");
    const decisionRaw = c.req.query("decision");

    let limit: number | undefined;
    if (limitRaw !== undefined && limitRaw !== "") {
      const parsedLimit = Number.parseInt(limitRaw, 10);
      if (!Number.isFinite(parsedLimit) || parsedLimit <= 0) {
        return c.json({ error: "Invalid limit parameter" }, 400);
      }
      limit = parsedLimit;
    }

    let offset: number | undefined;
    if (offsetRaw !== undefined && offsetRaw !== "") {
      const parsedOffset = Number.parseInt(offsetRaw, 10);
      if (!Number.isFinite(parsedOffset) || parsedOffset < 0) {
        return c.json({ error: "Invalid offset parameter" }, 400);
      }
      offset = parsedOffset;
    }

    let decision: PolicyAction | undefined;
    if (decisionRaw !== undefined && decisionRaw !== "") {
      if (!isPolicyAction(decisionRaw)) {
        return c.json({ error: "Invalid decision filter" }, 400);
      }
      decision = decisionRaw;
    }

    const result = await auditStore.list({ limit, offset, decision });
    return c.json(result);
  });

  app.get("/api/audit/verify", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const auditStore = runtime.resolveAuditStore(env);
    const verdict = await auditStore.verify();
    return c.json(verdict);
  });

  app.get("/api/audit/export.jsonl", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const auditStore = runtime.resolveAuditStore(env);
    const jsonl = await auditStore.exportJsonl();
    return c.text(jsonl, 200, {
      "Content-Type": "text/plain; charset=utf-8",
    });
  });

  app.post("/api/demo/toggle-rugpull", async (c) => {
    let enabled: boolean | undefined;
    const contentLength = c.req.raw.headers.get("Content-Length");
    if (contentLength !== "0") {
      try {
        const text = await c.req.text();
        if (text.trim().length > 0) {
          const parsed = JSON.parse(text) as { enabled?: unknown };
          if (typeof parsed.enabled === "boolean") {
            enabled = parsed.enabled;
          }
        }
      } catch {
        return c.json({ error: "Invalid JSON body" }, 400);
      }
    }

    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    const store = runtime.resolveStore(env);
    if (enabled === undefined) {
      const persisted = await store.getDemoRugPull();
      if (persisted !== null) {
        runtime.demoServer.toggleRugPull(persisted);
      }
    }
    const rugPullEnabled = runtime.demoServer.toggleRugPull(enabled);
    await store.setDemoRugPull(rugPullEnabled);
    return c.json({ rugPullEnabled });
  });

  app.post("/api/demo/reset", async (c) => {
    const env = mergeProxyEnv(c.env, runtime.envOverrides);
    if (env.ENABLE_DEMO_UPSTREAM !== "true") {
      return c.json({ error: "Demo upstream is disabled" }, 404);
    }

    const store = runtime.resolveStore(env);
    runtime.demoServer.toggleRugPull(false);
    await store.setDemoRugPull(false);
    await store.setActivePolicy(DEFAULT_DEMO_POLICY_BUNDLE);

    for (const tool of runtime.demoServer.getTools()) {
      await store.repinTool("demo", tool.name, tool);
    }

    return c.json({
      reset: true,
      rugPullEnabled: false,
      pinnedTools: runtime.demoServer.getTools().length,
    });
  });
}
