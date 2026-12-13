import {
  DEFAULT_DEMO_POLICY_BUNDLE,
  MCP_HEADERS,
  SLUICE_HEADERS,
  SUPPORTED_MCP_PROTOCOLS,
  scanOutboundDlp,
} from "@sluicewall/core";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_PROXY_URL,
  SluiceWallApiError,
  SluiceWallClient,
  resolveDefaultProxyUrl,
} from "../src/api/client.js";
import { validatePolicyJson } from "../src/policy/validate.js";
import { formatApiError } from "../src/components/ui.js";
import {
  ATTACK_SCENARIOS,
  buildSyntheticDlpSecrets,
  executeAttackScenario,
} from "../src/simulators/scenarios.js";
import { COMMAND_CENTER_TABS } from "../src/tabs.js";

interface CapturedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
}

function createMockFetch(
  handler: (req: CapturedRequest) => Response | Promise<Response>,
): { fetcher: typeof fetch; requests: CapturedRequest[] } {
  const requests: CapturedRequest[] = [];

  const fetcher: typeof fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const headersObj: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((value, key) => {
        headersObj[key.toLowerCase()] = value;
      });
    }
    const captured: CapturedRequest = {
      url,
      method: init?.method ?? "GET",
      headers: headersObj,
      body: typeof init?.body === "string" ? init.body : null,
    };
    requests.push(captured);
    return handler(captured);
  };

  return { fetcher, requests };
}

describe("@sluicewall/dashboard Command Center", () => {
  it("resolves canonical headers and protocol versions from @sluicewall/core", () => {
    expect(SLUICE_HEADERS.DECISION).toBe("X-Sluice-Decision");
    expect(SLUICE_HEADERS.APPROVAL_TOKEN).toBe("X-Sluice-Approval-Token");
    expect(SUPPORTED_MCP_PROTOCOLS[0]).toBe("2026-07-28");
  });

  it("defines all 5 Command Center views", () => {
    expect(COMMAND_CENTER_TABS).toHaveLength(5);
    expect(COMMAND_CENTER_TABS.map((t) => t.id)).toEqual([
      "hitl-queue",
      "attack-sim",
      "pinned-tools",
      "policy-editor",
      "audit-ledger",
    ]);
  });

  it("constructs SluiceWallClient URLs, Bearer auth headers, and parses Sluice headers", async () => {
    const { fetcher, requests } = createMockFetch((req) => {
      if (req.url.endsWith("/health")) {
        return new Response(
          JSON.stringify({ status: "ok", protocol: "2026-07-28", version: "1.0.0" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (req.url.endsWith("/mcp/demo")) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: "1",
            error: { code: -32600, message: "Header mismatch" },
          }),
          {
            status: 400,
            headers: {
              "Content-Type": "application/json",
              [SLUICE_HEADERS.DECISION]: "BLOCK",
              [SLUICE_HEADERS.THREAT]: "HEADER_SMUGGLING",
            },
          },
        );
      }
      if (req.url.includes("/api/audit?")) {
        return new Response(JSON.stringify({ events: [], total: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (req.url.endsWith("/api/approvals/t%2F1/approve")) {
        return new Response(JSON.stringify({ error: "Not found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const defaultClient = new SluiceWallClient({ fetcher });
    expect(resolveDefaultProxyUrl()).toBe("http://localhost:8787");
    expect(defaultClient.getBaseUrl()).toBe(DEFAULT_PROXY_URL);
    expect(defaultClient.hasAdminToken()).toBe(false);

    const client = new SluiceWallClient({
      baseUrl: "https://edge.sluicewall.test///",
      adminToken: "admin-secret-token",
      fetcher,
    });
    expect(client.getBaseUrl()).toBe("https://edge.sluicewall.test");
    expect(client.hasAdminToken()).toBe(true);

    const health = await client.getHealth();
    expect(health.protocol).toBe("2026-07-28");
    expect(requests[0]?.url).toBe("https://edge.sluicewall.test/health");
    expect(requests[0]?.headers.authorization).toBeUndefined();

    const mcpRes = await client.callMcpDemo(
      {
        jsonrpc: "2.0",
        id: "1",
        method: "tools/call",
        params: { name: "delete_database", arguments: {} },
      },
      { [MCP_HEADERS.NAME]: "read_docs" },
    );
    expect(mcpRes.status).toBe(400);
    expect(mcpRes.headers).toEqual({
      decision: "BLOCK",
      threat: "HEADER_SMUGGLING",
      ticketId: null,
    });
    expect(requests[1]?.url).toBe("https://edge.sluicewall.test/mcp/demo");
    expect(requests[1]?.headers["mcp-name"]).toBe("read_docs");

    await client.listAudit({ limit: 50, offset: 10, decision: "BLOCK" });
    expect(requests[2]?.url).toBe(
      "https://edge.sluicewall.test/api/audit?limit=50&offset=10&decision=BLOCK",
    );
    expect(requests[2]?.headers.authorization).toBe(
      "Bearer admin-secret-token",
    );

    await expect(client.approveTicket("t/1")).rejects.toBeInstanceOf(
      SluiceWallApiError,
    );
  });

  it("defines RT-01..RT-05 attack simulator scenarios and dynamically builds DLP secrets", async () => {
    expect(ATTACK_SCENARIOS.map((s) => s.id)).toEqual([
      "RT-01",
      "RT-02",
      "RT-03",
      "RT-04",
      "RT-05",
    ]);

    const secrets = buildSyntheticDlpSecrets();
    const dlpResult = scanOutboundDlp({
      token: secrets.githubPat,
      card: secrets.creditCard,
    });
    expect(dlpResult.blocked).toBe(true);
    expect(dlpResult.categories).toContain("GITHUB_PAT");
    expect(dlpResult.categories).toContain("CREDIT_CARD");

    const { fetcher } = createMockFetch((req) => {
      if (req.url.endsWith("/mcp/demo")) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: "rt-01",
            error: { code: -32600, message: "Header mismatch" },
          }),
          {
            status: 400,
            headers: {
              "Content-Type": "application/json",
              [SLUICE_HEADERS.DECISION]: "BLOCK",
              [SLUICE_HEADERS.THREAT]: "HEADER_SMUGGLING",
            },
          },
        );
      }
      return new Response("{}", { status: 404 });
    });

    const client = new SluiceWallClient({ fetcher });
    const rt01 = await executeAttackScenario(client, "RT-01");
    expect(rt01.passed).toBe(true);
    expect(rt01.steps).toHaveLength(1);
    expect(rt01.steps[0]?.threat).toBe("HEADER_SMUGGLING");
  });

  it("validates PolicyBundle JSON with Zod schema and validateSafeRegex", () => {
    const validResult = validatePolicyJson(
      JSON.stringify(DEFAULT_DEMO_POLICY_BUNDLE),
    );
    expect(validResult.valid).toBe(true);

    const invalidJson = validatePolicyJson("{not valid json");
    expect(invalidJson.valid).toBe(false);

    const invalidSchema = validatePolicyJson(
      JSON.stringify({ version: "2.0", rules: [] }),
    );
    expect(invalidSchema.valid).toBe(false);

    const unsafeRegex = validatePolicyJson(
      JSON.stringify({
        version: "1.0",
        defaultAction: "BLOCK",
        rules: [
          {
            id: "bad-regex-rule",
            description: "Contains catastrophic backtracking",
            serverPattern: "*",
            toolPattern: "*",
            argRegexBlock: "(a+)+",
            action: "BLOCK",
            priority: 1,
          },
        ],
      }),
    );
    expect(unsafeRegex.valid).toBe(false);
    if (!unsafeRegex.valid) {
      expect(unsafeRegex.errors[0]).toContain("bad-regex-rule");
    }

    const safeRegex = validatePolicyJson(
      JSON.stringify({
        version: "1.0",
        defaultAction: "BLOCK",
        rules: [
          {
            id: "safe-regex-rule",
            description: "Blocks drop table",
            serverPattern: "*",
            toolPattern: "*",
            argRegexBlock: "drop\\s+table",
            action: "BLOCK",
            priority: 1,
          },
        ],
      }),
    );
    expect(safeRegex.valid).toBe(true);
  });

  it("formats API errors into plain-language guidance without hiding technical detail", () => {
    const authErr = formatApiError(
      new SluiceWallApiError(401, "Unauthorized"),
      "Fallback",
    );
    expect(authErr.title).toContain("Authentication");
    expect(authErr.technical).toContain("HTTP 401");

    const failClosedErr = formatApiError(
      new SluiceWallApiError(500, "Request failed with HTTP 500"),
      "Fallback",
    );
    expect(failClosedErr.title).toContain("fail-closed");
    expect(failClosedErr.technical).toContain("HTTP 500");

    const networkErr = formatApiError(
      new Error("Failed to fetch"),
      "Fallback",
    );
    expect(networkErr.title).toContain("Unable to reach");
  });
});
