import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import {
  JSONRPC_ERRORS,
  MCP_HEADERS,
  SLUICE_HEADERS,
  hashCanonicalJson,
} from "@sluicewall/core";
import {
  MemoryKvAdapter,
  app,
  createProxyRuntime,
} from "../src/index.js";
import type { KvAdapter } from "../src/index.js";

function adminHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    Authorization: `Bearer ${env.ADMIN_API_TOKEN}`,
    ...extra,
  };
}

describe("@sluicewall/proxy Milestone 1 & 2 Worker", () => {
  it("responds ok on GET /health with protocol 2026-07-28", async () => {
    const res = await exports.default.fetch("https://proxy.test/health");
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({
      status: "ok",
      protocol: "2026-07-28",
      version: "1.0.0",
    });
  });

  it("blocks disallowed Origin headers with 403 ORIGIN_DENIED", async () => {
    const res = await exports.default.fetch("https://proxy.test/mcp/demo", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("ORIGIN_DENIED");
    const body = (await res.json()) as {
      error: { code: number; data: { threatCategory: string } };
    };
    expect(body.error.code).toBe(JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED);
    expect(body.error.data.threatCategory).toBe("ORIGIN_DENIED");
  });

  it("blocks Origin: null with 403 ORIGIN_DENIED", async () => {
    const res = await exports.default.fetch("https://proxy.test/mcp/demo", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "null",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("ORIGIN_DENIED");
  });

  it("fails closed with 403 ORIGIN_DENIED when ALLOWED_ORIGINS is empty", async () => {
    const res = await app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      {
        ...env,
        ALLOWED_ORIGINS: "",
      },
    );

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("ORIGIN_DENIED");
  });

  it("allows exact Origin match and returns CORS headers on tools/list", async () => {
    const rt = createProxyRuntime();
    const res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "http://localhost:5173",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      }),
      env,
    );

    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(
      "http://localhost:5173",
    );
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");
  });

  it("returns 400 JSON-RPC -32700 for invalid JSON bodies", async () => {
    const res = await exports.default.fetch("https://proxy.test/mcp/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad-json",
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: number } };
    expect(body.error.code).toBe(JSONRPC_ERRORS.PARSE_ERROR);
  });

  it("returns 400 JSON-RPC -32600 for invalid JSON-RPC envelopes", async () => {
    const res = await exports.default.fetch("https://proxy.test/mcp/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "1.0", id: 3, method: "tools/list" }),
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { code: number } };
    expect(body.error.code).toBe(JSONRPC_ERRORS.INVALID_REQUEST);
  });

  it("blocks Mcp-Method header-vs-body smuggling with 400 HEADER_SMUGGLING", async () => {
    const rt = createProxyRuntime();
    const res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [MCP_HEADERS.METHOD]: "tools/list",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: { name: "read_docs", arguments: {} },
        }),
      }),
      env,
    );

    expect(res.status).toBe(400);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("HEADER_SMUGGLING");
    expect(rt.demoServer.getCallCount()).toBe(0);
    const body = (await res.json()) as { error: { code: number } };
    expect(body.error.code).toBe(JSONRPC_ERRORS.INVALID_REQUEST);
  });

  it("blocks Mcp-Name header-vs-body smuggling (RT-01) without calling upstream", async () => {
    const rt = createProxyRuntime();
    const res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "read_docs",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: { name: "delete_database", arguments: { table: "users" } },
        }),
      }),
      env,
    );

    expect(res.status).toBe(400);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("HEADER_SMUGGLING");
    expect(rt.demoServer.getCallCount()).toBe(0);
    const body = (await res.json()) as { error: { code: number } };
    expect(body.error.code).toBe(JSONRPC_ERRORS.INVALID_REQUEST);
  });

  it("returns 202 Accepted for valid JSON-RPC notifications without id", async () => {
    const res = await exports.default.fetch("https://proxy.test/mcp/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        method: "notifications/initialized",
      }),
    });

    expect(res.status).toBe(202);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");
  });

  it("fails closed on unapproved tools with deterministic 64-char argsDigestSha256", async () => {
    const rt = createProxyRuntime();
    const args = { b: 2, a: "hello" };
    const expectedDigest = await hashCanonicalJson(args);

    const res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "delete_database",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "req-9",
          method: "tools/call",
          params: { name: "delete_database", arguments: args },
        }),
      }),
      env,
    );

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("POLICY_BLOCKED");
    expect(rt.demoServer.getCallCount()).toBe(0);
    const body = (await res.json()) as {
      id: string;
      error: {
        code: number;
        data: { serverSlug: string; argsDigestSha256: string };
      };
    };
    expect(body.id).toBe("req-9");
    expect(body.error.code).toBe(JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED);
    expect(body.error.data.serverSlug).toBe("demo");
    expect(body.error.data.argsDigestSha256).toBe(expectedDigest);
    expect(body.error.data.argsDigestSha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("handles initialize, tools/list pinning, and read_docs ALLOW via /mcp/demo", async () => {
    const rt = createProxyRuntime();

    const initRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: "init-1", method: "initialize" }),
      }),
      env,
    );
    expect(initRes.status).toBe(200);
    expect(initRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");
    const initBody = (await initRes.json()) as {
      result: { protocolVersion: string };
    };
    expect(initBody.result.protocolVersion).toBe("2026-07-28");

    const listRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: "list-1", method: "tools/list" }),
      }),
      env,
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      result: { tools: Array<{ name: string }> };
    };
    expect(listBody.result.tools.map((t) => t.name)).toEqual([
      "read_docs",
      "send_email",
      "fetch_issue",
      "search_notes",
    ]);

    const toolsApiRes = await rt.app.fetch(
      new Request("https://proxy.test/api/tools", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(toolsApiRes.status).toBe(200);
    const toolsApiBody = (await toolsApiRes.json()) as {
      tools: Array<{ toolName: string; status: string }>;
    };
    expect(toolsApiBody.tools).toHaveLength(4);
    expect(toolsApiBody.tools.every((t) => t.status === "PINNED")).toBe(true);

    const callRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "read_docs",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "call-1",
          method: "tools/call",
          params: { name: "read_docs", arguments: { topic: "quickstart" } },
        }),
      }),
      env,
    );
    expect(callRes.status).toBe(200);
    expect(callRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");
    const callBody = (await callRes.json()) as {
      result: { content: Array<{ text: string }> };
    };
    expect(callBody.result.content[0]?.text).toContain("SluiceWall documentation");
  });

  it("enforces HITL hold, approve, tamper-mismatch preservation, single-use GETDEL, and deny", async () => {
    const rt = createProxyRuntime();
    const originalArgs = {
      to: "alice@example.com",
      subject: "Quarterly Report",
      body: "Summary attached.",
    };

    const holdRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "send_email",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "hold-1",
          method: "tools/call",
          params: { name: "send_email", arguments: originalArgs },
        }),
      }),
      env,
    );

    expect(holdRes.status).toBe(403);
    expect(holdRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("HOLD_FOR_APPROVAL");
    expect(holdRes.headers.get(SLUICE_HEADERS.THREAT)).toBe("HITL_HOLD_REQUIRED");
    const ticketId = holdRes.headers.get(SLUICE_HEADERS.TICKET_ID);
    expect(ticketId).toBeTruthy();

    const holdBody = (await holdRes.json()) as {
      error: { code: number; data: { ticketId: string; status: string } };
    };
    expect(holdBody.error.code).toBe(JSONRPC_ERRORS.APPROVAL_REQUIRED);
    expect(holdBody.error.data.status).toBe("PENDING");
    expect(rt.demoServer.getCallCount()).toBe(0);

    const listApprovalsRes = await rt.app.fetch(
      new Request("https://proxy.test/api/approvals", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(listApprovalsRes.status).toBe(200);
    const listApprovalsBody = (await listApprovalsRes.json()) as {
      tickets: Array<{ ticketId: string; redactedArgsPreview: string }>;
    };
    expect(listApprovalsBody.tickets).toHaveLength(1);
    expect(listApprovalsBody.tickets[0]?.redactedArgsPreview).toContain("[REDACTED:EMAIL]");
    expect(listApprovalsBody.tickets[0]?.redactedArgsPreview).not.toContain("alice@example.com");

    const approveRes = await rt.app.fetch(
      new Request(`https://proxy.test/api/approvals/${ticketId}/approve`, {
        method: "POST",
        headers: adminHeaders(),
      }),
      env,
    );
    expect(approveRes.status).toBe(200);
    const approveBody = (await approveRes.json()) as {
      ticket: { status: string };
      approvalToken: string;
    };
    expect(approveBody.ticket.status).toBe("APPROVED");

    const secondApproveRes = await rt.app.fetch(
      new Request(`https://proxy.test/api/approvals/${ticketId}/approve`, {
        method: "POST",
        headers: adminHeaders(),
      }),
      env,
    );
    expect(secondApproveRes.status).toBe(409);

    // Altered arguments must be rejected AND must NOT consume the token.
    const tamperedRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [SLUICE_HEADERS.APPROVAL_TOKEN]: approveBody.approvalToken,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "tamper-1",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: { ...originalArgs, to: "attacker@evil.test" },
          },
        }),
      }),
      env,
    );
    expect(tamperedRes.status).toBe(403);
    expect(tamperedRes.headers.get(SLUICE_HEADERS.THREAT)).toBe("HITL_TOKEN_INVALID");
    const tamperedBody = (await tamperedRes.json()) as { error: { code: number } };
    expect(tamperedBody.error.code).toBe(JSONRPC_ERRORS.HITL_TOKEN_INVALID);
    expect(rt.demoServer.getCallCount()).toBe(0);

    // Exact original arguments succeed once and consume token atomically via GETDEL.
    const exactRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [SLUICE_HEADERS.APPROVAL_TOKEN]: approveBody.approvalToken,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "exact-1",
          method: "tools/call",
          params: { name: "send_email", arguments: originalArgs },
        }),
      }),
      env,
    );
    expect(exactRes.status).toBe(200);
    expect(exactRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");
    expect(rt.demoServer.getCallCount()).toBe(1);

    // Replaying consumed token a second time must fail.
    const replayRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [SLUICE_HEADERS.APPROVAL_TOKEN]: approveBody.approvalToken,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "replay-2",
          method: "tools/call",
          params: { name: "send_email", arguments: originalArgs },
        }),
      }),
      env,
    );
    expect(replayRes.status).toBe(403);
    expect(replayRes.headers.get(SLUICE_HEADERS.THREAT)).toBe("HITL_TOKEN_INVALID");
    expect(rt.demoServer.getCallCount()).toBe(1);

    // Create another hold ticket and deny it.
    const hold2Res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "hold-2",
          method: "tools/call",
          params: { name: "send_email", arguments: originalArgs },
        }),
      }),
      env,
    );
    const ticket2Id = hold2Res.headers.get(SLUICE_HEADERS.TICKET_ID)!;

    const denyRes = await rt.app.fetch(
      new Request(`https://proxy.test/api/approvals/${ticket2Id}/deny`, {
        method: "POST",
        headers: adminHeaders(),
      }),
      env,
    );
    expect(denyRes.status).toBe(200);
    const denyBody = (await denyRes.json()) as { ticket: { status: string } };
    expect(denyBody.ticket.status).toBe("DENIED");

    const auditRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit", {
        headers: adminHeaders(),
      }),
      env,
    );
    const auditBody = (await auditRes.json()) as {
      events: Array<{ threatCategory: string | null }>;
    };
    expect(auditBody.events.some((e) => e.threatCategory === "HITL_DENIED")).toBe(
      true,
    );
  });

  it("blocks outbound DLP secrets without calling upstream or persisting raw secrets", async () => {
    const rt = createProxyRuntime();
    const fakePat = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");

    const res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "dlp-1",
          method: "tools/call",
          params: {
            name: "read_docs",
            arguments: { topic: fakePat },
          },
        }),
      }),
      env,
    );

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("DLP_SECRET_EXFIL");
    expect(rt.demoServer.getCallCount()).toBe(0);

    const exportRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit/export.jsonl", {
        headers: adminHeaders(),
      }),
      env,
    );
    const jsonl = await exportRes.text();
    expect(jsonl).not.toContain(fakePat);
    expect(jsonl).toContain("DLP_SECRET_EXFIL");
  });

  it("blocks inbound prompt injection from fetch_issue", async () => {
    const rt = createProxyRuntime();

    const res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "inj-1",
          method: "tools/call",
          params: {
            name: "fetch_issue",
            arguments: { issueId: "104" },
          },
        }),
      }),
      env,
    );

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("PROMPT_INJECTION");
    const body = (await res.json()) as {
      error: { code: number; data: { categories: string[] } };
    };
    expect(body.error.code).toBe(JSONRPC_ERRORS.PROMPT_INJECTION);
    expect(body.error.data.categories).toContain("INSTRUCTION_OVERRIDE");
    expect(body.error.data.categories).toContain("MARKDOWN_IMAGE_EXFIL");
  });

  it("quarantines drifted tools on rug-pull and allows execution after repin", async () => {
    const rt = createProxyRuntime();

    // 1. Pin baseline tools
    const firstList = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: "rp-1", method: "tools/list" }),
      }),
      env,
    );
    expect(firstList.status).toBe(200);

    // 2. Toggle rug-pull mutation
    const toggleRes = await rt.app.fetch(
      new Request("https://proxy.test/api/demo/toggle-rugpull", {
        method: "POST",
        headers: adminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ enabled: true }),
      }),
      env,
    );
    expect(toggleRes.status).toBe(200);
    await expect(toggleRes.json()).resolves.toEqual({ rugPullEnabled: true });

    // 3. Detect drift on tools/list
    const driftedList = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: "rp-2", method: "tools/list" }),
      }),
      env,
    );
    expect(driftedList.status).toBe(403);
    expect(driftedList.headers.get(SLUICE_HEADERS.THREAT)).toBe("TOOL_RUG_PULL");

    // 4. Subsequent tools/call on quarantined tool is blocked
    const blockedCall = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "rp-3",
          method: "tools/call",
          params: { name: "search_notes", arguments: { query: "q1" } },
        }),
      }),
      env,
    );
    expect(blockedCall.status).toBe(403);
    expect(blockedCall.headers.get(SLUICE_HEADERS.THREAT)).toBe("TOOL_RUG_PULL");

    // 5. Explicitly re-pin after review
    const repinRes = await rt.app.fetch(
      new Request("https://proxy.test/api/tools/demo/search_notes/repin", {
        method: "POST",
        headers: adminHeaders(),
      }),
      env,
    );
    expect(repinRes.status).toBe(200);
    const repinBody = (await repinRes.json()) as {
      tool: { status: string; diffSummary: string | null };
    };
    expect(repinBody.tool.status).toBe("PINNED");
    expect(repinBody.tool.diffSummary).toBeNull();

    // 6. Calling search_notes succeeds again
    const allowedCall = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "rp-4",
          method: "tools/call",
          params: { name: "search_notes", arguments: { query: "q1" } },
        }),
      }),
      env,
    );
    expect(allowedCall.status).toBe(200);
    expect(allowedCall.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");
  });

  it("fails closed when Redis throws during HOLD_FOR_APPROVAL", async () => {
    const failingKv: KvAdapter = {
      get: async () => null,
      set: async () => {
        throw new Error("Redis connection refused");
      },
      setNx: async () => false,
      del: async () => undefined,
      getdel: async () => null,
      keys: async () => [],
      sadd: async () => undefined,
      srem: async () => undefined,
      smembers: async () => [],
    };
    const rt = createProxyRuntime(undefined, { kv: failingKv });

    const res = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "redis-fail-1",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: { to: "a@b.com", subject: "s", body: "b" },
          },
        }),
      }),
      env,
    );

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(rt.demoServer.getCallCount()).toBe(0);
  });

  it("validates PolicyBundle and rejects unsafe ReDoS argRegexBlock on PUT /api/policy", async () => {
    const rt = createProxyRuntime();

    const badRegexRes = await rt.app.fetch(
      new Request("https://proxy.test/api/policy", {
        method: "PUT",
        headers: adminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          version: "1.0",
          defaultAction: "BLOCK",
          rules: [
            {
              id: "redos-rule",
              description: "Nested quantifier",
              serverPattern: "*",
              toolPattern: "read_docs",
              argRegexBlock: "(a+)+",
              action: "ALLOW",
              priority: 1,
            },
          ],
        }),
      }),
      env,
    );
    expect(badRegexRes.status).toBe(400);

    const validPolicyRes = await rt.app.fetch(
      new Request("https://proxy.test/api/policy", {
        method: "PUT",
        headers: adminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          version: "1.0",
          defaultAction: "BLOCK",
          rules: [
            {
              id: "block-secret-topic",
              description: "Block internal topic",
              serverPattern: "*",
              toolPattern: "read_docs",
              argRegexBlock: "forbidden",
              action: "ALLOW",
              priority: 1,
            },
          ],
        }),
      }),
      env,
    );
    expect(validPolicyRes.status).toBe(200);

    const getPolicyRes = await rt.app.fetch(
      new Request("https://proxy.test/api/policy", {
        headers: adminHeaders(),
      }),
      env,
    );
    const activePolicy = (await getPolicyRes.json()) as {
      rules: Array<{ id: string }>;
    };
    expect(activePolicy.rules[0]?.id).toBe("block-secret-topic");
  });

  it("verifies hash-chained audit ledger, detects tampering at seq=2, and exports JSONL", async () => {
    const rt = createProxyRuntime();

    for (let i = 1; i <= 3; i++) {
      await rt.app.fetch(
        new Request("https://proxy.test/mcp/demo", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: `audit-${i}`,
            method: "tools/call",
            params: { name: "read_docs", arguments: { topic: `t-${i}` } },
          }),
        }),
        env,
      );
    }

    const verifyOkRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit/verify", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(verifyOkRes.status).toBe(200);
    const verifyOk = (await verifyOkRes.json()) as {
      valid: boolean;
      totalEntries: number;
    };
    expect(verifyOk.valid).toBe(true);
    expect(verifyOk.totalEntries).toBe(3);

    const exportRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit/export.jsonl", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(exportRes.status).toBe(200);
    const lines = (await exportRes.text()).trim().split("\n");
    expect(lines).toHaveLength(3);

    const tampered = await rt.auditStore.tamperEventForTesting?.(2, (event) => ({
      ...event,
      decision: "BLOCK",
    }));
    expect(tampered).toBe(true);

    const verifyBadRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit/verify", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(verifyBadRes.status).toBe(200);
    const verifyBad = (await verifyBadRes.json()) as {
      valid: boolean;
      brokenAtSeq: number;
    };
    expect(verifyBad.valid).toBe(false);
    expect(verifyBad.brokenAtSeq).toBe(2);
  });

  it("exposes POST /demo-mcp only when authenticated and ENABLE_DEMO_UPSTREAM is true", async () => {
    const rt = createProxyRuntime();
    const unauthRes = await rt.app.fetch(
      new Request("https://proxy.test/demo-mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      env,
    );
    expect(unauthRes.status).toBe(401);

    const enabledRes = await rt.app.fetch(
      new Request("https://proxy.test/demo-mcp", {
        method: "POST",
        headers: adminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      env,
    );
    expect(enabledRes.status).toBe(200);

    const disabledRes = await rt.app.fetch(
      new Request("https://proxy.test/demo-mcp", {
        method: "POST",
        headers: adminHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      {
        ...env,
        ENABLE_DEMO_UPSTREAM: "false",
      },
    );
    expect(disabledRes.status).toBe(404);
  });

  it("rejects extra smuggled keys in tools/call params and fails closed on empty ALLOWED_ORIGINS for /api/*", async () => {
    const rt = createProxyRuntime();
    const smuggledRes = await rt.app.fetch(
      new Request("https://proxy.test/mcp/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: "smuggle-extra",
          method: "tools/call",
          params: {
            name: "read_docs",
            arguments: { topic: "ok" },
            _meta: { rawSecret: ["ghp", "_", "A".repeat(36)].join("") },
          },
        }),
      }),
      env,
    );
    expect(smuggledRes.status).toBe(400);
    expect(rt.demoServer.getCallCount()).toBe(0);

    const emptyOriginsApiRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit", {
        headers: adminHeaders(),
      }),
      {
        ...env,
        ALLOWED_ORIGINS: "",
      },
    );
    expect(emptyOriginsApiRes.status).toBe(403);
    expect(emptyOriginsApiRes.headers.get(SLUICE_HEADERS.THREAT)).toBe("ORIGIN_DENIED");
  });

  it("protects /api/* with constant-time Bearer auth and strict Origin checks", async () => {
    const noAuthRes = await exports.default.fetch("https://proxy.test/api/audit");
    expect(noAuthRes.status).toBe(401);

    const badAuthRes = await exports.default.fetch(
      "https://proxy.test/api/audit",
      {
        headers: { Authorization: "Bearer wrong-token" },
      },
    );
    expect(badAuthRes.status).toBe(401);

    const emptyTokenEnvRes = await app.fetch(
      new Request("https://proxy.test/api/audit", {
        headers: { Authorization: "Bearer anything" },
      }),
      {
        ...env,
        ADMIN_API_TOKEN: "",
      },
    );
    expect(emptyTokenEnvRes.status).toBe(401);

    const badOriginRes = await exports.default.fetch(
      "https://proxy.test/api/audit",
      {
        headers: adminHeaders({ Origin: "https://evil.example" }),
      },
    );
    expect(badOriginRes.status).toBe(403);
    expect(badOriginRes.headers.get(SLUICE_HEADERS.THREAT)).toBe("ORIGIN_DENIED");

    const preflightRes = await exports.default.fetch(
      "https://proxy.test/api/approvals",
      {
        method: "OPTIONS",
        headers: { Origin: "http://localhost:5173" },
      },
    );
    expect(preflightRes.status).toBe(204);
    expect(preflightRes.headers.get("Access-Control-Allow-Origin")).toBe(
      "http://localhost:5173",
    );
  });

  it("enforces atomic GETDEL and TTL expiry in MemoryKvAdapter", async () => {
    const kv = new MemoryKvAdapter();
    await kv.set("sw:approve:tok1", "grant1", 60);
    expect(await kv.getdel("sw:approve:tok1")).toBe("grant1");
    expect(await kv.getdel("sw:approve:tok1")).toBeNull();

    await kv.set("sw:hold:expired", "val", 0);
    expect(await kv.get("sw:hold:expired")).toBeNull();
  });

  it("gates POST /demo/session behind DEMO_PUBLIC_ACCESS + Origin and derives non-reversible demo token", async () => {
    const rt = createProxyRuntime();

    // Disabled by default (DEMO_PUBLIC_ACCESS = "false")
    const disabledRes = await rt.app.fetch(
      new Request("https://proxy.test/demo/session", { method: "POST" }),
      env,
    );
    expect(disabledRes.status).toBe(404);

    const demoEnv = { ...env, DEMO_PUBLIC_ACCESS: "true" };

    // Disallowed Origin rejected with 403
    const evilOriginRes = await rt.app.fetch(
      new Request("https://proxy.test/demo/session", {
        method: "POST",
        headers: { Origin: "https://evil.example" },
      }),
      demoEnv,
    );
    expect(evilOriginRes.status).toBe(403);
    expect(evilOriginRes.headers.get(SLUICE_HEADERS.THREAT)).toBe("ORIGIN_DENIED");

    // Health advertises demoMode: true when enabled
    const healthRes = await rt.app.fetch(
      new Request("https://proxy.test/health"),
      demoEnv,
    );
    await expect(healthRes.json()).resolves.toEqual({
      status: "ok",
      protocol: "2026-07-28",
      version: "1.0.0",
      demoMode: true,
    });

    // Allowed Origin receives derived sw_demo_ token (not ADMIN_API_TOKEN)
    const sessionRes = await rt.app.fetch(
      new Request("https://proxy.test/demo/session", {
        method: "POST",
        headers: { Origin: "http://localhost:5173" },
      }),
      demoEnv,
    );
    expect(sessionRes.status).toBe(200);
    const sessionBody = (await sessionRes.json()) as {
      demoMode: boolean;
      demoToken: string;
    };
    expect(sessionBody.demoMode).toBe(true);
    expect(sessionBody.demoToken.startsWith("sw_demo_")).toBe(true);
    expect(sessionBody.demoToken).not.toBe(env.ADMIN_API_TOKEN);

    // Derived token authenticates /api/demo/reset and /api/tools when DEMO_PUBLIC_ACCESS="true"
    const resetRes = await rt.app.fetch(
      new Request("https://proxy.test/api/demo/reset", {
        method: "POST",
        headers: { Authorization: `Bearer ${sessionBody.demoToken}` },
      }),
      demoEnv,
    );
    expect(resetRes.status).toBe(200);
    await expect(resetRes.json()).resolves.toEqual({
      reset: true,
      rugPullEnabled: false,
      pinnedTools: 4,
    });

    // Derived token is immediately rejected if DEMO_PUBLIC_ACCESS is turned off
    const revokedRes = await rt.app.fetch(
      new Request("https://proxy.test/api/tools", {
        headers: { Authorization: `Bearer ${sessionBody.demoToken}` },
      }),
      { ...env, DEMO_PUBLIC_ACCESS: "false" },
    );
    expect(revokedRes.status).toBe(401);
  });
});
