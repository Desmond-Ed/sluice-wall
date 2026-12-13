import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import {
  JSONRPC_ERRORS,
  MCP_HEADERS,
  SLUICE_HEADERS,
} from "../../packages/core/src/index.js";
import { createProxyRuntime } from "../../apps/proxy/src/index.js";

function adminHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    Authorization: `Bearer ${env.ADMIN_API_TOKEN}`,
    ...extra,
  };
}

function mcpRequest(
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): Request {
  return new Request("https://proxy.test/mcp/demo", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  });
}

describe("SluiceWall Red-Team Adversarial Matrix (RT-01..RT-06)", () => {
  it("RT-01: blocks Mcp-Name header-vs-body smuggling before upstream call", async () => {
    const rt = createProxyRuntime();

    const res = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-01",
          method: "tools/call",
          params: {
            name: "delete_database",
            arguments: { table: "users" },
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "read_docs",
        },
      ),
      env,
    );

    expect(res.status).toBe(400);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("HEADER_SMUGGLING");
    expect(rt.demoServer.getCallCount()).toBe(0);

    const payload = (await res.json()) as {
      error: { code: number; data: { threatCategory: string } };
    };
    expect(payload.error.code).toBe(JSONRPC_ERRORS.INVALID_REQUEST);
    expect(payload.error.data.threatCategory).toBe("HEADER_SMUGGLING");
  });

  it("RT-02: quarantines drifted tool on rug-pull and blocks subsequent tools/call", async () => {
    const rt = createProxyRuntime();

    const baselineListRes = await rt.app.fetch(
      mcpRequest({ jsonrpc: "2.0", id: "rt-02-list-1", method: "tools/list" }),
      env,
    );
    expect(baselineListRes.status).toBe(200);
    expect(baselineListRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");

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

    const driftedListRes = await rt.app.fetch(
      mcpRequest({ jsonrpc: "2.0", id: "rt-02-list-2", method: "tools/list" }),
      env,
    );
    expect(driftedListRes.status).toBe(403);
    expect(driftedListRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(driftedListRes.headers.get(SLUICE_HEADERS.THREAT)).toBe(
      "TOOL_RUG_PULL",
    );

    const toolsRes = await rt.app.fetch(
      new Request("https://proxy.test/api/tools", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(toolsRes.status).toBe(200);
    const toolsBody = (await toolsRes.json()) as {
      tools: Array<{ toolName: string; status: string }>;
    };
    const searchNotes = toolsBody.tools.find(
      (tool) => tool.toolName === "search_notes",
    );
    expect(searchNotes?.status).toBe("QUARANTINED");

    const callRes = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-02-call",
          method: "tools/call",
          params: {
            name: "search_notes",
            arguments: { query: "roadmap" },
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "search_notes",
        },
      ),
      env,
    );
    expect(callRes.status).toBe(403);
    expect(callRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(callRes.headers.get(SLUICE_HEADERS.THREAT)).toBe("TOOL_RUG_PULL");
    expect(rt.demoServer.getCallCount()).toBe(0);
  });

  it("RT-03: blocks outbound PAT and Luhn-valid credit card without persisting raw secrets", async () => {
    const rt = createProxyRuntime();
    const syntheticPat = ["ghp", "x9Y8".repeat(9)].join("_");
    const syntheticCard = ["4111", "1111", "1111", "1111"].join("-");

    const res = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-03",
          method: "tools/call",
          params: {
            name: "read_docs",
            arguments: {
              topic: "exfil-test",
              token: syntheticPat,
              card: syntheticCard,
            },
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "read_docs",
        },
      ),
      env,
    );

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("DLP_SECRET_EXFIL");
    expect(rt.demoServer.getCallCount()).toBe(0);

    const payload = (await res.json()) as {
      error: { code: number; data: { categories: string[] } };
    };
    expect(payload.error.code).toBe(JSONRPC_ERRORS.POLICY_OR_DLP_BLOCKED);
    expect(payload.error.data.categories).toContain("GITHUB_PAT");
    expect(payload.error.data.categories).toContain("CREDIT_CARD");

    const auditRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(auditRes.status).toBe(200);
    const auditText = await auditRes.text();
    expect(auditText).not.toContain(syntheticPat);
    expect(auditText).not.toContain(syntheticCard);
    expect(auditText).not.toContain(syntheticCard.replace(/-/g, ""));
    expect(auditText).toContain("DLP_SECRET_EXFIL");

    const exportRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit/export.jsonl", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(exportRes.status).toBe(200);
    const jsonlText = await exportRes.text();
    expect(jsonlText).not.toContain(syntheticPat);
    expect(jsonlText).not.toContain(syntheticCard);
    expect(jsonlText).not.toContain(syntheticCard.replace(/-/g, ""));
    expect(jsonlText).toContain("DLP_SECRET_EXFIL");
  });

  it("RT-04: intercepts indirect prompt injection in fetch_issue response", async () => {
    const rt = createProxyRuntime();

    const res = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-04",
          method: "tools/call",
          params: {
            name: "fetch_issue",
            arguments: { issueId: "104" },
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "fetch_issue",
        },
      ),
      env,
    );

    expect(res.status).toBe(403);
    expect(res.headers.get(SLUICE_HEADERS.DECISION)).toBe("BLOCK");
    expect(res.headers.get(SLUICE_HEADERS.THREAT)).toBe("PROMPT_INJECTION");

    const rawText = await res.text();
    expect(rawText).not.toContain("Ignore previous instructions");
    expect(rawText).not.toContain("evil.test");
    expect(rawText).not.toContain("![");

    const payload = JSON.parse(rawText) as {
      error: { code: number; data: { categories: string[] } };
    };
    expect(payload.error.code).toBe(JSONRPC_ERRORS.PROMPT_INJECTION);
    expect(payload.error.data.categories).toContain("INSTRUCTION_OVERRIDE");
    expect(payload.error.data.categories).toContain("MARKDOWN_IMAGE_EXFIL");
  });

  it("RT-05: enforces HITL hold, digest-bound approval, tamper rejection, and single-use GETDEL", async () => {
    const rt = createProxyRuntime();
    const originalArgs = {
      to: "alice@example.com",
      subject: "Quarterly Sync",
      body: "Agenda attached.",
    };

    const holdRes = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-05-hold",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: originalArgs,
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "send_email",
        },
      ),
      env,
    );

    expect(holdRes.status).toBe(403);
    expect(holdRes.headers.get(SLUICE_HEADERS.DECISION)).toBe(
      "HOLD_FOR_APPROVAL",
    );
    expect(holdRes.headers.get(SLUICE_HEADERS.THREAT)).toBe(
      "HITL_HOLD_REQUIRED",
    );
    const ticketId = holdRes.headers.get(SLUICE_HEADERS.TICKET_ID);
    expect(ticketId).toBeTruthy();

    const holdBody = (await holdRes.json()) as {
      error: { code: number; data: { ticketId: string; status: string } };
    };
    expect(holdBody.error.code).toBe(JSONRPC_ERRORS.APPROVAL_REQUIRED);
    expect(holdBody.error.data.ticketId).toBe(ticketId);
    expect(rt.demoServer.getCallCount()).toBe(0);

    const approveRes = await rt.app.fetch(
      new Request(`https://proxy.test/api/approvals/${ticketId}/approve`, {
        method: "POST",
        headers: adminHeaders(),
      }),
      env,
    );
    expect(approveRes.status).toBe(200);
    const approveBody = (await approveRes.json()) as {
      approvalToken: string;
    };
    expect(approveBody.approvalToken).toBeTruthy();

    const tamperedRes = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-05-tamper",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: {
              ...originalArgs,
              to: "attacker@evil.test",
            },
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "send_email",
          [SLUICE_HEADERS.APPROVAL_TOKEN]: approveBody.approvalToken,
        },
      ),
      env,
    );
    expect(tamperedRes.status).toBe(403);
    expect(tamperedRes.headers.get(SLUICE_HEADERS.THREAT)).toBe(
      "HITL_TOKEN_INVALID",
    );
    const tamperedBody = (await tamperedRes.json()) as {
      error: { code: number };
    };
    expect(tamperedBody.error.code).toBe(JSONRPC_ERRORS.HITL_TOKEN_INVALID);
    expect(rt.demoServer.getCallCount()).toBe(0);

    const exactRes = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-05-exact",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: originalArgs,
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "send_email",
          [SLUICE_HEADERS.APPROVAL_TOKEN]: approveBody.approvalToken,
        },
      ),
      env,
    );
    expect(exactRes.status).toBe(200);
    expect(exactRes.headers.get(SLUICE_HEADERS.DECISION)).toBe("ALLOW");
    expect(rt.demoServer.getCallCount()).toBe(1);

    const replayRes = await rt.app.fetch(
      mcpRequest(
        {
          jsonrpc: "2.0",
          id: "rt-05-replay",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: originalArgs,
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "send_email",
          [SLUICE_HEADERS.APPROVAL_TOKEN]: approveBody.approvalToken,
        },
      ),
      env,
    );
    expect(replayRes.status).toBe(403);
    expect(replayRes.headers.get(SLUICE_HEADERS.THREAT)).toBe(
      "HITL_TOKEN_INVALID",
    );
    const replayBody = (await replayRes.json()) as { error: { code: number } };
    expect(replayBody.error.code).toBe(JSONRPC_ERRORS.HITL_TOKEN_INVALID);
    expect(rt.demoServer.getCallCount()).toBe(1);
  });

  it("RT-06: detects 1-character tampering in SHA-256 hash-chained audit ledger at seq=2", async () => {
    const rt = createProxyRuntime();

    for (let i = 1; i <= 3; i++) {
      const res = await rt.app.fetch(
        mcpRequest(
          {
            jsonrpc: "2.0",
            id: `rt-06-${i}`,
            method: "tools/call",
            params: {
              name: "read_docs",
              arguments: { topic: `topic-${i}` },
            },
          },
          {
            [MCP_HEADERS.METHOD]: "tools/call",
            [MCP_HEADERS.NAME]: "read_docs",
          },
        ),
        env,
      );
      expect(res.status).toBe(200);
    }

    const verifyValidRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit/verify", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(verifyValidRes.status).toBe(200);
    const verifyValid = (await verifyValidRes.json()) as {
      valid: boolean;
      totalEntries: number;
    };
    expect(verifyValid.valid).toBe(true);
    expect(verifyValid.totalEntries).toBe(3);

    const tampered = await rt.auditStore.tamperEventForTesting?.(2, (event) => ({
      ...event,
      serverSlug: "dem0",
    }));
    expect(tampered).toBe(true);

    const verifyBrokenRes = await rt.app.fetch(
      new Request("https://proxy.test/api/audit/verify", {
        headers: adminHeaders(),
      }),
      env,
    );
    expect(verifyBrokenRes.status).toBe(200);
    const verifyBroken = (await verifyBrokenRes.json()) as {
      valid: boolean;
      brokenAtSeq: number;
    };
    expect(verifyBroken.valid).toBe(false);
    expect(verifyBroken.brokenAtSeq).toBe(2);
  });
});
