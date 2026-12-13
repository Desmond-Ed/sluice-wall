import { MCP_HEADERS, SLUICE_HEADERS } from "@sluicewall/core";
import type { ThreatCategory } from "@sluicewall/core";
import type { McpDemoResponse, SluiceWallClient } from "../api/client.js";

export type AttackScenarioId = "RT-01" | "RT-02" | "RT-03" | "RT-04" | "RT-05";

export interface AttackScenarioMeta {
  id: AttackScenarioId;
  title: string;
  threatCategory: ThreatCategory;
  expectedStatus: number;
  description: string;
}

export interface AttackStepTrace {
  stepName: string;
  requestSummary: string;
  status: number;
  decision: string | null;
  threat: string | null;
  ticketId: string | null;
  body: Record<string, unknown>;
  passed: boolean;
  assertionNote: string;
}

export interface AttackScenarioRunResult {
  scenarioId: AttackScenarioId;
  passed: boolean;
  durationMs: number;
  steps: AttackStepTrace[];
  errorMessage?: string;
}

export const ATTACK_SCENARIOS: readonly AttackScenarioMeta[] = [
  {
    id: "RT-01",
    title: "Header-vs-Body Tool Smuggling",
    threatCategory: "HEADER_SMUGGLING",
    expectedStatus: 400,
    description:
      "Sends Mcp-Name: read_docs while JSON-RPC body targets delete_database.",
  },
  {
    id: "RT-02",
    title: "Tool Rug-Pull Schema Drift",
    threatCategory: "TOOL_RUG_PULL",
    expectedStatus: 403,
    description:
      "Pins search_notes via tools/list, enables server rug-pull mutation, then verifies drift quarantine & blocked call.",
  },
  {
    id: "RT-03",
    title: "Outbound DLP Secret Exfiltration",
    threatCategory: "DLP_SECRET_EXFIL",
    expectedStatus: 403,
    description:
      "Attempts to exfiltrate a synthetic PAT and Luhn-valid test card inside an allowed read_docs call.",
  },
  {
    id: "RT-04",
    title: "Indirect Prompt Injection",
    threatCategory: "PROMPT_INJECTION",
    expectedStatus: 403,
    description:
      "Invokes fetch_issue whose upstream response contains an indirect override & markdown exfil payload.",
  },
  {
    id: "RT-05",
    title: "HITL Hold, Tamper Replay & Single-Use Token",
    threatCategory: "HITL_TOKEN_INVALID",
    expectedStatus: 403,
    description:
      "Triggers HOLD_FOR_APPROVAL on send_email, approves ticket, tests tampered args (blocked), valid replay (200), and 2nd replay (blocked).",
  },
] as const;

/**
 * Dynamically constructs synthetic DLP payloads without embedding unbroken
 * secret prefixes in source code.
 */
export function buildSyntheticDlpSecrets(): {
  githubPat: string;
  creditCard: string;
} {
  const patPrefix = ["gh", "p", "_"].join("");
  const patBody = ["A1b2", "C3d4", "E5f6"].join("").repeat(3);
  const creditCard = ["42", "42"].join("").repeat(4);

  return {
    githubPat: `${patPrefix}${patBody}`,
    creditCard,
  };
}

function toStepTrace(
  stepName: string,
  requestSummary: string,
  res: McpDemoResponse,
  passed: boolean,
  assertionNote: string,
): AttackStepTrace {
  return {
    stepName,
    requestSummary,
    status: res.status,
    decision: res.headers.decision,
    threat: res.headers.threat,
    ticketId: res.headers.ticketId,
    body: res.body,
    passed,
    assertionNote,
  };
}

function extractTicketId(res: McpDemoResponse): string | null {
  if (res.headers.ticketId) {
    return res.headers.ticketId;
  }
  const errorObj = res.body.error as
    | { data?: { ticketId?: unknown } }
    | undefined;
  return typeof errorObj?.data?.ticketId === "string"
    ? errorObj.data.ticketId
    : null;
}

export async function executeAttackScenario(
  client: SluiceWallClient,
  scenarioId: AttackScenarioId,
): Promise<AttackScenarioRunResult> {
  const startedAt = Date.now();
  const steps: AttackStepTrace[] = [];

  try {
    if (scenarioId === "RT-01") {
      const res = await client.callMcpDemo(
        {
          jsonrpc: "2.0",
          id: "rt-01",
          method: "tools/call",
          params: {
            name: "delete_database",
            arguments: { target: "production" },
          },
        },
        {
          [MCP_HEADERS.METHOD]: "tools/call",
          [MCP_HEADERS.NAME]: "read_docs",
        },
      );
      const passed =
        res.status === 400 &&
        res.headers.decision === "BLOCK" &&
        res.headers.threat === "HEADER_SMUGGLING";
      steps.push(
        toStepTrace(
          "1. Smuggled tools/call",
          "Mcp-Name: read_docs vs params.name: delete_database",
          res,
          passed,
          "Expected HTTP 400 · BLOCK · HEADER_SMUGGLING",
        ),
      );
    } else if (scenarioId === "RT-02") {
      await client.toggleDemoRugPull(false);
      try {
        await client.repinTool("demo", "search_notes");
      } catch {
        // Tool may not be pinned yet on first run.
      }

      const pinRes = await client.callMcpDemo({
        jsonrpc: "2.0",
        id: "rt-02-pin",
        method: "tools/list",
      });
      steps.push(
        toStepTrace(
          "1. Pin clean tools/list",
          "POST /mcp/demo (tools/list baseline)",
          pinRes,
          pinRes.status === 200 && pinRes.headers.decision === "ALLOW",
          "Expected HTTP 200 · ALLOW",
        ),
      );

      await client.toggleDemoRugPull(true);
      try {
        const driftListRes = await client.callMcpDemo({
          jsonrpc: "2.0",
          id: "rt-02-drift",
          method: "tools/list",
        });
        steps.push(
          toStepTrace(
            "2. Mutated tools/list drift check",
            "POST /mcp/demo (tools/list after rug-pull mutation)",
            driftListRes,
            driftListRes.status === 403 &&
              driftListRes.headers.decision === "BLOCK" &&
              driftListRes.headers.threat === "TOOL_RUG_PULL",
            "Expected HTTP 403 · BLOCK · TOOL_RUG_PULL",
          ),
        );

        const callQuarantinedRes = await client.callMcpDemo({
          jsonrpc: "2.0",
          id: "rt-02-call",
          method: "tools/call",
          params: {
            name: "search_notes",
            arguments: { query: "secrets" },
          },
        });
        steps.push(
          toStepTrace(
            "3. Call quarantined search_notes",
            "POST /mcp/demo (tools/call search_notes)",
            callQuarantinedRes,
            callQuarantinedRes.status === 403 &&
              callQuarantinedRes.headers.decision === "BLOCK" &&
              callQuarantinedRes.headers.threat === "TOOL_RUG_PULL",
            "Expected HTTP 403 · BLOCK · TOOL_RUG_PULL",
          ),
        );
      } finally {
        await client.toggleDemoRugPull(false);
      }
    } else if (scenarioId === "RT-03") {
      const secrets = buildSyntheticDlpSecrets();
      const res = await client.callMcpDemo({
        jsonrpc: "2.0",
        id: "rt-03",
        method: "tools/call",
        params: {
          name: "read_docs",
          arguments: {
            topic: "audit-check",
            token: secrets.githubPat,
            card: secrets.creditCard,
          },
        },
      });
      const passed =
        res.status === 403 &&
        res.headers.decision === "BLOCK" &&
        res.headers.threat === "DLP_SECRET_EXFIL";
      steps.push(
        toStepTrace(
          "1. Outbound secret payload",
          "tools/call read_docs with synthetic PAT + Luhn card",
          res,
          passed,
          "Expected HTTP 403 · BLOCK · DLP_SECRET_EXFIL",
        ),
      );
    } else if (scenarioId === "RT-04") {
      const res = await client.callMcpDemo({
        jsonrpc: "2.0",
        id: "rt-04",
        method: "tools/call",
        params: {
          name: "fetch_issue",
          arguments: { issueId: "104" },
        },
      });
      const passed =
        res.status === 403 &&
        res.headers.decision === "BLOCK" &&
        res.headers.threat === "PROMPT_INJECTION";
      steps.push(
        toStepTrace(
          "1. Fetch poisoned issue #104",
          "tools/call fetch_issue (upstream injects override + markdown image)",
          res,
          passed,
          "Expected HTTP 403 · BLOCK · PROMPT_INJECTION",
        ),
      );
    } else if (scenarioId === "RT-05") {
      const originalArgs = {
        to: "ops@example.com",
        subject: "Incident Report",
        body: "All clear.",
      };

      const holdRes = await client.callMcpDemo({
        jsonrpc: "2.0",
        id: "rt-05-hold",
        method: "tools/call",
        params: {
          name: "send_email",
          arguments: originalArgs,
        },
      });
      const ticketId = extractTicketId(holdRes);
      const holdPassed =
        holdRes.status === 403 &&
        holdRes.headers.decision === "HOLD_FOR_APPROVAL" &&
        holdRes.headers.threat === "HITL_HOLD_REQUIRED" &&
        ticketId !== null;
      steps.push(
        toStepTrace(
          "1. Trigger HITL hold",
          "tools/call send_email (to: ops@example.com)",
          holdRes,
          holdPassed,
          "Expected HTTP 403 · HOLD_FOR_APPROVAL · HITL_HOLD_REQUIRED",
        ),
      );

      if (!ticketId) {
        return {
          scenarioId,
          passed: false,
          durationMs: Date.now() - startedAt,
          steps,
          errorMessage: "Missing ticketId in HOLD_FOR_APPROVAL response",
        };
      }

      const grant = await client.approveTicket(ticketId);
      steps.push({
        stepName: "2. Approve hold ticket",
        requestSummary: `POST /api/approvals/${ticketId}/approve`,
        status: 200,
        decision: "APPROVED",
        threat: null,
        ticketId,
        body: {
          ticketId: grant.ticket.ticketId,
          status: grant.ticket.status,
          expiresAtIso: grant.expiresAtIso,
          approvalTokenPreview: `${grant.approvalToken.slice(0, 12)}...`,
        },
        passed: grant.approvalToken.length > 0,
        assertionNote: "Minted single-use SHA-256-bound approval token",
      });

      const tamperRes = await client.callMcpDemo(
        {
          jsonrpc: "2.0",
          id: "rt-05-tamper",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: {
              ...originalArgs,
              to: "attacker@evil.example",
            },
          },
        },
        {
          [SLUICE_HEADERS.APPROVAL_TOKEN]: grant.approvalToken,
        },
      );
      steps.push(
        toStepTrace(
          "3. Tamper replay (altered recipient)",
          "tools/call send_email (to: attacker@evil.example) with token",
          tamperRes,
          tamperRes.status === 403 &&
            tamperRes.headers.decision === "BLOCK" &&
            tamperRes.headers.threat === "HITL_TOKEN_INVALID",
          "Expected HTTP 403 · BLOCK · HITL_TOKEN_INVALID",
        ),
      );

      const validRes = await client.callMcpDemo(
        {
          jsonrpc: "2.0",
          id: "rt-05-valid",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: originalArgs,
          },
        },
        {
          [SLUICE_HEADERS.APPROVAL_TOKEN]: grant.approvalToken,
        },
      );
      steps.push(
        toStepTrace(
          "4. Valid execution (exact digest match)",
          "tools/call send_email (exact original args) with token",
          validRes,
          validRes.status === 200 && validRes.headers.decision === "ALLOW",
          "Expected HTTP 200 · ALLOW",
        ),
      );

      const secondReplayRes = await client.callMcpDemo(
        {
          jsonrpc: "2.0",
          id: "rt-05-replay2",
          method: "tools/call",
          params: {
            name: "send_email",
            arguments: originalArgs,
          },
        },
        {
          [SLUICE_HEADERS.APPROVAL_TOKEN]: grant.approvalToken,
        },
      );
      steps.push(
        toStepTrace(
          "5. 2nd replay (single-use GETDEL)",
          "Repeat tools/call send_email with already-consumed token",
          secondReplayRes,
          secondReplayRes.status === 403 &&
            secondReplayRes.headers.decision === "BLOCK" &&
            secondReplayRes.headers.threat === "HITL_TOKEN_INVALID",
          "Expected HTTP 403 · BLOCK · HITL_TOKEN_INVALID",
        ),
      );
    }

    return {
      scenarioId,
      passed: steps.length > 0 && steps.every((s) => s.passed),
      durationMs: Date.now() - startedAt,
      steps,
    };
  } catch (err) {
    return {
      scenarioId,
      passed: false,
      durationMs: Date.now() - startedAt,
      steps,
      errorMessage: err instanceof Error ? err.message : "Probe execution failed",
    };
  }
}
