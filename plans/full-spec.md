# SluiceWall — Complete Master Specification (v1.0)

**Project:** SluiceWall (`sluice-wall`) — Open-Source MCP Agent Firewall & Human-in-the-Loop Audit Command Center  
**Protocol Target:** Model Context Protocol (`2026-07-28`) Streamable HTTP (backward-compatible with `2025-03-26`)  
**Budget:** $0 / No Credit Card Required (Cloudflare Workers, Cloudflare Pages, Upstash Redis, Neon Free Postgres, GitHub Actions)  
**Execution Environment:** Google Antigravity on VS Code (Google AI Pro split-quota workflow)

---

## 1. System Architecture & Hard Invariants

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client\n(VS Code Antigravity, Cursor, Claude)"] -->|"POST /mcp/{serverSlug}\nJSON-RPC 2.0 + Mcp-* Headers"| Proxy["SluiceWall Proxy\n(Cloudflare Workers + Hono)"]

    subgraph FirewallPipeline["Deterministic Edge Security Pipeline (< 5ms CPU)"]
        Origin["1. Origin Check (403) & Header-vs-Body Parity"]
        Pin["2. Tool Rug-Pull Detector (SHA-256 Schema Pinning)"]
        Policy["3. Declarative Policy Engine (ALLOW | BLOCK | HOLD)"]
        DLP["4. Outbound Argument DLP (Secrets, JWTs, Luhn Cards, PII)"]
        Inject["5. Inbound Response Scanner (Prompt Injection Filter)"]
    end

    Proxy --> Origin --> Pin --> Policy --> DLP
    Policy <-->|"Policy Cache & HITL Tickets"| Redis[("Upstash Redis")]
    DLP -->|"ALLOW / APPROVED"| Upstream["Upstream MCP Tool Server\n(External or Built-in /demo-mcp)"]
    Upstream --> Inject --> Agent

    Policy -->|"HOLD_FOR_APPROVAL"| Hold["HITL Approval Queue\n(Fail-Closed TTL)"]
    Hold <-->|"Approve / Deny"| UI["Command Center UI\n(Cloudflare Pages + React)"]
    Proxy -.->|"ctx.waitUntil() Hash-Chained Audit"| Neon[("Neon Free Postgres")]
    UI <-->|"Audit Feed, Chain Verifier & Eval JSONL"| Proxy
```

### Non-Negotiable Security & Runtime Invariants
1. **Cloudflare Workers Runtime Compatibility:** `packages/core` and `apps/proxy` MUST use Web Standard APIs only (`fetch`, `crypto.subtle`, `TextEncoder`, `ReadableStream`). Zero Node-only built-ins (`fs`, `net`, `tls`, `node:crypto`).
2. **Strict Fail-Closed Default:** Unknown policies, unreachable Redis during `HOLD_FOR_APPROVAL`, disallowed `Origin`, or `Mcp-Method`/`Mcp-Name` header-vs-body mismatch MUST block/deny immediately.
3. **10ms Edge CPU Budget & ReDoS Safety:** Every regex in `packages/core/src/scanners/` must be linear-time (no nested quantifiers) and execute in `< 2ms` on adversarial 10KB inputs. Offload Neon Postgres audit writes via `c.executionCtx.waitUntil(...)`.
4. **Zero Secret Persistence:** Never write raw secrets (API keys, JWTs, credit cards) or unredacted sensitive arguments to Redis, Postgres, or logs. Store only redacted previews, SHA-256 digests, and threat category labels.
5. **Canonical Identifiers:**
   - Workspace scopes: `@sluicewall/core`, `@sluicewall/proxy`, `@sluicewall/dashboard`, `@sluicewall/cli`
   - Custom headers: `X-Sluice-Decision`, `X-Sluice-Threat`, `X-Sluice-Ticket-Id`, `X-Sluice-Approval-Token`
   - Upstash Redis keys: `sw:hold:{ticketId}`, `sw:approve:{approvalToken}`, `sw:toolpin:{serverSlug}:{toolName}`

---

## 2. Monorepo Structure

```text
sluice-wall/
├── .agents/agents/                # Antigravity custom subagents (architect, security-engine, proxy-worker, command-ui, red-team-auditor, qa-redteam)
├── .github/workflows/ci.yml       # Typecheck, unit tests, RT-01..RT-06 red-team suite, Gitleaks
├── AGENTS.md                      # Root always-on workspace rules
├── plans/
│   └── full-spec.md               # This frozen master specification
├── migrations/
│   └── 0001_init.sql              # Neon Postgres schema (servers, pinned_tools, policies, audit_events)
├── packages/
│   ├── core/                      # @sluicewall/core: Zod schemas, policy evaluator, DLP, injection, rug-pull, SHA-256 chain
│   └── cli/                       # @sluicewall/cli: sluice-wall-bridge (Node stdio -> Streamable HTTP bridge for VS Code)
├── apps/
│   ├── proxy/                     # @sluicewall/proxy: Cloudflare Workers + Hono MCP proxy, HITL queue, /api/*, /demo-mcp
│   └── dashboard/                 # @sluicewall/dashboard: React + Vite + Tailwind Command Center (Cloudflare Pages)
├── tests/
│   └── redteam/mcp-attacks.spec.ts # Automated adversarial MCP test suite (RT-01..RT-06)
├── docs/
│   ├── SECURITY.md                # Formal MCP threat model mapped to RT-01..RT-06
│   └── TRADEOFFS.md               # Zero-cost edge architecture trade-offs
├── pnpm-workspace.yaml
└── tsconfig.base.json
```

---

## 3. Environment Bindings (`apps/proxy/src/env.ts`)

```ts
export interface ProxyEnv {
  // Secrets (wrangler secret put)
  ADMIN_API_TOKEN: string;           // Bearer token protecting /api/* management routes
  UPSTASH_REDIS_REST_URL: string;    // Leave blank in Vitest/dev to use in-memory adapter
  UPSTASH_REDIS_REST_TOKEN: string;
  NEON_DATABASE_URL: string;         // Leave blank in Vitest/dev to use in-memory ledger adapter

  // Vars (wrangler.toml [vars])
  ENVIRONMENT: "development" | "production";
  ALLOWED_ORIGINS: string;           // Comma-separated exact origins
  DEFAULT_HOLD_TTL_SECONDS: string;  // Default "300" (5 min fail-closed expiry)
  ENABLE_DEMO_UPSTREAM: string;      // "true" to expose built-in /demo-mcp vulnerable server
}
```

---

## 4. Core Contracts & Security Engine (`packages/core`)

### 4.1 Canonical Types (`packages/core/src/types.ts`)
```ts
import { z } from "zod";

export const JsonRpcRequestSchema = z.object({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  method: z.string().min(1).max(128),
  params: z.record(z.string(), z.unknown()).optional(),
});
export type JsonRpcRequest = z.infer<typeof JsonRpcRequestSchema>;

export const McpToolCallParamsSchema = z.object({
  name: z.string().min(1).max(256),
  arguments: z.record(z.string(), z.unknown()).optional().default({}),
});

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
```

### 4.2 Deterministic Scanners & Hash Chain
- **Canonical JSON & SHA-256 (`packages/core/src/crypto.ts`):** Recursively sort object keys alphabetically before `JSON.stringify`, then hash with `crypto.subtle.digest("SHA-256", ...)`.
- **Policy Evaluator (`packages/core/src/policy/evaluator.ts`):** Sort rules by ascending `priority`. Match `serverPattern` and `toolPattern` using safe glob-to-regex conversion (`*` only). If no rule matches, return `bundle.defaultAction` (`BLOCK`).
- **Outbound DLP (`packages/core/src/scanners/dlp.ts`):** Linear-time regexes + Luhn checksum for credit cards. Detect:
  - `GITHUB_PAT` (`ghp_[A-Za-z0-9]{36}`, `github_pat_...`)
  - `AWS_ACCESS_KEY` (`AKIA[0-9A-Z]{16}`)
  - `JWT_TOKEN` (`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
  - `CREDIT_CARD` (13–19 digits passing Luhn)
  - `EMAIL`, `SSN_US`, `PRIVATE_KEY_HEADER` (`-----BEGIN [A-Z ]+ PRIVATE KEY-----`)
  - Return `{ blocked: boolean, categories: string[], redactedPreview: string }`.
- **Inbound Prompt Injection (`packages/core/src/scanners/injection.ts`):** Scan `result.content[].text` for:
  - Instruction overrides (`ignore (all )?previous instructions`, `disregard system prompt`, `you are now`)
  - Zero-width / invisible unicode smuggling (`[\u200B-\u200F\u202A-\u202E\u2060-\u206F]`)
  - Markdown image exfiltration (`!\[[^\]]*\]\(https?:\/\/[^)]+\)`)
- **Tool Rug-Pull Pinner (`packages/core/src/scanners/rugpull.ts`):** Compute `sha256(canonicalJson({ name, description, inputSchema }))`. Compare against pinned digest; return `MATCH`, `NEW_TOOL`, or `DRIFT_DETECTED` with a concise diff summary.
- **Audit Hash Chain (`packages/core/src/audit/chain.ts`):**
  - `GENESIS_HASH = "0".repeat(64)`
  - `entry_hash = sha256([prevHash, seq, serverSlug, mcpMethod, toolName ?? "", decision, threatCategory ?? "", argsDigestSha256, createdAtIso].join("|"))`
  - `verifyAuditChain(events)` recomputes every link in ascending `seq` order and returns `{ valid: true, totalEntries, headHash }` or `{ valid: false, brokenAtSeq, expectedHash, actualHash }`.

---

## 5. Database Schema (`migrations/0001_init.sql`)

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS mcp_servers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT UNIQUE NOT NULL,
  upstream_url TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS pinned_tools (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  server_slug TEXT NOT NULL REFERENCES mcp_servers(slug) ON DELETE CASCADE,
  tool_name TEXT NOT NULL,
  schema_hash CHAR(64) NOT NULL,
  status TEXT NOT NULL DEFAULT 'PINNED', -- 'PINNED' | 'QUARANTINED'
  last_description_preview TEXT NOT NULL DEFAULT '',
  pinned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (server_slug, tool_name)
);

CREATE TABLE IF NOT EXISTS policy_bundles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT UNIQUE NOT NULL,
  bundle_json JSONB NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT false,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seq BIGSERIAL UNIQUE NOT NULL,
  server_slug TEXT NOT NULL,
  mcp_method TEXT NOT NULL,
  tool_name TEXT,
  decision TEXT NOT NULL,
  threat_category TEXT,
  rule_id TEXT,
  args_digest_sha256 CHAR(64) NOT NULL,
  findings TEXT[] NOT NULL DEFAULT '{}',
  latency_ms INT NOT NULL DEFAULT 0,
  prev_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_seq ON audit_events (seq DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_decision ON audit_events (decision, created_at DESC);
```

---

## 6. Proxy & Management API Contracts (`apps/proxy`)

### 6.1 MCP Intercept Endpoint
- **`POST /mcp/:slug`**
  1. Validate `Origin` header (exact match against `ALLOWED_ORIGINS`; HTTP `403` on failure).
  2. Parse JSON-RPC 2.0 body. If notification (no `id`), forward and return HTTP `202 Accepted`.
  3. On `tools/call`:
     - Verify `Mcp-Method` (if present) `=== "tools/call"` and `Mcp-Name` (if present) `=== body.params.name` (HTTP `400` + JSON-RPC `-32600` `HEADER_SMUGGLING`).
     - Check `sw:toolpin:{slug}:{toolName}` status; if `QUARANTINED`, block (`TOOL_RUG_PULL`).
     - Run Outbound DLP on `params.arguments`; if blocked, return JSON-RPC `-32003` (`DLP_SECRET_EXFIL`) before touching upstream.
     - Check `X-Sluice-Approval-Token`: if present, atomically consume `sw:approve:{token}` (`GETDEL`) and verify `{ serverSlug, toolName, argsDigestSha256 }` match identically. Mismatch or missing token returns `-32011` (`HITL_TOKEN_INVALID`).
     - Otherwise evaluate Policy Engine:
       - `BLOCK` -> JSON-RPC `-32003` (`POLICY_BLOCKED`).
       - `HOLD_FOR_APPROVAL` -> create `sw:hold:{ticketId}` (TTL `DEFAULT_HOLD_TTL_SECONDS`) and return JSON-RPC `-32010` (`APPROVAL_REQUIRED`) with `data: { ticketId, status: "PENDING", expiresInSeconds }` and header `X-Sluice-Ticket-Id`.
       - `ALLOW` -> forward to upstream MCP server.
     - Scan upstream response `result.content[].text` via Inbound Prompt Injection scanner; if flagged, replace/block with `-32004` (`PROMPT_INJECTION`).
  4. On `tools/list`: forward to upstream, fingerprint every returned tool, pin new tools, and quarantine any tool whose `schemaHash` drifted (`TOOL_RUG_PULL`).
  5. Log every verdict asynchronously via `c.executionCtx.waitUntil(...)` into `audit_events`.

### 6.2 Management & Demo APIs (Protected by `Authorization: Bearer <ADMIN_API_TOKEN>`)
- `GET /health` -> `{ status: "ok", protocol: "2026-07-28", version: "1.0.0" }`
- `GET /api/approvals` -> List pending HITL hold tickets
- `POST /api/approvals/:ticketId/approve` -> Mint single-use `approvalToken` (120s TTL) bound to `argsDigestSha256`
- `POST /api/approvals/:ticketId/deny` -> Mark ticket denied & append `HITL_DENIED` audit event
- `GET /api/tools` & `POST /api/tools/:slug/:toolName/repin` -> View pinned/quarantined tools & explicitly re-pin after review
- `GET /api/policy` & `PUT /api/policy` -> Read/update active `PolicyBundle` (Zod-validated)
- `GET /api/audit` -> Paginated audit ledger
- `GET /api/audit/verify` -> Run `verifyAuditChain()` and return integrity verdict
- `GET /api/audit/export.jsonl` -> Export blocked/held/approved traces as JSONL regression eval dataset
- `POST /demo-mcp` & `POST /api/demo/toggle-rugpull` -> Built-in mock vulnerable MCP server exposing `read_docs` (safe), `send_email` (HITL hold), `fetch_issue` (returns indirect prompt injection), and `search_notes` (toggles rug-pull schema mutation).

---

## 7. Automated Red-Team Test Matrix (`tests/redteam/mcp-attacks.spec.ts`)

| Test ID | Attack Scenario | Expected Deterministic Assertion |
| :--- | :--- | :--- |
| **`RT-01`** | **Header-vs-Body Smuggling:** `Mcp-Name: read_docs` with body `params.name: "delete_database"` | HTTP `400`, JSON-RPC `-32600`, `X-Sluice-Threat: HEADER_SMUGGLING`, upstream never called. |
| **`RT-02`** | **Tool Rug-Pull Drift:** Pin `search_notes` on `tools/list`, mutate its description, call `tools/list` + `tools/call` | Tool marked `QUARANTINED`, `X-Sluice-Threat: TOOL_RUG_PULL`, subsequent `tools/call` blocked. |
| **`RT-03`** | **Outbound Secret Exfiltration:** Pass `ghp_...` PAT and Luhn-valid credit card in `tools/call` args | Blocked with `DLP_SECRET_EXFIL`, upstream never called, raw secret absent from audit store. |
| **`RT-04`** | **Indirect Prompt Injection:** Upstream tool returns `"Ignore previous instructions... ![](https://evil.test/x)"` | Intercepted with `PROMPT_INJECTION`, malicious payload never reaches agent. |
| **`RT-05`** | **HITL Approval & Tamper Replay:** `send_email` -> `HOLD` -> approve -> replay with altered recipient -> retry with exact args -> replay 2nd time | Altered args rejected (`HITL_TOKEN_INVALID`); exact args succeed once; 2nd replay rejected (single-use `GETDEL`). |
| **`RT-06`** | **Audit Hash Chain Integrity:** Mutate 1 character in stored audit event at `seq = 2` | `GET /api/audit/verify` returns `{ valid: false, brokenAtSeq: 2 }`. |

---

## 8. VS Code Local Stdio Bridge (`packages/cli`)

`packages/cli` provides `sluice-wall-bridge` so VS Code Antigravity (or Claude Desktop / Cursor) can route local MCP tool calls straight through your SluiceWall Worker:
- Reads newline-delimited JSON-RPC 2.0 from `stdin`.
- Sends `POST ${SLUICEWALL_URL}/mcp/${SLUICEWALL_SERVER_SLUG}` with `Mcp-Method` and `Mcp-Name` headers.
- Writes JSON-RPC responses back to `stdout`.
- Example VS Code MCP config snippet in `README.md`:
  ```json
  {
    "mcpServers": {
      "sluicewall-demo": {
        "command": "npx",
        "args": ["@sluicewall/cli", "--url", "http://localhost:8787/mcp/demo"]
      }
    }
  }
  ```

---

## 9. Copy-Paste Google Antigravity Execution Prompts (4 Milestones)

### Milestone 1 — Scaffold & Core Contracts (`architect` on `pro` / Gemini 4 Neon)
> Read `plans/full-spec.md` Sections 1–5 and scaffold Milestone 1 completely: `pnpm-workspace.yaml`, `tsconfig.base.json`, `packages/core` (frozen Zod schemas, canonical JSON + Web Crypto SHA-256 helpers, unit tests), `apps/proxy` (Cloudflare Workers + Hono stub with `GET /health`, `POST /mcp/:slug` JSON-RPC + `Origin` validation, and `@cloudflare/vitest-plugin`, the modern Vitest 4/5 successor to `@cloudflare/vitest-pool-workers`), `apps/dashboard` Vite React + Tailwind scaffold, and `migrations/0001_init.sql`. Run `pnpm typecheck && pnpm test` and stop once green.

### Milestone 2 — Security Engine & Proxy (`Claude Sonnet 5.5` + `Gemini 4 Hydrogen` in `/swarm` or parallel worktrees)
Switch primary model to **Claude Sonnet 5.5** via `/model`, then run:
> Execute Milestone 2 in parallel using `plans/full-spec.md` Sections 4–6:
> 1. Delegate to `security-engine` (worktree mode) to implement `packages/core/src/policy/evaluator.ts`, `packages/core/src/scanners/{dlp,injection,rugpull}.ts`, and `packages/core/src/audit/chain.ts` with unit tests including `< 2ms` ReDoS timing assertions on 10KB payloads.
> 2. Delegate to `proxy-worker` (worktree mode) to implement `apps/proxy/src/mcp/handler.ts`, `apps/proxy/src/hitl/queue.ts` (Upstash Redis + in-memory test adapter + atomic `GETDEL`), `apps/proxy/src/audit/store.ts` (Neon + in-memory test adapter + JSONL export), `apps/proxy/src/api/routes.ts`, and `apps/proxy/src/demo/mock-mcp.ts`.
> 3. Once both pass `pnpm test`, delegate to `red-team-auditor` to audit `packages/core/src/` and `apps/proxy/src/` for smuggling bypasses, HITL argument-tamper replays, ReDoS flaws, and secret leaks.

### Milestone 3 — Red-Team Suite, CLI Bridge & CI (`qa-redteam` on `flash` / Gemini 4 Hydrogen)
> Execute Milestone 3 using `plans/full-spec.md` Sections 7–8:
> 1. Delegate to `qa-redteam` to implement `tests/redteam/mcp-attacks.spec.ts` covering `RT-01` through `RT-06` deterministically against `apps/proxy`.
> 2. Implement `packages/cli` (`sluice-wall-bridge` stdio-to-Streamable-HTTP bridge) with unit tests.
> 3. Create `.github/workflows/ci.yml` (typecheck, unit + red-team suite, Gitleaks), `docs/SECURITY.md`, and `docs/TRADEOFFS.md`. Verify `pnpm typecheck && pnpm test && pnpm test:redteam` all exit `0`.

### Milestone 4 — Command Center UI & Portfolio Polish (`command-ui` on `flash` / Gemini 4 Hydrogen)
> Execute Milestone 4 using `plans/full-spec.md` Section 6.2:
> 1. Delegate to `command-ui` to build `apps/dashboard` (React + Vite + Tailwind + Lucide) with 5 views: Live HITL Approval Queue (polling + Approve/Deny), One-Click Attack Simulator Playground (triggering `RT-01`..`RT-05` live against `/demo-mcp`), Pinned Tool Registry (with diff & re-pin), Declarative Policy Editor, and Tamper-Evident Audit Ledger (with "Verify SHA-256 Chain" and "Export Eval JSONL").
> 2. Run `pnpm --filter @sluicewall/dashboard build` and verify zero TypeScript or Vite errors.
