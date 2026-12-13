# SluiceWall

[![CI](https://github.com/Desmond-Ed/sluice-wall/actions/workflows/ci.yml/badge.svg)](https://github.com/Desmond-Ed/sluice-wall/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)](https://sluicewall-proxy.sluicewall.workers.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Open-Source MCP Agent Firewall & Human-in-the-Loop Audit Command Center** targeting Model Context Protocol (`2026-07-28`) Streamable HTTP (backward-compatible with `2025-03-26`).

SluiceWall sits in front of local or remote MCP servers on **Cloudflare Workers** (`< 5ms` deterministic edge CPU pipeline), blocking header smuggling, tool rug-pull schema drift, outbound credential exfiltration, and indirect prompt injection while gating sensitive actions behind digest-bound Human-in-the-Loop (HITL) approvals and a SHA-256 hash-chained audit ledger.

### Live Production Demo (60-Second Reviewer Walkthrough)

Open **[https://sluicewall-proxy.sluicewall.workers.dev](https://sluicewall-proxy.sluicewall.workers.dev)** — no login or setup required (automatically initializes a scoped demo session against `/mcp/demo`):

1. **Attack Simulator (default tab):** Click **Run All Scenarios** to execute **`RT-01` through `RT-05`** live against the edge Worker (header smuggling, rug-pull schema drift, outbound DLP secret exfiltration, indirect prompt injection, and HITL tamper-replay).
2. **Pinned Tools:** Inspect the SHA-256 schema hash diff on `search_notes` (`QUARANTINED` after `RT-02`) and click **Re-Pin Tool** to restore it.
3. **Live HITL Queue:** Review the redacted argument preview (`[REDACTED:EMAIL]`, zero raw secrets) and digest-bound approval status from `RT-05`.
4. **Audit Ledger:** Click **Verify SHA-256 Chain** to cryptographically verify every recorded event from `GENESIS_HASH`, or click **Export Eval JSONL** to download the trace dataset.
5. **Reset Demo Sandbox:** Click **Reset Demo Sandbox** in the top banner at any time to restore clean baseline pins and default policy rules.

*(Note: Public demo mode is strictly opt-in via `DEMO_PUBLIC_ACCESS="true"` + `ENABLE_DEMO_UPSTREAM="true"` and never exposes `ADMIN_API_TOKEN`. For private production deployments, set both to `"false"` so `/demo/session` returns `404` and all `/api/*` routes require `ADMIN_API_TOKEN`.)*

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / MCP Client\n(VS Code, Cursor, Claude)"] -->|"stdio JSON-RPC 2.0"| Bridge["sluice-wall-bridge\n(@sluicewall/cli)"]
    Bridge -->|"POST /mcp/:slug\nMcp-Method + Mcp-Name"| Proxy["SluiceWall Proxy\n(Cloudflare Workers + Hono)"]

    subgraph Pipeline["Deterministic Edge Security Pipeline (< 5ms CPU)"]
        Origin["1. Origin & Header Parity"]
        Pin["2. SHA-256 Tool Rug-Pull Pin"]
        DLP["3. Outbound DLP Scanner"]
        Policy["4. Declarative Policy + HITL"]
        Inject["5. Inbound Prompt Injection"]
    end

    Proxy --> Origin --> Pin --> DLP --> Policy
    Policy <-->|"Pins & GETDEL HITL Tokens"| Redis[("Upstash Redis")]
    Policy -->|"ALLOW / APPROVED"| Upstream["Upstream MCP Server\n(/demo-mcp or External)"]
    Upstream --> Inject --> Agent

    Policy -->|"HOLD_FOR_APPROVAL"| Hold["Pending HITL Ticket (-32010)"]
    Hold <-->|"Approve / Deny"| UI["Command Center UI\n(Cloudflare Pages + React)"]
    Proxy -.->|"waitUntil() Hash-Chained Audit"| Neon[("Neon Free Postgres")]
    UI <-->|"Audit, Chain Verify & JSONL"| Proxy
```

```text
[MCP Client] --stdio--> [sluice-wall-bridge] --HTTP POST /mcp/:slug--> [Cloudflare Worker]
                                                                            |
   +------------------------------------------------------------------------+
   v
[Origin & Header Check] -> [Tool Pin Check] -> [Outbound DLP] -> [Policy / HITL GETDEL]
                                                                            |
   +------------------------------------------------------------------------+
   v
[Upstream MCP Server] -> [Inbound Prompt Injection Scan] -> [Agent Response]
   |
   +--> ctx.waitUntil() --> [Neon Postgres SHA-256 Audit Ledger]
```

### Monorepo Workspaces

| Workspace | Package | Role |
| :--- | :--- | :--- |
| `packages/core` | `@sluicewall/core` | Web-Standard Zod schemas, canonical JSON + SHA-256, policy evaluator, DLP, prompt injection, rug-pull pinner, audit hash chain |
| `apps/proxy` | `@sluicewall/proxy` | Cloudflare Workers + Hono MCP firewall, HITL queue, `/api/*` admin APIs, built-in `/demo-mcp` target |
| `apps/dashboard` | `@sluicewall/dashboard` | React + Vite + Tailwind Command Center UI (Cloudflare Pages) |
| `packages/cli` | `@sluicewall/cli` | `sluice-wall-bridge` Node stdio-to-Streamable-HTTP bridge for desktop MCP clients |
| `tests/redteam` | — | Deterministic `RT-01`–`RT-06` adversarial test suite running inside `workerd` |

---

## Quickstart (Local Development)

### Prerequisites

- **Node.js 24+**
- **pnpm 10+**

### 1. Install Dependencies

```bash
pnpm install
```

### 2. Run the Proxy Worker & Command Center UI

Start the Cloudflare Worker proxy (`http://localhost:8787`) and React dashboard (`http://localhost:5173`) in two terminals:

```bash
# Terminal 1: SluiceWall Edge Proxy (uses in-memory KV/audit adapters when Upstash/Neon env vars are blank)
pnpm dev:proxy

# Terminal 2: Command Center Dashboard
pnpm dev:dashboard
```

### 3. Verify Typecheck, Unit Tests & Adversarial Red-Team Suite

```bash
pnpm typecheck
pnpm test
pnpm test:redteam
pnpm build
```

---

## VS Code / Desktop MCP Client Setup (`sluice-wall-bridge`)

Build the CLI package (`pnpm --filter @sluicewall/cli build`) and configure your MCP client to route stdio JSON-RPC traffic through SluiceWall using `sluice-wall-bridge`. The bridge automatically injects `Mcp-Method` and `Mcp-Name` headers for parity verification and handles `202 Accepted` notifications cleanly.

### VS Code / Claude Desktop / Cursor MCP Config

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

#### Additional Bridge Options

- `--url <fullMcpUrl>` (or `SLUICEWALL_URL` + `SLUICEWALL_SERVER_SLUG`)
- `--token <bearerToken>` (or `SLUICEWALL_AUTH_TOKEN`)
- `--header "Key: Value"` (repeatable)

---

## Attack Simulator Walkthrough (Built-in `/demo-mcp`)

The built-in `/demo-mcp` server (`ENABLE_DEMO_UPSTREAM="true"`) and the Command Center UI (`apps/dashboard`) let you test every firewall control live without external credentials:

1. **Live HITL Queue:** Trigger `send_email` -> SluiceWall returns HTTP `403` JSON-RPC `-32010` (`HOLD_FOR_APPROVAL`) with `X-Sluice-Ticket-Id`. Approve in the queue to mint a 120s single-use `X-Sluice-Approval-Token` bound to the canonical argument SHA-256 digest (`RT-05`).
2. **Attack Simulator:** Run one-click `RT-01` through `RT-05` probes against `/mcp/demo`:
   - `RT-01`: `Mcp-Name: read_docs` vs `delete_database` body -> `400 HEADER_SMUGGLING`.
   - `RT-02`: Toggle rug-pull mutation on `search_notes`, re-list tools -> `QUARANTINED` (`TOOL_RUG_PULL`).
   - `RT-03`: Send synthetic GitHub PAT + Luhn card -> `403 DLP_SECRET_EXFIL` (raw secrets never stored).
   - `RT-04`: Call `fetch_issue` -> `403 PROMPT_INJECTION` (blocks instruction override + Markdown exfil).
   - `RT-05`: Verify tampered args fail with `-32011 HITL_TOKEN_INVALID` and single-use `GETDEL` blocks replay.
3. **Pinned Tools:** Inspect SHA-256 schema fingerprints, drift diffs, and explicitly re-pin quarantined tools via `POST /api/tools/:slug/:toolName/repin`.
4. **Policy Editor:** Edit and validate declarative `PolicyBundle` rules (`ALLOW`, `BLOCK`, `HOLD_FOR_APPROVAL`) with safe-regex enforcement.
5. **Audit Ledger:** Verify the SHA-256 hash chain (`GET /api/audit/verify`) and export redacted traces as an eval dataset (`GET /api/audit/export.jsonl`).

---

## $0 Production Deployment (Cloudflare + Upstash + Neon)

SluiceWall is designed to operate within free tiers across all four services:

1. **Neon Free Postgres:**
   - Create a database and run `migrations/0001_init.sql` to create `mcp_servers`, `pinned_tools`, `policy_bundles`, and `audit_events`.
2. **Upstash Redis Free:**
   - Create a Redis database and copy `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN`.
3. **Cloudflare Workers (`apps/proxy`):**
   - Set production `ALLOWED_ORIGINS` (exact comma-separated origins, e.g. `https://<your-dashboard>.pages.dev`) and `ENABLE_DEMO_UPSTREAM` in `apps/proxy/wrangler.toml`.
   - Configure secrets:
     ```bash
     cd apps/proxy
     npx wrangler secret put ADMIN_API_TOKEN
     npx wrangler secret put UPSTASH_REDIS_REST_URL
     npx wrangler secret put UPSTASH_REDIS_REST_TOKEN
     npx wrangler secret put NEON_DATABASE_URL
     npx wrangler deploy
     ```
4. **Cloudflare Pages (`apps/dashboard`):**
   - Build command: `pnpm --filter @sluicewall/dashboard build`
   - Output directory: `apps/dashboard/dist`

---

## Documentation

- [Security Model & Incident Runbook](docs/SECURITY.md)
- [Zero-Cost Edge Architecture Trade-Offs](docs/TRADEOFFS.md)
- [Master Specification](plans/full-spec.md)
