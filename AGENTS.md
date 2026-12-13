---
trigger: always_on
---

# SluiceWall Workspace Rules

SluiceWall (`sluice-wall`) is an Open-Source MCP Agent Firewall & Human-in-the-Loop Audit Command Center targeting Model Context Protocol `2026-07-28` Streamable HTTP (backward-compatible with `2025-03-26`).

Refer to `plans/full-spec.md` as the frozen single source of truth for schemas, endpoints, database migrations, and milestones.

## Non-Negotiable Architecture & Security Invariants

1. **Web Standard Runtime Only (`packages/core`, `apps/proxy`):**
   - MUST use Web Standard APIs only (`fetch`, `crypto.subtle`, `TextEncoder`, `ReadableStream`, `URL`, `Request`, `Response`, `Headers`).
   - MUST NOT import or reference Node-only built-ins or globals (`fs`, `net`, `tls`, `path`, `node:crypto`, `Buffer`, `process` except via `c.env` in Cloudflare Workers).
   - Only `packages/cli` (`sluice-wall-bridge`) may use Node stdio/process APIs.

2. **Strict Fail-Closed Default:**
   - Unconfigured or empty `ALLOWED_ORIGINS` MUST deny requests with HTTP `403` (`ORIGIN_DENIED`).
   - Disallowed `Origin` headers (including `Origin: null`, empty `Origin`, or any origin not matching `ALLOWED_ORIGINS` exactly) MUST return HTTP `403` (`ORIGIN_DENIED`). Non-browser MCP clients omitting `Origin` pass the browser-origin check when `ALLOWED_ORIGINS` is configured.
   - `Mcp-Method` or `Mcp-Name` header-vs-body mismatches MUST return HTTP `400` JSON-RPC `-32600` (`HEADER_SMUGGLING`) before any upstream call.
   - Unknown policy rules, unapproved tools without a matching `ALLOW` rule, or unreachable Upstash Redis during `HOLD_FOR_APPROVAL` MUST block/deny immediately.

3. **10ms Edge CPU Budget & ReDoS Safety:**
   - Every regex in `packages/core/src/scanners/` MUST be linear-time (no nested quantifiers or catastrophic backtracking) and complete in `< 2ms` on adversarial 10KB inputs.
   - Offload Neon Postgres audit writes in `apps/proxy` via `c.executionCtx.waitUntil(...)`.

4. **Zero Secret Persistence:**
   - Never persist raw secrets (GitHub PATs, AWS keys, JWTs, Luhn-valid credit card numbers, private keys, SSNs) or unredacted sensitive tool arguments to Upstash Redis, Neon Postgres, or logs.
   - Persist only redacted previews, canonical SHA-256 digests, and threat category labels.

5. **Canonical Identifiers (Never Diverge):**
   - Package scopes: `@sluicewall/core`, `@sluicewall/proxy`, `@sluicewall/dashboard`, `@sluicewall/cli`
   - Local stdio bridge binary: `sluice-wall-bridge`
   - Custom HTTP headers: `X-Sluice-Decision`, `X-Sluice-Threat`, `X-Sluice-Ticket-Id`, `X-Sluice-Approval-Token`
   - Upstash Redis keyspace: `sw:hold:{ticketId}`, `sw:approve:{approvalToken}`, `sw:toolpin:{serverSlug}:{toolName}`

6. **Code & Verification Standards:**
   - Keep `verbatimModuleSyntax: true` clean (use `import type` for type-only imports).
   - Every change MUST pass `pnpm typecheck` and `pnpm test` across affected workspaces before finishing.
