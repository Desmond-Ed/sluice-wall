# SluiceWall Architecture Trade-Offs

SluiceWall is engineered to run at **$0 infrastructure cost** on Cloudflare Workers Free, Cloudflare Pages, Upstash Redis Free, and Neon Free Postgres while enforcing strict security invariants inside a **10ms edge CPU budget**.

---

## 1. `< 5ms` Deterministic Scanners vs. LLM-as-a-Judge

- **Choice:** Linear-time regular expressions, Luhn checksums, canonical JSON SHA-256 digests, and deterministic glob policy evaluation (`packages/core`).
- **Why:**
  - Cloudflare Workers Free caps per-request CPU time at **10ms**. Invoking an external LLM classifier on every `tools/call` and response adds 200ms–1,500ms latency, consumes API quota/dollars, and introduces non-deterministic false negatives.
  - Deterministic scanners guarantee reproducible verdicts across unit tests, the `workerd` red-team suite (`RT-01`–`RT-06`), and production edge requests.
- **Trade-off:** Novel semantic prompt-injection phrasing that avoids instruction-override templates, invisible Unicode smuggling, or Markdown exfil links will not be caught without adding targeted rules. SluiceWall mitigates this by exporting blocked/held/approved traces via `GET /api/audit/export.jsonl` as a clean regression dataset for downstream offline evaluation.

---

## 2. Upstash REST `GETDEL` vs. Sticky Stateful Holds / Durable Objects

- **Choice:** Stateless HTTP REST calls to Upstash Redis (`sw:hold:{ticketId}`, `sw:approve:{approvalToken}`, `sw:toolpin:{serverSlug}:{toolName}`) using atomic `GETDEL` for single-use approval token consumption.
- **Why:**
  - Cloudflare Workers isolates are ephemeral and globally distributed; in-memory state is not shared across requests or regions.
  - Upstash Redis exposes an HTTP REST endpoint compatible with Web Standard `fetch()` (no raw TCP sockets required) and offers a free tier with TTL expiration and atomic `GETDEL`.
- **Trade-off:**
  - Each `tools/call` incurs a small network round-trip to Upstash (checking tool pins and, when approved, consuming `sw:approve:{token}`).
  - If Upstash is unreachable during `HOLD_FOR_APPROVAL` or token verification, SluiceWall fails closed (`BLOCK`), prioritizing safety over availability during control-plane outages.

---

## 3. Asynchronous `waitUntil()` Neon Audit Ledger vs. Synchronous Writes

- **Choice:** Offload hash-chained `audit_events` inserts to Neon Serverless HTTP (`NeonHttpAuditStore`) via `c.executionCtx.waitUntil(...)`.
- **Why:**
  - Keeping Postgres round-trips off the critical response path keeps MCP proxy overhead minimal for `ALLOW` and `BLOCK` verdicts.
  - Neon's `/sql` HTTP endpoint works directly over `fetch()` with zero Node `pg` TCP driver dependencies.
- **Trade-off:**
  - Under high concurrent write load, sequential `prev_hash` -> `entry_hash` chaining requires optimistic sequence retry on unique `seq` conflicts (implemented in `NeonHttpAuditStore.append` with up to 5 attempts).
  - If Neon experiences transient unavailability after the HTTP response is already sent to the client, the audit insert fails asynchronously rather than blocking tool execution. This is appropriate for telemetry/ledger logging when pre-execution controls (`Origin`, `HEADER_SMUGGLING`, `TOOL_RUG_PULL`, `DLP_SECRET_EXFIL`, `POLICY_BLOCKED`, `HITL`) have already been enforced synchronously.

---

## 4. Streamable HTTP HITL Retry Tokens vs. Long-Lived SSE Connection Holds

- **Choice:** Return an immediate structured JSON-RPC `-32010` (`APPROVAL_REQUIRED`) error containing `{ ticketId, status: "PENDING", expiresInSeconds }` and `X-Sluice-Ticket-Id`. Once a human approves in the Command Center, the client retries the exact `tools/call` with `X-Sluice-Approval-Token` bound to `argsDigestSha256`.
- **Why:**
  - MCP `2026-07-28` Streamable HTTP is designed around stateless HTTP POST requests rather than requiring persistent SSE/WebSocket channels to stay open for minutes while a human reviews an action.
  - Holding open Worker connections for human review times out or exhausts concurrent connection limits on edge runtimes.
  - Binding the minted token to `sha256(canonicalJson(arguments))` and consuming it with atomic `GETDEL` prevents both parameter tampering and replay attacks (`RT-05`).
- **Trade-off:** The MCP client (or local agent harness) must handle `-32010` by polling or waiting for the operator's `approvalToken` and retrying the identical request before the 120-second approval grant TTL expires.
