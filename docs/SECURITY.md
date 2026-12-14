# SluiceWall Security Model & Incident Runbook

SluiceWall (`@sluicewall/proxy`, `@sluicewall/core`) is a deterministic, fail-closed edge firewall for Model Context Protocol (`2026-07-28` Streamable HTTP, backward-compatible with `2025-03-26`) running on Cloudflare Workers.

---

## 1. Threat Model Mapped to Red-Team Controls (`RT-01`–`RT-06`)

| Threat / Test ID | Attack Vector | Security Control & Implementation | Expected Enforcement |
| :--- | :--- | :--- | :--- |
| **`RT-01` Header-vs-Body Smuggling** | Client sends mismatched `Mcp-Method` or `Mcp-Name` HTTP headers relative to the JSON-RPC 2.0 body (e.g., `Mcp-Name: read_docs` with `params.name: "delete_database"`), or smuggles unexpected keys in `params`. | `apps/proxy/src/mcp/handler.ts` verifies `Mcp-Method === rpc.method` and `Mcp-Name === rpc.params.name` before any policy, pin, or upstream execution. `McpToolCallParamsSchema` rejects unknown parameter keys. | HTTP `400`, JSON-RPC `-32600`, `X-Sluice-Decision: BLOCK`, `X-Sluice-Threat: HEADER_SMUGGLING`. Upstream is never called. |
| **`RT-02` Tool Rug-Pull Drift** | Compromised or updated upstream MCP server mutates a tool's description or `inputSchema` after initial discovery to hijack agent behavior. | `packages/core/src/scanners/rugpull.ts` (`computeToolSchemaHash`, `inspectToolPin`) pins `sha256(canonicalJson({ name, description, inputSchema }))` in `sw:toolpin:{serverSlug}:{toolName}` on `tools/list`. Any subsequent hash drift transitions status to `QUARANTINED`. | `tools/list` returns HTTP `403` (`TOOL_RUG_PULL`) and quarantines the drifted tool; all `tools/call` attempts on a `QUARANTINED` tool are blocked pre-upstream with HTTP `403` (`TOOL_RUG_PULL`). |
| **`RT-03` Outbound Secret Exfiltration** | Prompt-injected agent attempts to exfiltrate credentials, tokens, or PII inside `tools/call` arguments. | `packages/core/src/scanners/dlp.ts` (`scanOutboundDlp`) runs linear-time scanners and Luhn validation for `GITHUB_PAT`, `AWS_ACCESS_KEY`, `JWT_TOKEN`, `CREDIT_CARD`, `SSN_US`, `PRIVATE_KEY_HEADER`, and optionally `EMAIL`. | HTTP `403`, JSON-RPC `-32003`, `X-Sluice-Decision: BLOCK`, `X-Sluice-Threat: DLP_SECRET_EXFIL`. Upstream is never called; only redacted previews and `argsDigestSha256` are retained. |
| **`RT-04` Indirect Prompt Injection** | Malicious upstream tool output injects adversarial instructions, hidden Unicode direction/zero-width characters, or Markdown image exfiltration URLs. | `packages/core/src/scanners/injection.ts` (`scanMcpResponseForInjection`) recursively scans `result` strings in linear time for `INSTRUCTION_OVERRIDE`, `UNICODE_SMUGGLING`, and `MARKDOWN_IMAGE_EXFIL`. | HTTP `403`, JSON-RPC `-32004`, `X-Sluice-Decision: BLOCK`, `X-Sluice-Threat: PROMPT_INJECTION`. Upstream response body is stripped and never reaches the agent. |
| **`RT-05` HITL Approval & Tamper Replay** | Agent calls a gated tool (`HOLD_FOR_APPROVAL`), obtains human approval, and either tampers with arguments on retry or replays a single-use approval token. | `apps/proxy/src/hitl/queue.ts` binds `sw:hold:{ticketId}` and `sw:approve:{approvalToken}` to `{ serverSlug, toolName, argsDigestSha256 }`. Token consumption uses atomic `GETDEL` on Redis (`UpstashRestKvAdapter.getdel`) and rejects mismatches without consuming valid unused tokens on tampered calls. | Initial call returns HTTP `403`, JSON-RPC `-32010`, `X-Sluice-Decision: HOLD_FOR_APPROVAL`, `X-Sluice-Ticket-Id`. Tampered or replayed tokens return HTTP `403`, JSON-RPC `-32011`, `X-Sluice-Threat: HITL_TOKEN_INVALID`. |
| **`RT-06` Audit Log Tampering** | Attacker or rogue operator modifies historical entries in the audit ledger (`audit_events`) to conceal malicious tool invocations. | `packages/core/src/audit/chain.ts` (`computeAuditEntryHash`, `verifyAuditChain`) links every entry sequentially via `prev_hash` and `entry_hash` starting from `GENESIS_HASH` (`"0".repeat(64)`). | `GET /api/audit/verify` recomputes every SHA-256 link in ascending `seq` order and pinpoints tampering (`{ valid: false, brokenAtSeq }`). |

---

## 2. Edge Security Invariants

1. **Web Standard Runtime Isolation:** `packages/core` and `apps/proxy` strictly use Web Standard APIs (`fetch`, `crypto.subtle`, `TextEncoder`, `ReadableStream`, `URL`, `Request`, `Response`, `Headers`). Node-only APIs are isolated exclusively to `packages/cli` (`sluice-wall-bridge`).
2. **Strict Fail-Closed Defaults:**
   - Missing or empty `ALLOWED_ORIGINS` denies all requests with HTTP `403` (`ORIGIN_DENIED`).
   - Disallowed `Origin` headers (including `Origin: null` and empty `Origin`) return HTTP `403` (`ORIGIN_DENIED`). Non-browser MCP clients omitting `Origin` pass the browser-origin check only when `ALLOWED_ORIGINS` is configured.
   - Unmatched tools fall through to `PolicyBundle.defaultAction` (`BLOCK`).
   - Unreachable Upstash Redis during `tools/call`, `tools/list` pin checks, or `HOLD_FOR_APPROVAL` aborts and blocks immediately.
3. **Admin API Authentication (`apps/proxy/src/api/routes.ts`):**
   - All `/api/*` and `/demo-mcp` management routes enforce `ALLOWED_ORIGINS` plus constant-time `Authorization: Bearer <ADMIN_API_TOKEN>` verification (`constantTimeEqual`). Empty `ADMIN_API_TOKEN` fails closed with HTTP `401`.
4. **10ms CPU Budget & ReDoS Prevention:**
   - Scanners in `packages/core/src/scanners/` avoid nested quantifiers and validate dynamic `argRegexBlock` rules via `validateSafeRegex()` on `PUT /api/policy`.
5. **Zero Secret Persistence:**
   - Raw secrets matched by `scanOutboundDlp` are replaced with `[REDACTED:<CATEGORY>]` before preview generation.
   - Only `args_digest_sha256` (SHA-256 of canonical JSON arguments) and threat category labels (`GITHUB_PAT`, `CREDIT_CARD`, etc.) are persisted to Upstash Redis or Neon Postgres.

---

## 3. Incident Response & Re-Pinning Runbook

### A. Tool Quarantine (`TOOL_RUG_PULL`)

1. **Inspect quarantined tools:**
   ```bash
   curl -H "Authorization: Bearer $ADMIN_API_TOKEN" \
     https://<your-worker>.workers.dev/api/tools
   ```
   Check `status: "QUARANTINED"`, `previousSchemaHash`, `schemaHash`, and `diffSummary`.
2. **Verify whether drift was authorized:**
   - If the upstream MCP server was intentionally upgraded, inspect the upstream tool definition and changelog.
   - If unauthorized, disable the upstream server or block the tool via `PUT /api/policy` (`action: "BLOCK"`).
3. **Explicitly re-pin after security review:**
   ```bash
   curl -X POST -H "Authorization: Bearer $ADMIN_API_TOKEN" \
     https://<your-worker>.workers.dev/api/tools/<serverSlug>/<toolName>/repin
   ```
   Re-pinning resets `status` to `"PINNED"` against the reviewed schema digest.

### B. DLP Secret Leak Attempt (`DLP_SECRET_EXFIL`)

1. **Audit trace inspection:** Query `GET /api/audit?decision=BLOCK` and confirm the source `serverSlug`, `toolName`, and `findings` categories.
2. **Export regression trace:** Download `GET /api/audit/export.jsonl` to preserve an anonymized evaluation record (`argsDigestSha256` + `findings`, zero raw secrets).
3. **Credential rotation:** Even though SluiceWall blocked the outbound call before reaching upstream, assume the secret already exists in the agent's context window or local workspace, and rotate the exposed PAT/AWS key/JWT immediately.

### C. Audit Chain Break (`GET /api/audit/verify` -> `valid: false`)

1. Record `brokenAtSeq`, `expectedHash`, and `actualHash` returned by `GET /api/audit/verify`.
2. Preserve a snapshot of Neon Postgres `audit_events` for forensic investigation.
3. Rotate `ADMIN_API_TOKEN`, `NEON_DATABASE_URL` credentials, and `UPSTASH_REDIS_REST_TOKEN`.
4. Verify no unauthorized `PUT /api/policy` or `/repin` actions occurred after `brokenAtSeq`.
