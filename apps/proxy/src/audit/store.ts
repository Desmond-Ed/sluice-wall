import {
  GENESIS_HASH,
  computeAuditEntryHash,
  verifyAuditChain,
} from "@sluicewall/core";
import type {
  AuditChainVerificationResult,
  AuditEventRecord,
  PolicyAction,
  ThreatCategory,
} from "@sluicewall/core";

export interface AuditAppendInput {
  serverSlug: string;
  mcpMethod: string;
  toolName?: string | null;
  decision: PolicyAction;
  threatCategory?: ThreatCategory | null;
  ruleId?: string | null;
  argsDigestSha256: string;
  findings?: string[];
  latencyMs?: number;
  createdAtIso?: string;
}

export interface AuditListOptions {
  limit?: number;
  offset?: number;
  decision?: PolicyAction;
}

export interface AuditStore {
  append(input: AuditAppendInput): Promise<AuditEventRecord>;
  flush(): Promise<void>;
  list(
    options?: AuditListOptions,
  ): Promise<{ events: AuditEventRecord[]; total: number }>;
  verify(): Promise<AuditChainVerificationResult>;
  exportJsonl(): Promise<string>;
  tamperEventForTesting?(
    seq: number,
    mutator: (event: AuditEventRecord) => AuditEventRecord,
  ): Promise<boolean>;
}

function formatJsonlLines(events: readonly AuditEventRecord[]): string {
  const sorted = [...events].sort((a, b) => a.seq - b.seq);
  return sorted
    .map((event) =>
      JSON.stringify({
        seq: event.seq,
        createdAtIso: event.createdAtIso,
        serverSlug: event.serverSlug,
        mcpMethod: event.mcpMethod,
        toolName: event.toolName,
        decision: event.decision,
        threatCategory: event.threatCategory,
        ruleId: event.ruleId,
        argsDigestSha256: event.argsDigestSha256,
        findings: event.findings,
        prevHash: event.prevHash,
        entryHash: event.entryHash,
      }),
    )
    .join("\n");
}

function normalizePagination(options?: AuditListOptions): {
  limit: number;
  offset: number;
  decision?: PolicyAction;
} {
  const rawLimit = options?.limit ?? 100;
  const rawOffset = options?.offset ?? 0;
  const limit = Math.min(500, Math.max(1, Math.floor(rawLimit)));
  const offset = Math.max(0, Math.floor(rawOffset));
  return {
    limit,
    offset,
    decision: options?.decision,
  };
}

/**
 * In-memory hash-chained audit ledger with serialized writes for concurrency safety.
 */
export class MemoryAuditStore implements AuditStore {
  private readonly events: AuditEventRecord[] = [];
  private writeQueue: Promise<void> = Promise.resolve();

  append(input: AuditAppendInput): Promise<AuditEventRecord> {
    const task = this.writeQueue.then(async () => {
      const prevEvent = this.events[this.events.length - 1];
      const seq = prevEvent ? prevEvent.seq + 1 : 1;
      const prevHash = prevEvent ? prevEvent.entryHash : GENESIS_HASH;
      const createdAtIso = input.createdAtIso ?? new Date().toISOString();
      const toolName = input.toolName ?? null;
      const threatCategory = input.threatCategory ?? null;
      const ruleId = input.ruleId ?? null;
      const findings = input.findings ? [...input.findings] : [];
      const latencyMs = Math.max(0, Math.round(input.latencyMs ?? 0));

      const entryHash = await computeAuditEntryHash({
        prevHash,
        seq,
        serverSlug: input.serverSlug,
        mcpMethod: input.mcpMethod,
        toolName,
        decision: input.decision,
        threatCategory,
        argsDigestSha256: input.argsDigestSha256,
        createdAtIso,
      });

      const record: AuditEventRecord = {
        id: crypto.randomUUID(),
        seq,
        serverSlug: input.serverSlug,
        mcpMethod: input.mcpMethod,
        toolName,
        decision: input.decision,
        threatCategory,
        ruleId,
        argsDigestSha256: input.argsDigestSha256,
        findings,
        latencyMs,
        prevHash,
        entryHash,
        createdAtIso,
      };

      this.events.push(record);
      return record;
    });

    this.writeQueue = task.then(
      () => undefined,
      () => undefined,
    );

    return task;
  }

  async flush(): Promise<void> {
    await this.writeQueue;
  }

  async list(
    options?: AuditListOptions,
  ): Promise<{ events: AuditEventRecord[]; total: number }> {
    await this.flush();
    const { limit, offset, decision } = normalizePagination(options);

    const filtered = decision
      ? this.events.filter((event) => event.decision === decision)
      : this.events;

    const ordered = [...filtered].sort((a, b) => b.seq - a.seq);
    return {
      events: ordered.slice(offset, offset + limit),
      total: filtered.length,
    };
  }

  async verify(): Promise<AuditChainVerificationResult> {
    await this.flush();
    return verifyAuditChain(this.events);
  }

  async exportJsonl(): Promise<string> {
    await this.flush();
    return formatJsonlLines(this.events);
  }

  async tamperEventForTesting(
    seq: number,
    mutator: (event: AuditEventRecord) => AuditEventRecord,
  ): Promise<boolean> {
    await this.flush();
    const idx = this.events.findIndex((event) => event.seq === seq);
    if (idx === -1) {
      return false;
    }
    const existing = this.events[idx];
    if (!existing) {
      return false;
    }
    this.events[idx] = mutator({ ...existing, findings: [...existing.findings] });
    return true;
  }
}

interface NeonSqlResponse {
  rows?: Record<string, unknown>[];
  message?: string;
}

function parseNeonEndpoint(connectionString: string): string {
  const normalized = connectionString.replace(/^postgres(?:ql)?:\/\//i, "https://");
  const parsed = new URL(normalized);
  return `https://${parsed.hostname}/sql`;
}

function mapNeonRowToAuditRecord(row: Record<string, unknown>): AuditEventRecord {
  const createdRaw = row.created_at;
  const createdAtIso =
    typeof createdRaw === "string"
      ? new Date(createdRaw).toISOString()
      : new Date().toISOString();

  const rawFindings = row.findings;
  const findings = Array.isArray(rawFindings)
    ? rawFindings.filter((item): item is string => typeof item === "string")
    : [];

  return {
    id: String(row.id),
    seq: Number(row.seq),
    serverSlug: String(row.server_slug),
    mcpMethod: String(row.mcp_method),
    toolName: row.tool_name === null || row.tool_name === undefined ? null : String(row.tool_name),
    decision: String(row.decision) as PolicyAction,
    threatCategory:
      row.threat_category === null || row.threat_category === undefined
        ? null
        : (String(row.threat_category) as ThreatCategory),
    ruleId:
      row.rule_id === null || row.rule_id === undefined ? null : String(row.rule_id),
    argsDigestSha256: String(row.args_digest_sha256),
    findings,
    latencyMs: Number(row.latency_ms ?? 0),
    prevHash: String(row.prev_hash),
    entryHash: String(row.entry_hash),
    createdAtIso,
  };
}

/**
 * Neon serverless HTTP SQL audit store backed by `audit_events`.
 */
export class NeonHttpAuditStore implements AuditStore {
  private readonly endpointUrl: string;
  private readonly connectionString: string;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(connectionString: string) {
    this.connectionString = connectionString;
    this.endpointUrl = parseNeonEndpoint(connectionString);
  }

  private async query(
    sql: string,
    params: unknown[] = [],
  ): Promise<Record<string, unknown>[]> {
    const response = await fetch(this.endpointUrl, {
      method: "POST",
      headers: {
        "Neon-Connection-String": this.connectionString,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ query: sql, params }),
    });

    if (!response.ok) {
      throw new Error(
        `Neon HTTP SQL error: HTTP ${response.status} ${response.statusText}`,
      );
    }

    const payload = (await response.json()) as NeonSqlResponse;
    if (typeof payload.message === "string" && payload.message.length > 0 && !payload.rows) {
      throw new Error(`Neon SQL query error: ${payload.message}`);
    }

    return Array.isArray(payload.rows) ? payload.rows : [];
  }

  append(input: AuditAppendInput): Promise<AuditEventRecord> {
    const task = this.writeQueue.then(async () => {
      const createdAtIso = input.createdAtIso ?? new Date().toISOString();
      const toolName = input.toolName ?? null;
      const threatCategory = input.threatCategory ?? null;
      const ruleId = input.ruleId ?? null;
      const findings = input.findings ? [...input.findings] : [];
      const latencyMs = Math.max(0, Math.round(input.latencyMs ?? 0));

      const maxAttempts = 5;
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        const latestRows = await this.query(
          "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
        );
        const latest = latestRows[0];
        const seq = latest ? Number(latest.seq) + 1 : 1;
        const prevHash = latest ? String(latest.entry_hash) : GENESIS_HASH;

        const entryHash = await computeAuditEntryHash({
          prevHash,
          seq,
          serverSlug: input.serverSlug,
          mcpMethod: input.mcpMethod,
          toolName,
          decision: input.decision,
          threatCategory,
          argsDigestSha256: input.argsDigestSha256,
          createdAtIso,
        });

        try {
          const inserted = await this.query(
            `INSERT INTO audit_events (
              seq,
              server_slug,
              mcp_method,
              tool_name,
              decision,
              threat_category,
              rule_id,
              args_digest_sha256,
              findings,
              latency_ms,
              prev_hash,
              entry_hash,
              created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            RETURNING id, seq, server_slug, mcp_method, tool_name, decision, threat_category, rule_id, args_digest_sha256, findings, latency_ms, prev_hash, entry_hash, created_at`,
            [
              seq,
              input.serverSlug,
              input.mcpMethod,
              toolName,
              input.decision,
              threatCategory,
              ruleId,
              input.argsDigestSha256,
              findings,
              latencyMs,
              prevHash,
              entryHash,
              createdAtIso,
            ],
          );

          const row = inserted[0];
          if (!row) {
            throw new Error("Neon SQL insert returned no rows");
          }
          return mapNeonRowToAuditRecord(row);
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          const isUniqueConflict =
            message.includes("23505") ||
            message.toLowerCase().includes("duplicate key");
          if (isUniqueConflict && attempt < maxAttempts) {
            continue;
          }
          throw err;
        }
      }

      throw new Error("Neon SQL audit append exceeded max retry attempts");
    });

    this.writeQueue = task.then(
      () => undefined,
      () => undefined,
    );

    return task;
  }

  async flush(): Promise<void> {
    await this.writeQueue;
  }

  async list(
    options?: AuditListOptions,
  ): Promise<{ events: AuditEventRecord[]; total: number }> {
    await this.flush();
    const { limit, offset, decision } = normalizePagination(options);

    const countRows = decision
      ? await this.query(
          "SELECT COUNT(*)::int AS total FROM audit_events WHERE decision = $1",
          [decision],
        )
      : await this.query("SELECT COUNT(*)::int AS total FROM audit_events");

    const total = Number(countRows[0]?.total ?? 0);

    const rows = decision
      ? await this.query(
          `SELECT id, seq, server_slug, mcp_method, tool_name, decision, threat_category, rule_id, args_digest_sha256, findings, latency_ms, prev_hash, entry_hash, created_at
           FROM audit_events
           WHERE decision = $1
           ORDER BY seq DESC
           LIMIT $2 OFFSET $3`,
          [decision, limit, offset],
        )
      : await this.query(
          `SELECT id, seq, server_slug, mcp_method, tool_name, decision, threat_category, rule_id, args_digest_sha256, findings, latency_ms, prev_hash, entry_hash, created_at
           FROM audit_events
           ORDER BY seq DESC
           LIMIT $1 OFFSET $2`,
          [limit, offset],
        );

    return {
      events: rows.map(mapNeonRowToAuditRecord),
      total,
    };
  }

  async verify(): Promise<AuditChainVerificationResult> {
    await this.flush();
    const rows = await this.query(
      `SELECT id, seq, server_slug, mcp_method, tool_name, decision, threat_category, rule_id, args_digest_sha256, findings, latency_ms, prev_hash, entry_hash, created_at
       FROM audit_events
       ORDER BY seq ASC`,
    );
    return verifyAuditChain(rows.map(mapNeonRowToAuditRecord));
  }

  async exportJsonl(): Promise<string> {
    await this.flush();
    const rows = await this.query(
      `SELECT id, seq, server_slug, mcp_method, tool_name, decision, threat_category, rule_id, args_digest_sha256, findings, latency_ms, prev_hash, entry_hash, created_at
       FROM audit_events
       ORDER BY seq ASC`,
    );
    return formatJsonlLines(rows.map(mapNeonRowToAuditRecord));
  }
}
