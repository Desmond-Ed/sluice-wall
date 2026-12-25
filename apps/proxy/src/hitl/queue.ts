import {
  DEFAULT_DEMO_POLICY_BUNDLE,
  FAIL_CLOSED_POLICY_BUNDLE,
  PolicyBundleSchema,
  REDIS_KEYS,
  computeToolSchemaHash,
  matchWildcard,
} from "@sluicewall/core";
import type {
  ApprovalTokenGrant,
  HitlTicket,
  McpToolDefinition,
  PinnedToolRecord,
  PolicyBundle,
} from "@sluicewall/core";

export interface KvAdapter {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds?: number): Promise<void>;
  setNx(key: string, value: string, ttlSeconds: number): Promise<boolean>;
  del(key: string): Promise<void>;
  getdel(key: string): Promise<string | null>;
  keys(pattern: string): Promise<string[]>;
  sadd(key: string, member: string): Promise<void>;
  srem(key: string, member: string): Promise<void>;
  smembers(key: string): Promise<string[]>;
}

interface MemoryKvEntry {
  value: string;
  expiresAtMs: number | null;
}

/**
 * In-memory KV adapter with deterministic TTL enforcement, atomic SET NX, Sets, and GETDEL.
 */
export class MemoryKvAdapter implements KvAdapter {
  private readonly store = new Map<string, MemoryKvEntry>();
  private readonly sets = new Map<string, Set<string>>();

  private getValidEntry(key: string): MemoryKvEntry | null {
    const entry = this.store.get(key);
    if (!entry) {
      return null;
    }
    if (entry.expiresAtMs !== null && entry.expiresAtMs <= Date.now()) {
      this.store.delete(key);
      return null;
    }
    return entry;
  }

  async get(key: string): Promise<string | null> {
    const entry = this.getValidEntry(key);
    return entry ? entry.value : null;
  }

  async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    if (ttlSeconds !== undefined && ttlSeconds <= 0) {
      this.store.delete(key);
      return;
    }
    const expiresAtMs =
      ttlSeconds !== undefined ? Date.now() + ttlSeconds * 1000 : null;
    this.store.set(key, { value, expiresAtMs });
  }

  async setNx(key: string, value: string, ttlSeconds: number): Promise<boolean> {
    if (this.getValidEntry(key) !== null) {
      return false;
    }
    await this.set(key, value, ttlSeconds);
    return true;
  }

  async del(key: string): Promise<void> {
    this.store.delete(key);
  }

  async getdel(key: string): Promise<string | null> {
    const entry = this.getValidEntry(key);
    if (!entry) {
      return null;
    }
    this.store.delete(key);
    return entry.value;
  }

  async keys(pattern: string): Promise<string[]> {
    const now = Date.now();
    const matched: string[] = [];
    for (const [key, entry] of this.store.entries()) {
      if (entry.expiresAtMs !== null && entry.expiresAtMs <= now) {
        this.store.delete(key);
        continue;
      }
      if (matchWildcard(pattern, key)) {
        matched.push(key);
      }
    }
    return matched;
  }

  async sadd(key: string, member: string): Promise<void> {
    let set = this.sets.get(key);
    if (!set) {
      set = new Set<string>();
      this.sets.set(key, set);
    }
    set.add(member);
  }

  async srem(key: string, member: string): Promise<void> {
    this.sets.get(key)?.delete(member);
  }

  async smembers(key: string): Promise<string[]> {
    const set = this.sets.get(key);
    return set ? Array.from(set) : [];
  }
}

interface UpstashRestResponse {
  result?: unknown;
  error?: string;
}

/**
 * Fail-closed Upstash Redis REST adapter using Web Standard fetch.
 */
export class UpstashRestKvAdapter implements KvAdapter {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
  }

  private async execute(command: string[]): Promise<unknown> {
    const response = await fetch(this.baseUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(command),
    });

    if (!response.ok) {
      throw new Error(
        `Upstash Redis REST error: HTTP ${response.status} ${response.statusText}`,
      );
    }

    const payload = (await response.json()) as UpstashRestResponse;
    if (typeof payload.error === "string" && payload.error.length > 0) {
      throw new Error(`Upstash Redis command error: ${payload.error}`);
    }

    return payload.result;
  }

  async get(key: string): Promise<string | null> {
    const result = await this.execute(["GET", key]);
    return typeof result === "string" ? result : null;
  }

  async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    if (ttlSeconds !== undefined) {
      const ttl = Math.max(1, Math.floor(ttlSeconds));
      await this.execute(["SET", key, value, "EX", String(ttl)]);
      return;
    }
    await this.execute(["SET", key, value]);
  }

  async setNx(key: string, value: string, ttlSeconds: number): Promise<boolean> {
    const ttl = Math.max(1, Math.floor(ttlSeconds));
    const result = await this.execute(["SET", key, value, "EX", String(ttl), "NX"]);
    return result === "OK";
  }

  async del(key: string): Promise<void> {
    await this.execute(["DEL", key]);
  }

  async getdel(key: string): Promise<string | null> {
    const result = await this.execute(["GETDEL", key]);
    return typeof result === "string" ? result : null;
  }

  async keys(pattern: string): Promise<string[]> {
    const result = await this.execute(["KEYS", pattern]);
    if (!Array.isArray(result)) {
      return [];
    }
    return result.filter((item): item is string => typeof item === "string");
  }

  async sadd(key: string, member: string): Promise<void> {
    await this.execute(["SADD", key, member]);
  }

  async srem(key: string, member: string): Promise<void> {
    await this.execute(["SREM", key, member]);
  }

  async smembers(key: string): Promise<string[]> {
    const result = await this.execute(["SMEMBERS", key]);
    if (!Array.isArray(result)) {
      return [];
    }
    return result.filter((item): item is string => typeof item === "string");
  }
}

const INDEX_HOLDS_KEY = "sw:index:holds";
const INDEX_TOOLPINS_KEY = "sw:index:toolpins";
const ACTIVE_POLICY_KEY = "sw:policy:active";
const DEMO_RUGPULL_KEY = "sw:demo:rugpull";

export type HitlTicketErrorCode = "NOT_FOUND" | "CONFLICT";

export class HitlTicketError extends Error {
  readonly code: HitlTicketErrorCode;

  constructor(code: HitlTicketErrorCode, message: string) {
    super(message);
    this.name = "HitlTicketError";
    this.code = code;
  }
}

export interface CreateHoldTicketInput {
  serverSlug: string;
  toolName: string;
  argsDigestSha256: string;
  redactedArgsPreview: string;
  ttlSeconds: number;
}

export interface ConsumeApprovalTokenInput {
  token: string;
  serverSlug: string;
  toolName: string;
  argsDigestSha256: string;
}

export type ConsumeApprovalTokenResult =
  | { valid: true; grant: ApprovalTokenGrant }
  | { valid: false; reason: string };

function safeJsonParse<T>(raw: string | null): T | null {
  if (!raw) {
    return null;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function isExpiredIso(expiresAtIso: string, nowMs: number = Date.now()): boolean {
  const parsed = Date.parse(expiresAtIso);
  return !Number.isFinite(parsed) || parsed <= nowMs;
}

function extractInputSchemaKeys(
  inputSchema: Record<string, unknown> | undefined,
): string[] {
  if (!inputSchema || typeof inputSchema !== "object") {
    return [];
  }
  const properties = inputSchema.properties;
  if (!properties || typeof properties !== "object" || Array.isArray(properties)) {
    return [];
  }
  return Object.keys(properties as Record<string, unknown>).sort();
}

/**
 * Manages HITL approval tickets, single-use bound tokens, tool pins, and active policies.
 */
export class HitlAndPinStore {
  constructor(private readonly kv: KvAdapter) {}

  async createHoldTicket(input: CreateHoldTicketInput): Promise<HitlTicket> {
    const ticketId = crypto.randomUUID();
    const nowMs = Date.now();
    const ttlSeconds = Math.max(1, Math.floor(input.ttlSeconds));
    const ticket: HitlTicket = {
      ticketId,
      serverSlug: input.serverSlug,
      toolName: input.toolName,
      argsDigestSha256: input.argsDigestSha256,
      redactedArgsPreview: input.redactedArgsPreview,
      status: "PENDING",
      createdAtIso: new Date(nowMs).toISOString(),
      expiresAtIso: new Date(nowMs + ttlSeconds * 1000).toISOString(),
    };

    // Fail closed if primary ticket write throws.
    await this.kv.set(REDIS_KEYS.hold(ticketId), JSON.stringify(ticket), ttlSeconds);
    await this.kv.sadd(INDEX_HOLDS_KEY, ticketId);

    return ticket;
  }

  async listHoldTickets(): Promise<HitlTicket[]> {
    const ticketIds = await this.kv.smembers(INDEX_HOLDS_KEY);
    if (ticketIds.length === 0) {
      return [];
    }

    const nowMs = Date.now();
    const tickets: HitlTicket[] = [];

    for (const ticketId of ticketIds) {
      const ticket = safeJsonParse<HitlTicket>(
        await this.kv.get(REDIS_KEYS.hold(ticketId)),
      );
      if (!ticket || isExpiredIso(ticket.expiresAtIso, nowMs)) {
        await this.kv.srem(INDEX_HOLDS_KEY, ticketId);
        continue;
      }
      tickets.push(ticket);
    }

    tickets.sort(
      (a, b) => Date.parse(b.createdAtIso) - Date.parse(a.createdAtIso),
    );
    return tickets;
  }

  async approveHoldTicket(
    ticketId: string,
    ttlSeconds: number = 120,
  ): Promise<{ ticket: HitlTicket; grant: ApprovalTokenGrant }> {
    const lockKey = `sw:holdlock:${ticketId}`;
    const acquired = await this.kv.setNx(lockKey, "1", 30);
    if (!acquired) {
      throw new HitlTicketError(
        "CONFLICT",
        `Hold ticket "${ticketId}" transition already in progress`,
      );
    }

    try {
      const ticket = safeJsonParse<HitlTicket>(
        await this.kv.get(REDIS_KEYS.hold(ticketId)),
      );
      if (!ticket) {
        throw new HitlTicketError("NOT_FOUND", `Hold ticket "${ticketId}" not found`);
      }

      const nowMs = Date.now();
      if (isExpiredIso(ticket.expiresAtIso, nowMs)) {
        throw new HitlTicketError("CONFLICT", `Hold ticket "${ticketId}" has expired`);
      }
      if (ticket.status !== "PENDING") {
        throw new HitlTicketError(
          "CONFLICT",
          `Hold ticket "${ticketId}" is already ${ticket.status}`,
        );
      }

      const updatedTicket: HitlTicket = {
        ...ticket,
        status: "APPROVED",
      };

      const remainingTicketTtl = Math.max(
        1,
        Math.ceil((Date.parse(ticket.expiresAtIso) - nowMs) / 1000),
      );
      await this.kv.set(
        REDIS_KEYS.hold(ticketId),
        JSON.stringify(updatedTicket),
        remainingTicketTtl,
      );

      const tokenTtl = Math.max(1, Math.floor(ttlSeconds));
      const approvalToken = crypto.randomUUID();
      const grant: ApprovalTokenGrant = {
        approvalToken,
        ticketId,
        serverSlug: ticket.serverSlug,
        toolName: ticket.toolName,
        argsDigestSha256: ticket.argsDigestSha256,
        expiresAtIso: new Date(nowMs + tokenTtl * 1000).toISOString(),
      };

      await this.kv.set(
        REDIS_KEYS.approve(approvalToken),
        JSON.stringify(grant),
        tokenTtl,
      );

      return { ticket: updatedTicket, grant };
    } finally {
      await this.kv.del(lockKey);
    }
  }

  async denyHoldTicket(ticketId: string): Promise<HitlTicket> {
    const lockKey = `sw:holdlock:${ticketId}`;
    const acquired = await this.kv.setNx(lockKey, "1", 30);
    if (!acquired) {
      throw new HitlTicketError(
        "CONFLICT",
        `Hold ticket "${ticketId}" transition already in progress`,
      );
    }

    try {
      const ticket = safeJsonParse<HitlTicket>(
        await this.kv.get(REDIS_KEYS.hold(ticketId)),
      );
      if (!ticket) {
        throw new HitlTicketError("NOT_FOUND", `Hold ticket "${ticketId}" not found`);
      }

      const nowMs = Date.now();
      if (isExpiredIso(ticket.expiresAtIso, nowMs)) {
        throw new HitlTicketError("CONFLICT", `Hold ticket "${ticketId}" has expired`);
      }
      if (ticket.status !== "PENDING") {
        throw new HitlTicketError(
          "CONFLICT",
          `Hold ticket "${ticketId}" is already ${ticket.status}`,
        );
      }

      const updatedTicket: HitlTicket = {
        ...ticket,
        status: "DENIED",
      };

      const remainingTicketTtl = Math.max(
        1,
        Math.ceil((Date.parse(ticket.expiresAtIso) - nowMs) / 1000),
      );
      await this.kv.set(
        REDIS_KEYS.hold(ticketId),
        JSON.stringify(updatedTicket),
        remainingTicketTtl,
      );

      return updatedTicket;
    } finally {
      await this.kv.del(lockKey);
    }
  }

  /**
   * RT-05 invariant: verify serverSlug, toolName, and argsDigestSha256 match
   * BEFORE deleting the token. Never delete on mismatch; consume via atomic GETDEL on match.
   */
  async consumeApprovalToken(
    input: ConsumeApprovalTokenInput,
  ): Promise<ConsumeApprovalTokenResult> {
    const key = REDIS_KEYS.approve(input.token);
    const grant = safeJsonParse<ApprovalTokenGrant>(await this.kv.get(key));

    if (!grant || isExpiredIso(grant.expiresAtIso)) {
      return { valid: false, reason: "Token not found or expired" };
    }

    if (
      grant.serverSlug !== input.serverSlug ||
      grant.toolName !== input.toolName ||
      grant.argsDigestSha256 !== input.argsDigestSha256
    ) {
      return { valid: false, reason: "Token binding mismatch" };
    }

    const consumedRaw = await this.kv.getdel(key);
    const consumedGrant = safeJsonParse<ApprovalTokenGrant>(consumedRaw);
    if (!consumedGrant || isExpiredIso(consumedGrant.expiresAtIso)) {
      return { valid: false, reason: "Token already consumed" };
    }

    return { valid: true, grant: consumedGrant };
  }

  async getToolPin(
    slug: string,
    toolName: string,
  ): Promise<PinnedToolRecord | null> {
    return safeJsonParse<PinnedToolRecord>(
      await this.kv.get(REDIS_KEYS.toolPin(slug, toolName)),
    );
  }

  async saveToolPin(record: PinnedToolRecord): Promise<void> {
    const key = REDIS_KEYS.toolPin(record.serverSlug, record.toolName);
    await this.kv.set(key, JSON.stringify(record));
    await this.kv.sadd(INDEX_TOOLPINS_KEY, key);
  }

  async listToolPins(): Promise<PinnedToolRecord[]> {
    const pinKeys = await this.kv.smembers(INDEX_TOOLPINS_KEY);
    const records: PinnedToolRecord[] = [];
    for (const key of pinKeys) {
      const record = safeJsonParse<PinnedToolRecord>(await this.kv.get(key));
      if (record) {
        records.push(record);
      }
    }
    records.sort(
      (a, b) =>
        a.serverSlug.localeCompare(b.serverSlug) ||
        a.toolName.localeCompare(b.toolName),
    );
    return records;
  }

  async repinTool(
    slug: string,
    toolName: string,
    latestTool?: McpToolDefinition,
  ): Promise<PinnedToolRecord | null> {
    const existing = await this.getToolPin(slug, toolName);
    if (!existing && !latestTool) {
      return null;
    }

    const nowIso = new Date().toISOString();
    let updated: PinnedToolRecord;

    if (latestTool) {
      const schemaHash = await computeToolSchemaHash(latestTool);
      updated = {
        serverSlug: slug,
        toolName,
        schemaHash,
        previousSchemaHash: existing?.schemaHash ?? null,
        status: "PINNED",
        descriptionPreview: (latestTool.description ?? "").slice(0, 256),
        inputSchemaKeys: extractInputSchemaKeys(latestTool.inputSchema),
        diffSummary: null,
        pinnedAtIso: existing?.pinnedAtIso ?? nowIso,
        updatedAtIso: nowIso,
      };
    } else if (existing) {
      updated = {
        ...existing,
        status: "PINNED",
        diffSummary: null,
        updatedAtIso: nowIso,
      };
    } else {
      return null;
    }

    await this.saveToolPin(updated);
    return updated;
  }

  async getActivePolicy(options?: { allowDemoDefault?: boolean }): Promise<PolicyBundle> {
    const raw = await this.kv.get(ACTIVE_POLICY_KEY);
    if (raw === null) {
      return options?.allowDemoDefault
        ? DEFAULT_DEMO_POLICY_BUNDLE
        : FAIL_CLOSED_POLICY_BUNDLE;
    }

    const parsedJson = safeJsonParse<unknown>(raw);
    if (!parsedJson) {
      return FAIL_CLOSED_POLICY_BUNDLE;
    }
    const validated = PolicyBundleSchema.safeParse(parsedJson);
    return validated.success ? validated.data : FAIL_CLOSED_POLICY_BUNDLE;
  }

  async setActivePolicy(bundle: PolicyBundle): Promise<void> {
    await this.kv.set(ACTIVE_POLICY_KEY, JSON.stringify(bundle));
  }

  async getDemoRugPull(): Promise<boolean | null> {
    try {
      const val = await this.kv.get(DEMO_RUGPULL_KEY);
      if (val === "true") return true;
      if (val === "false") return false;
      return null;
    } catch {
      return null;
    }
  }

  async setDemoRugPull(enabled: boolean): Promise<void> {
    try {
      await this.kv.set(DEMO_RUGPULL_KEY, enabled ? "true" : "false", 3600);
    } catch {
      // Non-fatal in minimal mock tests
    }
  }
}
