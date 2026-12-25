import { DurableObject } from "cloudflare:workers";
import { matchWildcard } from "@sluicewall/core";
import type { ProxyEnv } from "../env.js";
import type { KvAdapter } from "./queue.js";

interface KvRow extends Record<string, SqlStorageValue> {
  k: string;
  v: string;
  expires_at_ms: number | null;
}

interface SetRow extends Record<string, SqlStorageValue> {
  member: string;
}

/**
 * Strongly consistent SQLite-backed Durable Object implementing SluiceWall's
 * tool-pin, HITL hold queue, single-use approval token, and active policy KV semantics.
 */
export class SluiceStateDO extends DurableObject<ProxyEnv> {
  constructor(ctx: DurableObjectState, env: ProxyEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS kv_entries (
          k TEXT PRIMARY KEY,
          v TEXT NOT NULL,
          expires_at_ms INTEGER
        );
        CREATE TABLE IF NOT EXISTS kv_sets (
          k TEXT NOT NULL,
          member TEXT NOT NULL,
          PRIMARY KEY (k, member)
        );
      `);
    });
  }

  private readValidSync(key: string, nowMs: number = Date.now()): string | null {
    const rows = this.ctx.storage.sql
      .exec<KvRow>(
        "SELECT k, v, expires_at_ms FROM kv_entries WHERE k = ?",
        key,
      )
      .toArray();
    const row = rows[0];
    if (!row) {
      return null;
    }
    if (row.expires_at_ms !== null && row.expires_at_ms <= nowMs) {
      this.ctx.storage.sql.exec("DELETE FROM kv_entries WHERE k = ?", key);
      return null;
    }
    return row.v;
  }

  async kvGet(key: string): Promise<string | null> {
    return this.readValidSync(key);
  }

  async kvSet(key: string, value: string, ttlSeconds?: number): Promise<void> {
    if (ttlSeconds !== undefined && ttlSeconds <= 0) {
      this.ctx.storage.sql.exec("DELETE FROM kv_entries WHERE k = ?", key);
      return;
    }
    const expiresAtMs =
      ttlSeconds !== undefined
        ? Date.now() + Math.max(1, Math.floor(ttlSeconds)) * 1000
        : null;
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO kv_entries (k, v, expires_at_ms) VALUES (?, ?, ?)",
      key,
      value,
      expiresAtMs,
    );
  }

  async kvSetNx(
    key: string,
    value: string,
    ttlSeconds: number,
  ): Promise<boolean> {
    const nowMs = Date.now();
    if (this.readValidSync(key, nowMs) !== null) {
      return false;
    }
    const expiresAtMs = nowMs + Math.max(1, Math.floor(ttlSeconds)) * 1000;
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO kv_entries (k, v, expires_at_ms) VALUES (?, ?, ?)",
      key,
      value,
      expiresAtMs,
    );
    return true;
  }

  async kvDel(key: string): Promise<void> {
    this.ctx.storage.sql.exec("DELETE FROM kv_entries WHERE k = ?", key);
  }

  async kvGetDel(key: string): Promise<string | null> {
    const val = this.readValidSync(key);
    if (val === null) {
      return null;
    }
    this.ctx.storage.sql.exec("DELETE FROM kv_entries WHERE k = ?", key);
    return val;
  }

  async kvKeys(pattern: string): Promise<string[]> {
    const nowMs = Date.now();
    this.ctx.storage.sql.exec(
      "DELETE FROM kv_entries WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?",
      nowMs,
    );
    const rows = this.ctx.storage.sql
      .exec<{ k: string }>("SELECT k FROM kv_entries")
      .toArray();
    return rows.map((r) => r.k).filter((k) => matchWildcard(pattern, k));
  }

  async kvSAdd(key: string, member: string): Promise<void> {
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO kv_sets (k, member) VALUES (?, ?)",
      key,
      member,
    );
  }

  async kvSRem(key: string, member: string): Promise<void> {
    this.ctx.storage.sql.exec(
      "DELETE FROM kv_sets WHERE k = ? AND member = ?",
      key,
      member,
    );
  }

  async kvSMembers(key: string): Promise<string[]> {
    const rows = this.ctx.storage.sql
      .exec<SetRow>("SELECT member FROM kv_sets WHERE k = ?", key)
      .toArray();
    return rows.map((r) => r.member);
  }
}

export class DurableObjectKvAdapter implements KvAdapter {
  constructor(
    private readonly namespace: DurableObjectNamespace<SluiceStateDO>,
    private readonly instanceName: string = "default",
  ) {}

  private stub(): DurableObjectStub<SluiceStateDO> {
    return this.namespace.get(this.namespace.idFromName(this.instanceName));
  }

  async get(key: string): Promise<string | null> {
    return this.stub().kvGet(key);
  }

  async set(key: string, value: string, ttlSeconds?: number): Promise<void> {
    await this.stub().kvSet(key, value, ttlSeconds);
  }

  async setNx(
    key: string,
    value: string,
    ttlSeconds: number,
  ): Promise<boolean> {
    return this.stub().kvSetNx(key, value, ttlSeconds);
  }

  async del(key: string): Promise<void> {
    await this.stub().kvDel(key);
  }

  async getdel(key: string): Promise<string | null> {
    return this.stub().kvGetDel(key);
  }

  async keys(pattern: string): Promise<string[]> {
    return this.stub().kvKeys(pattern);
  }

  async sadd(key: string, member: string): Promise<void> {
    await this.stub().kvSAdd(key, member);
  }

  async srem(key: string, member: string): Promise<void> {
    await this.stub().kvSRem(key, member);
  }

  async smembers(key: string): Promise<string[]> {
    return this.stub().kvSMembers(key);
  }
}
