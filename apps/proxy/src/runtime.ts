import type { JsonRpcRequest } from "@sluicewall/core";
import type { Hono } from "hono";
import { MemoryAuditStore, NeonHttpAuditStore } from "./audit/store.js";
import type { AuditStore } from "./audit/store.js";
import { DemoMcpServer } from "./demo/mock-mcp.js";
import type { JsonRpcResponsePayload } from "./demo/mock-mcp.js";
import type { ProxyEnv } from "./env.js";
import { DurableObjectKvAdapter } from "./hitl/do-store.js";
import {
  HitlAndPinStore,
  MemoryKvAdapter,
  UpstashRestKvAdapter,
} from "./hitl/queue.js";
import type { KvAdapter } from "./hitl/queue.js";

export type UpstreamHandler =
  | string
  | ((rpc: JsonRpcRequest) => Promise<JsonRpcResponsePayload>);

export interface ProxyRuntimeOptions {
  envOverrides?: Partial<ProxyEnv>;
  kv?: KvAdapter;
  store?: HitlAndPinStore;
  auditStore?: AuditStore;
  demoServer?: DemoMcpServer;
  upstreams?: Record<string, UpstreamHandler>;
}

export interface ProxyRuntime {
  app: Hono<{ Bindings: ProxyEnv }>;
  store: HitlAndPinStore;
  auditStore: AuditStore;
  demoServer: DemoMcpServer;
  envOverrides?: Partial<ProxyEnv>;
  resolveStore(env: ProxyEnv): HitlAndPinStore;
  resolveAuditStore(env: ProxyEnv): AuditStore;
  forwardUpstream(
    slug: string,
    rpc: JsonRpcRequest,
    env: ProxyEnv,
  ): Promise<JsonRpcResponsePayload | null>;
}

export function mergeProxyEnv(
  env: ProxyEnv,
  overrides?: Partial<ProxyEnv>,
): ProxyEnv {
  if (!overrides) {
    return env;
  }
  return {
    ...env,
    ...overrides,
  };
}

export function createRuntimeState(
  options?: ProxyRuntimeOptions,
): Omit<ProxyRuntime, "app"> {
  const initialKv: KvAdapter =
    options?.kv ??
    (options?.envOverrides?.UPSTASH_REDIS_REST_URL &&
    options?.envOverrides?.UPSTASH_REDIS_REST_TOKEN
      ? new UpstashRestKvAdapter(
          options.envOverrides.UPSTASH_REDIS_REST_URL,
          options.envOverrides.UPSTASH_REDIS_REST_TOKEN,
        )
      : new MemoryKvAdapter());

  const defaultStore = options?.store ?? new HitlAndPinStore(initialKv);
  const defaultAuditStore =
    options?.auditStore ??
    (options?.envOverrides?.NEON_DATABASE_URL
      ? new NeonHttpAuditStore(options.envOverrides.NEON_DATABASE_URL)
      : new MemoryAuditStore());
  const demoServer = options?.demoServer ?? new DemoMcpServer();
  const hasExplicitStore = Boolean(options?.store || options?.kv);
  const hasExplicitAuditStore = Boolean(options?.auditStore);

  const upstashStoreCache = new Map<string, HitlAndPinStore>();
  const neonStoreCache = new Map<string, AuditStore>();
  let doStoreCache: HitlAndPinStore | null = null;

  return {
    store: defaultStore,
    auditStore: defaultAuditStore,
    demoServer,
    envOverrides: options?.envOverrides,
    resolveStore(env: ProxyEnv): HitlAndPinStore {
      if (hasExplicitStore) {
        return defaultStore;
      }
      const url = env.UPSTASH_REDIS_REST_URL?.trim();
      const token = env.UPSTASH_REDIS_REST_TOKEN?.trim();
      if (url && token) {
        const cacheKey = `${url}|${token}`;
        let cached = upstashStoreCache.get(cacheKey);
        if (!cached) {
          cached = new HitlAndPinStore(new UpstashRestKvAdapter(url, token));
          upstashStoreCache.set(cacheKey, cached);
        }
        return cached;
      }
      if (env.SLUICE_STATE_DO) {
        if (!doStoreCache) {
          doStoreCache = new HitlAndPinStore(
            new DurableObjectKvAdapter(env.SLUICE_STATE_DO),
          );
        }
        return doStoreCache;
      }
      return defaultStore;
    },
    resolveAuditStore(env: ProxyEnv): AuditStore {
      if (hasExplicitAuditStore) {
        return defaultAuditStore;
      }
      const neonUrl = env.NEON_DATABASE_URL?.trim();
      if (neonUrl) {
        let cached = neonStoreCache.get(neonUrl);
        if (!cached) {
          cached = new NeonHttpAuditStore(neonUrl);
          neonStoreCache.set(neonUrl, cached);
        }
        return cached;
      }
      return defaultAuditStore;
    },
    async forwardUpstream(
      slug: string,
      rpc: JsonRpcRequest,
      env: ProxyEnv,
    ): Promise<JsonRpcResponsePayload | null> {
      if (slug === "demo" && env.ENABLE_DEMO_UPSTREAM === "true") {
        if (
          !hasExplicitStore &&
          (env.SLUICE_STATE_DO ||
            (env.UPSTASH_REDIS_REST_URL?.trim() &&
              env.UPSTASH_REDIS_REST_TOKEN?.trim()))
        ) {
          const persisted = await this.resolveStore(env).getDemoRugPull();
          if (persisted !== null) {
            demoServer.toggleRugPull(persisted);
          }
        }
        return demoServer.handleJsonRpc(rpc);
      }

      const registered = options?.upstreams?.[slug];
      if (!registered) {
        return null;
      }

      if (typeof registered === "function") {
        return registered(rpc);
      }

      const response = await fetch(registered, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(rpc),
      });

      if (!response.ok) {
        throw new Error(
          `Upstream MCP server "${slug}" returned HTTP ${response.status}`,
        );
      }

      return (await response.json()) as JsonRpcResponsePayload;
    },
  };
}
