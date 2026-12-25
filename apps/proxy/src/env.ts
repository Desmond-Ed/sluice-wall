export interface ProxyEnv {
  // Secrets (wrangler secret put)
  ADMIN_API_TOKEN: string;
  UPSTASH_REDIS_REST_URL: string;
  UPSTASH_REDIS_REST_TOKEN: string;
  NEON_DATABASE_URL: string;

  // Optional Cloudflare SQLite Durable Object state store
  SLUICE_STATE_DO?: DurableObjectNamespace<
    import("./hitl/do-store.js").SluiceStateDO
  >;

  // Vars (wrangler.toml [vars])
  ENVIRONMENT: "development" | "production";
  ALLOWED_ORIGINS: string;
  DEFAULT_HOLD_TTL_SECONDS: string;
  ENABLE_DEMO_UPSTREAM: string;
  DEMO_PUBLIC_ACCESS?: string;
}
