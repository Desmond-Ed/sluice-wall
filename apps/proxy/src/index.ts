import { Hono } from "hono";
import { registerApiRoutes } from "./api/routes.js";
import type { ProxyEnv } from "./env.js";
import { registerMcpRoutes } from "./mcp/handler.js";
import { createRuntimeState } from "./runtime.js";
import type { ProxyRuntime, ProxyRuntimeOptions } from "./runtime.js";

export type { ProxyEnv } from "./env.js";
export type {
  ProxyRuntime,
  ProxyRuntimeOptions,
  UpstreamHandler,
} from "./runtime.js";
export {
  DurableObjectKvAdapter,
  SluiceStateDO,
} from "./hitl/do-store.js";
export {
  HitlAndPinStore,
  HitlTicketError,
  MemoryKvAdapter,
  UpstashRestKvAdapter,
} from "./hitl/queue.js";
export type {
  ConsumeApprovalTokenInput,
  ConsumeApprovalTokenResult,
  CreateHoldTicketInput,
  KvAdapter,
} from "./hitl/queue.js";
export { MemoryAuditStore, NeonHttpAuditStore } from "./audit/store.js";
export type {
  AuditAppendInput,
  AuditListOptions,
  AuditStore,
} from "./audit/store.js";
export { DemoMcpServer } from "./demo/mock-mcp.js";

/**
 * Creates an isolated SluiceWall proxy runtime (`{ app, store, auditStore, demoServer }`).
 */
export function createProxyRuntime(
  envOverrides?: Partial<ProxyEnv>,
  options?: Omit<ProxyRuntimeOptions, "envOverrides">,
): ProxyRuntime {
  const app = new Hono<{ Bindings: ProxyEnv }>();
  app.use("*", async (c, next) => {
    await next();
    c.header(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains",
    );
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "strict-origin-when-cross-origin");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  });
  const state = createRuntimeState({
    ...options,
    envOverrides,
  });

  const runtime: ProxyRuntime = {
    app,
    ...state,
  };

  registerMcpRoutes(app, runtime);
  registerApiRoutes(app, runtime);

  return runtime;
}

const defaultRuntime = createProxyRuntime();

export const app = defaultRuntime.app;
export default app;
