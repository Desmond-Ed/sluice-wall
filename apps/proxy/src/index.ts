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
