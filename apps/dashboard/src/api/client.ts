import { SLUICE_HEADERS } from "@sluicewall/core";
import type {
  AuditChainVerificationResult,
  AuditEventRecord,
  HitlTicket,
  JsonRpcRequest,
  PinnedToolRecord,
  PolicyAction,
  PolicyBundle,
} from "@sluicewall/core";

export function resolveDefaultProxyUrl(): string {
  const envUrl = (
    import.meta as { env?: Record<string, string | undefined> }
  ).env?.VITE_PROXY_URL?.trim();
  if (envUrl && envUrl.length > 0) {
    return envUrl.replace(/\/+$/, "");
  }

  if (typeof window !== "undefined") {
    const origin = window.location?.origin;
    if (
      typeof origin === "string" &&
      origin.startsWith("http") &&
      origin !== "http://localhost:5173" &&
      origin !== "http://127.0.0.1:5173"
    ) {
      return origin.replace(/\/+$/, "");
    }
  }

  return "http://localhost:8787";
}

export const DEFAULT_PROXY_URL = resolveDefaultProxyUrl();

export interface SluiceWallClientOptions {
  baseUrl?: string;
  adminToken?: string;
  fetcher?: typeof fetch;
}

export interface HealthResponse {
  status: string;
  protocol: string;
  version: string;
  demoMode?: boolean;
}

export interface DemoSessionResponse {
  demoMode: boolean;
  demoToken: string;
}

export interface DemoResetResponse {
  reset: boolean;
  rugPullEnabled: boolean;
  pinnedTools: number;
}

export interface McpDemoResponse {
  status: number;
  headers: {
    decision: string | null;
    threat: string | null;
    ticketId: string | null;
  };
  body: Record<string, unknown>;
}

export interface ApproveTicketResponse {
  ticket: HitlTicket;
  approvalToken: string;
  expiresAtIso: string;
}

export interface AuditListParams {
  limit?: number;
  offset?: number;
  decision?: PolicyAction;
}

export interface AuditListResponse {
  events: AuditEventRecord[];
  total: number;
}

export class SluiceWallApiError extends Error {
  readonly status: number;
  readonly details?: unknown;

  constructor(status: number, message: string, details?: unknown) {
    super(message);
    this.name = "SluiceWallApiError";
    this.status = status;
    this.details = details;
  }
}

function normalizeBaseUrl(rawUrl?: string): string {
  const trimmed = rawUrl?.trim() ?? "";
  const resolved = trimmed.length > 0 ? trimmed : DEFAULT_PROXY_URL;
  return resolved.replace(/\/+$/, "");
}

async function parseJsonSafe(response: Response): Promise<Record<string, unknown>> {
  const text = await response.text();
  if (text.trim().length === 0) {
    return {};
  }
  try {
    const parsed = JSON.parse(text) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return { value: parsed };
  } catch {
    return { raw: text };
  }
}

export class SluiceWallClient {
  private readonly baseUrl: string;
  private readonly adminToken: string;
  private readonly fetcher: typeof fetch;

  constructor(options?: SluiceWallClientOptions) {
    this.baseUrl = normalizeBaseUrl(options?.baseUrl);
    this.adminToken = options?.adminToken?.trim() ?? "";
    this.fetcher = options?.fetcher ?? ((input, init) => globalThis.fetch(input, init));
  }

  getBaseUrl(): string {
    return this.baseUrl;
  }

  hasAdminToken(): boolean {
    return this.adminToken.length > 0;
  }

  private buildAdminHeaders(extra?: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = {
      ...extra,
    };
    if (this.adminToken.length > 0) {
      headers.Authorization = `Bearer ${this.adminToken}`;
    }
    return headers;
  }

  private async requestJson<T>(
    path: string,
    init?: RequestInit,
    requireAuth = true,
  ): Promise<T> {
    const headers = requireAuth
      ? this.buildAdminHeaders(
          init?.headers as Record<string, string> | undefined,
        )
      : { ...(init?.headers as Record<string, string> | undefined) };

    const response = await this.fetcher(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });

    const body = await parseJsonSafe(response);
    if (!response.ok) {
      const errorMessage =
        typeof body.error === "string"
          ? body.error
          : `Request failed with HTTP ${response.status}`;
      throw new SluiceWallApiError(response.status, errorMessage, body);
    }

    return body as unknown as T;
  }

  async getHealth(): Promise<HealthResponse> {
    return this.requestJson<HealthResponse>("/health", { method: "GET" }, false);
  }

  async createDemoSession(): Promise<DemoSessionResponse> {
    return this.requestJson<DemoSessionResponse>(
      "/demo/session",
      { method: "POST" },
      false,
    );
  }

  async resetDemoSandbox(): Promise<DemoResetResponse> {
    return this.requestJson<DemoResetResponse>("/api/demo/reset", {
      method: "POST",
    });
  }

  async callMcpDemo(
    rpcBody: JsonRpcRequest | Record<string, unknown>,
    extraHeaders?: Record<string, string>,
  ): Promise<McpDemoResponse> {
    const response = await this.fetcher(`${this.baseUrl}/mcp/demo`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...extraHeaders,
      },
      body: JSON.stringify(rpcBody),
    });

    const body = await parseJsonSafe(response);

    return {
      status: response.status,
      headers: {
        decision: response.headers.get(SLUICE_HEADERS.DECISION),
        threat: response.headers.get(SLUICE_HEADERS.THREAT),
        ticketId: response.headers.get(SLUICE_HEADERS.TICKET_ID),
      },
      body,
    };
  }

  async listApprovals(): Promise<{ tickets: HitlTicket[] }> {
    return this.requestJson<{ tickets: HitlTicket[] }>("/api/approvals", {
      method: "GET",
    });
  }

  async approveTicket(ticketId: string): Promise<ApproveTicketResponse> {
    return this.requestJson<ApproveTicketResponse>(
      `/api/approvals/${encodeURIComponent(ticketId)}/approve`,
      { method: "POST" },
    );
  }

  async denyTicket(ticketId: string): Promise<{ ticket: HitlTicket }> {
    return this.requestJson<{ ticket: HitlTicket }>(
      `/api/approvals/${encodeURIComponent(ticketId)}/deny`,
      { method: "POST" },
    );
  }

  async listTools(): Promise<{ tools: PinnedToolRecord[] }> {
    return this.requestJson<{ tools: PinnedToolRecord[] }>("/api/tools", {
      method: "GET",
    });
  }

  async repinTool(
    slug: string,
    toolName: string,
  ): Promise<{ tool: PinnedToolRecord }> {
    return this.requestJson<{ tool: PinnedToolRecord }>(
      `/api/tools/${encodeURIComponent(slug)}/${encodeURIComponent(toolName)}/repin`,
      { method: "POST" },
    );
  }

  async getPolicy(): Promise<PolicyBundle> {
    return this.requestJson<PolicyBundle>("/api/policy", {
      method: "GET",
    });
  }

  async updatePolicy(bundle: PolicyBundle): Promise<PolicyBundle> {
    return this.requestJson<PolicyBundle>("/api/policy", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(bundle),
    });
  }

  async listAudit(params?: AuditListParams): Promise<AuditListResponse> {
    const search = new URLSearchParams();
    if (params?.limit !== undefined) {
      search.set("limit", String(params.limit));
    }
    if (params?.offset !== undefined) {
      search.set("offset", String(params.offset));
    }
    if (params?.decision !== undefined) {
      search.set("decision", params.decision);
    }
    const query = search.toString();
    const path = query.length > 0 ? `/api/audit?${query}` : "/api/audit";
    return this.requestJson<AuditListResponse>(path, { method: "GET" });
  }

  async verifyAuditChain(): Promise<AuditChainVerificationResult> {
    return this.requestJson<AuditChainVerificationResult>("/api/audit/verify", {
      method: "GET",
    });
  }

  async exportAuditJsonl(): Promise<string> {
    const response = await this.fetcher(`${this.baseUrl}/api/audit/export.jsonl`, {
      method: "GET",
      headers: this.buildAdminHeaders(),
    });
    if (!response.ok) {
      const body = await parseJsonSafe(response);
      const errorMessage =
        typeof body.error === "string"
          ? body.error
          : `Export failed with HTTP ${response.status}`;
      throw new SluiceWallApiError(response.status, errorMessage, body);
    }
    return response.text();
  }

  async toggleDemoRugPull(
    enabled?: boolean,
  ): Promise<{ rugPullEnabled: boolean }> {
    const init: RequestInit =
      enabled === undefined
        ? { method: "POST" }
        : {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled }),
          };
    return this.requestJson<{ rugPullEnabled: boolean }>(
      "/api/demo/toggle-rugpull",
      init,
    );
  }
}
