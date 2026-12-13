import { createInterface } from "node:readline";
import {
  JSONRPC_ERRORS,
  JsonRpcRequestSchema,
  MCP_HEADERS,
} from "@sluicewall/core";
import type { JsonRpcRequest } from "@sluicewall/core";

export interface BridgeConfig {
  targetUrl: string;
  headers?: Record<string, string>;
  fetchImpl?: typeof fetch;
}

export interface StdioBridgeOptions {
  stdin: NodeJS.ReadableStream;
  stdout: NodeJS.WritableStream;
  stderr: NodeJS.WritableStream;
  config: BridgeConfig;
}

export interface StdioBridgeHandle {
  close: () => void;
  done: Promise<void>;
}

function readFlagValue(
  argv: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } {
  const current = argv[index] ?? "";
  if (current.startsWith(`${flag}=`)) {
    const value = current.slice(flag.length + 1);
    if (value.length === 0) {
      throw new Error(`Flag ${flag} requires a non-empty value`);
    }
    return { value, nextIndex: index };
  }

  const next = argv[index + 1];
  if (next === undefined || next.length === 0) {
    throw new Error(`Flag ${flag} requires a value`);
  }
  return { value: next, nextIndex: index + 1 };
}

function parseHeaderEntry(rawHeader: string): [string, string] {
  const colonIdx = rawHeader.indexOf(":");
  if (colonIdx <= 0) {
    throw new Error(
      `Invalid --header value "${rawHeader}". Expected "Key: Value"`,
    );
  }
  const key = rawHeader.slice(0, colonIdx).trim();
  const value = rawHeader.slice(colonIdx + 1).trim();
  if (key.length === 0) {
    throw new Error(`Invalid --header name in "${rawHeader}"`);
  }
  return [key, value];
}

function resolveTargetUrl(
  urlFlag: string | undefined,
  env: Record<string, string | undefined>,
): string {
  let rawUrl = urlFlag?.trim();

  if (!rawUrl) {
    const baseUrl = env.SLUICEWALL_URL?.trim();
    const serverSlug = env.SLUICEWALL_SERVER_SLUG?.trim();
    if (baseUrl && serverSlug) {
      const normalizedBase = baseUrl.replace(/\/+$/, "");
      const normalizedSlug = serverSlug.replace(/^\/+|\/+$/g, "");
      rawUrl = `${normalizedBase}/mcp/${normalizedSlug}`;
    }
  }

  if (!rawUrl) {
    throw new Error(
      "Missing target MCP URL. Provide --url <fullMcpUrl> or set SLUICEWALL_URL and SLUICEWALL_SERVER_SLUG.",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid SluiceWall target URL: "${rawUrl}"`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Unsupported target URL protocol "${parsed.protocol}". Expected http: or https:.`,
    );
  }

  return parsed.toString();
}

/**
 * Parses CLI flags and environment variables into a validated `BridgeConfig`.
 */
export function parseBridgeArgs(
  argv: readonly string[],
  env: Record<string, string | undefined>,
): BridgeConfig {
  let urlFlag: string | undefined;
  let tokenFlag: string | undefined;
  const headers: Record<string, string> = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) {
      continue;
    }

    if (arg === "--url" || arg.startsWith("--url=")) {
      const parsed = readFlagValue(argv, i, "--url");
      urlFlag = parsed.value;
      i = parsed.nextIndex;
      continue;
    }

    if (arg === "--token" || arg.startsWith("--token=")) {
      const parsed = readFlagValue(argv, i, "--token");
      tokenFlag = parsed.value;
      i = parsed.nextIndex;
      continue;
    }

    if (arg === "--header" || arg.startsWith("--header=")) {
      const parsed = readFlagValue(argv, i, "--header");
      const [key, value] = parseHeaderEntry(parsed.value);
      headers[key] = value;
      i = parsed.nextIndex;
      continue;
    }

    throw new Error(`Unknown CLI argument: "${arg}"`);
  }

  const targetUrl = resolveTargetUrl(urlFlag, env);
  const authToken = tokenFlag?.trim() || env.SLUICEWALL_AUTH_TOKEN?.trim();

  if (authToken && !Object.keys(headers).some((k) => k.toLowerCase() === "authorization")) {
    headers.Authorization = `Bearer ${authToken}`;
  }

  return Object.keys(headers).length > 0
    ? { targetUrl, headers }
    : { targetUrl };
}

/**
 * Builds HTTP headers for a JSON-RPC 2.0 MCP request, injecting `Mcp-Method`
 * and `Mcp-Name` (on `tools/call`) from the parsed request body.
 */
export function buildMcpRequestHeaders(
  rpc: JsonRpcRequest,
  extraHeaders?: Record<string, string>,
): Record<string, string> {
  const headers: Record<string, string> = {
    ...extraHeaders,
    "Content-Type": "application/json",
    [MCP_HEADERS.METHOD]: rpc.method,
  };

  if (
    rpc.method === "tools/call" &&
    rpc.params &&
    typeof rpc.params.name === "string" &&
    rpc.params.name.length > 0
  ) {
    headers[MCP_HEADERS.NAME] = rpc.params.name;
  }

  return headers;
}

function writeJsonLine(
  stdout: NodeJS.WritableStream,
  payload: Record<string, unknown>,
): void {
  stdout.write(`${JSON.stringify(payload)}\n`);
}

function extractResponseId(value: unknown): string | number | null {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const id = (value as Record<string, unknown>).id;
    if (typeof id === "string" || typeof id === "number" || id === null) {
      return id;
    }
  }
  return null;
}

/**
 * Creates a newline-delimited JSON-RPC 2.0 stdio-to-Streamable-HTTP bridge.
 */
export function createStdioBridge(
  options: StdioBridgeOptions,
): StdioBridgeHandle {
  const { stdin, stdout, stderr, config } = options;
  const fetchFn = config.fetchImpl ?? fetch;

  const rl = createInterface({
    input: stdin,
    crlfDelay: Infinity,
  });

  let queue: Promise<void> = Promise.resolve();
  let closed = false;

  const processLine = async (rawLine: string): Promise<void> => {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) {
      return;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(trimmed);
    } catch {
      writeJsonLine(stdout, {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: JSONRPC_ERRORS.PARSE_ERROR,
          message: "Parse error: invalid JSON",
        },
      });
      return;
    }

    const parsedRpc = JsonRpcRequestSchema.safeParse(parsedJson);
    if (!parsedRpc.success) {
      writeJsonLine(stdout, {
        jsonrpc: "2.0",
        id: extractResponseId(parsedJson),
        error: {
          code: JSONRPC_ERRORS.INVALID_REQUEST,
          message: "Invalid Request: malformed JSON-RPC 2.0 envelope",
        },
      });
      return;
    }

    const rpc = parsedRpc.data;
    const headers = buildMcpRequestHeaders(rpc, config.headers);

    let response: Response;
    try {
      response = await fetchFn(config.targetUrl, {
        method: "POST",
        headers,
        body: JSON.stringify(rpc),
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      stderr.write(`[sluice-wall-bridge] HTTP request failed: ${reason}\n`);
      if (rpc.id !== undefined) {
        writeJsonLine(stdout, {
          jsonrpc: "2.0",
          id: rpc.id,
          error: {
            code: JSONRPC_ERRORS.INTERNAL_ERROR,
            message: `Bridge transport error: ${reason}`,
          },
        });
      }
      return;
    }

    if (response.status === 202) {
      await response.arrayBuffer().catch(() => undefined);
      return;
    }

    const bodyText = await response.text();
    if (bodyText.trim().length === 0) {
      if (rpc.id !== undefined) {
        writeJsonLine(stdout, {
          jsonrpc: "2.0",
          id: rpc.id,
          error: {
            code: JSONRPC_ERRORS.INTERNAL_ERROR,
            message: `Upstream returned empty body with HTTP ${response.status}`,
          },
        });
      }
      return;
    }

    try {
      const responseJson = JSON.parse(bodyText) as Record<string, unknown>;
      writeJsonLine(stdout, responseJson);
    } catch {
      stderr.write(
        `[sluice-wall-bridge] Non-JSON response (HTTP ${response.status})\n`,
      );
      if (rpc.id !== undefined) {
        writeJsonLine(stdout, {
          jsonrpc: "2.0",
          id: rpc.id,
          error: {
            code: JSONRPC_ERRORS.INTERNAL_ERROR,
            message: `Upstream returned non-JSON response (HTTP ${response.status})`,
          },
        });
      }
    }
  };

  rl.on("line", (line) => {
    queue = queue.then(() => processLine(line));
  });

  const done = new Promise<void>((resolve) => {
    rl.once("close", () => {
      void queue.then(() => {
        resolve();
      });
    });
  });

  const close = (): void => {
    if (!closed) {
      closed = true;
      rl.close();
    }
  };

  return { close, done };
}
