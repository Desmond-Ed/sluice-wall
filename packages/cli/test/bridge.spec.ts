import { PassThrough } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { JSONRPC_ERRORS, MCP_HEADERS } from "@sluicewall/core";
import {
  buildMcpRequestHeaders,
  createStdioBridge,
  parseBridgeArgs,
} from "../src/index.js";

function collectStream(stream: PassThrough): () => string {
  const chunks: Buffer[] = [];
  stream.on("data", (chunk: Buffer | string) => {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  });
  return () => Buffer.concat(chunks).toString("utf8");
}

describe("@sluicewall/cli sluice-wall-bridge", () => {
  it("parses --url, --token, and repeatable --header flags", () => {
    const config = parseBridgeArgs(
      [
        "--url",
        "http://localhost:8787/mcp/demo",
        "--token",
        "secret-tok",
        "--header",
        "X-Workspace: eng-prod",
        "--header=X-Trace-Id: abc:123",
      ],
      {},
    );

    expect(config).toEqual({
      targetUrl: "http://localhost:8787/mcp/demo",
      headers: {
        "X-Workspace": "eng-prod",
        "X-Trace-Id": "abc:123",
        Authorization: "Bearer secret-tok",
      },
    });
  });

  it("falls back to SLUICEWALL_URL, SLUICEWALL_SERVER_SLUG, and SLUICEWALL_AUTH_TOKEN env vars", () => {
    const config = parseBridgeArgs([], {
      SLUICEWALL_URL: "https://firewall.example.com/",
      SLUICEWALL_SERVER_SLUG: "/demo/",
      SLUICEWALL_AUTH_TOKEN: "env-token",
    });

    expect(config).toEqual({
      targetUrl: "https://firewall.example.com/mcp/demo",
      headers: {
        Authorization: "Bearer env-token",
      },
    });
  });

  it("throws on missing URL or malformed --header", () => {
    expect(() => parseBridgeArgs([], {})).toThrow(/Missing target MCP URL/);
    expect(() =>
      parseBridgeArgs(
        ["--url", "http://localhost:8787/mcp/demo", "--header", "NoColon"],
        {},
      ),
    ).toThrow(/Invalid --header/);
    expect(() =>
      parseBridgeArgs(["--url", "http://localhost:8787/mcp/demo", "--unknown"], {}),
    ).toThrow(/Unknown CLI argument/);
  });

  it("injects Mcp-Method and Mcp-Name headers via buildMcpRequestHeaders", () => {
    const listHeaders = buildMcpRequestHeaders(
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      { Authorization: "Bearer tok" },
    );
    expect(listHeaders).toEqual({
      Authorization: "Bearer tok",
      "Content-Type": "application/json",
      [MCP_HEADERS.METHOD]: "tools/list",
    });
    expect(listHeaders[MCP_HEADERS.NAME]).toBeUndefined();

    const callHeaders = buildMcpRequestHeaders({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "read_docs", arguments: { topic: "quickstart" } },
    });
    expect(callHeaders).toEqual({
      "Content-Type": "application/json",
      [MCP_HEADERS.METHOD]: "tools/call",
      [MCP_HEADERS.NAME]: "read_docs",
    });
  });

  it("forwards JSON-RPC requests with Mcp-* headers, handles 202 notifications, and passes through responses", async () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const readStdout = collectStream(stdout);
    const readStderr = collectStream(stderr);

    const fetchMock = vi.fn<typeof fetch>(async (_input, init) => {
      const headers = init?.headers as Record<string, string>;
      const body = JSON.parse(String(init?.body)) as {
        id?: number;
        method: string;
      };

      if (body.method === "notifications/initialized") {
        return new Response(null, { status: 202 });
      }

      if (body.method === "tools/call") {
        expect(headers[MCP_HEADERS.METHOD]).toBe("tools/call");
        expect(headers[MCP_HEADERS.NAME]).toBe("read_docs");
        expect(headers.Authorization).toBe("Bearer tok-123");
      }

      return new Response(
        JSON.stringify(
          {
            jsonrpc: "2.0",
            id: body.id ?? null,
            result: { ok: true, method: body.method },
          },
          null,
          2,
        ),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      );
    });

    const bridge = createStdioBridge({
      stdin,
      stdout,
      stderr,
      config: {
        targetUrl: "http://localhost:8787/mcp/demo",
        headers: { Authorization: "Bearer tok-123" },
        fetchImpl: fetchMock,
      },
    });

    stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    stdin.write('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n');
    stdin.write(
      '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_docs","arguments":{"topic":"intro"}}}\n',
    );
    stdin.end();

    await bridge.done;

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(readStderr()).toBe("");

    const lines = readStdout().trim().split("\n");
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0]!)).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { ok: true, method: "tools/list" },
    });
    expect(JSON.parse(lines[1]!)).toEqual({
      jsonrpc: "2.0",
      id: 2,
      result: { ok: true, method: "tools/call" },
    });
  });

  it("emits JSON-RPC -32700 parse error on malformed lines and continues without crashing", async () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const readStdout = collectStream(stdout);

    const fetchMock = vi.fn<typeof fetch>(async () => {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 9, result: { pong: true } }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const bridge = createStdioBridge({
      stdin,
      stdout,
      stderr,
      config: {
        targetUrl: "http://localhost:8787/mcp/demo",
        fetchImpl: fetchMock,
      },
    });

    stdin.write("{not-valid-json\n");
    stdin.write("\n");
    stdin.write('{"jsonrpc":"2.0","id":9,"method":"ping"}\n');
    stdin.end();

    await bridge.done;

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const lines = readStdout().trim().split("\n");
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0]!)).toEqual({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: JSONRPC_ERRORS.PARSE_ERROR,
        message: "Parse error: invalid JSON",
      },
    });
    expect(JSON.parse(lines[1]!)).toEqual({
      jsonrpc: "2.0",
      id: 9,
      result: { pong: true },
    });
  });
});
