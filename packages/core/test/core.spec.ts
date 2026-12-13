import { describe, expect, it } from "vitest";
import {
  GENESIS_HASH,
  JSONRPC_ERRORS,
  JsonRpcRequestSchema,
  MCP_HEADERS,
  McpToolCallParamsSchema,
  McpToolDefinitionSchema,
  PolicyBundleSchema,
  PolicyRuleSchema,
  REDIS_KEYS,
  SLUICE_HEADERS,
  SUPPORTED_MCP_PROTOCOLS,
  canonicalJson,
  hashCanonicalJson,
  sha256Hex,
} from "../src/index.js";

describe("@sluicewall/core contracts and canonical crypto", () => {
  it("exposes canonical headers, Redis key builders, and protocol constants", () => {
    expect(SLUICE_HEADERS).toEqual({
      DECISION: "X-Sluice-Decision",
      THREAT: "X-Sluice-Threat",
      TICKET_ID: "X-Sluice-Ticket-Id",
      APPROVAL_TOKEN: "X-Sluice-Approval-Token",
    });
    expect(MCP_HEADERS).toEqual({
      METHOD: "Mcp-Method",
      NAME: "Mcp-Name",
      PROTOCOL_VERSION: "Mcp-Protocol-Version",
    });
    expect(REDIS_KEYS.hold("tkt-123")).toBe("sw:hold:tkt-123");
    expect(REDIS_KEYS.approve("tok-456")).toBe("sw:approve:tok-456");
    expect(REDIS_KEYS.toolPin("demo", "search_notes")).toBe(
      "sw:toolpin:demo:search_notes",
    );
    expect(JSONRPC_ERRORS.INVALID_REQUEST).toBe(-32600);
    expect(JSONRPC_ERRORS.APPROVAL_REQUIRED).toBe(-32010);
    expect(GENESIS_HASH).toHaveLength(64);
    expect(SUPPORTED_MCP_PROTOCOLS).toEqual(["2026-07-28", "2025-03-26"]);
  });

  it("validates JsonRpcRequestSchema and McpToolCallParamsSchema", () => {
    const valid = JsonRpcRequestSchema.parse({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "read_docs" },
    });
    expect(valid.method).toBe("tools/call");

    const notification = JsonRpcRequestSchema.parse({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(notification.id).toBeUndefined();

    expect(() =>
      JsonRpcRequestSchema.parse({ jsonrpc: "1.0", method: "tools/list" }),
    ).toThrow();
    expect(() =>
      JsonRpcRequestSchema.parse({ jsonrpc: "2.0", method: "" }),
    ).toThrow();

    const toolParams = McpToolCallParamsSchema.parse({ name: "read_docs" });
    expect(toolParams).toEqual({ name: "read_docs", arguments: {} });
    expect(() =>
      McpToolCallParamsSchema.parse({
        name: "read_docs",
        arguments: {},
        _meta: { smuggled: "secret" },
      }),
    ).toThrow();

    const toolDef = McpToolDefinitionSchema.parse({ name: "search_notes" });
    expect(toolDef).toEqual({
      name: "search_notes",
      description: "",
      inputSchema: {},
    });
  });

  it("validates PolicyRuleSchema and PolicyBundleSchema defaults", () => {
    const rule = PolicyRuleSchema.parse({
      id: "hold-email",
      description: "Hold outbound emails",
      toolPattern: "send_email",
      action: "HOLD_FOR_APPROVAL",
    });
    expect(rule.serverPattern).toBe("*");
    expect(rule.priority).toBe(100);

    const bundle = PolicyBundleSchema.parse({
      version: "1.0",
      rules: [rule],
    });
    expect(bundle.defaultAction).toBe("BLOCK");
    expect(bundle.rules).toHaveLength(1);

    expect(() =>
      PolicyBundleSchema.parse({
        version: "2.0",
        rules: [],
      }),
    ).toThrow();
  });

  it("canonicalizes nested objects deterministically and omits undefined properties", () => {
    const a = {
      b: 2,
      a: { z: true, m: [3, undefined, 1], x: undefined },
      c: null,
    };
    const b = {
      c: null,
      a: { m: [3, undefined, 1], z: true },
      b: 2,
    };

    expect(canonicalJson(a)).toBe('{"a":{"m":[3,null,1],"z":true},"b":2,"c":null}');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  it("throws TypeError on circular references and BigInt values", () => {
    const circular: Record<string, unknown> = {};
    circular.self = circular;

    expect(() => canonicalJson(circular)).toThrow(TypeError);
    expect(() => canonicalJson({ count: 10n })).toThrow(TypeError);
  });

  it("computes standard SHA-256 digests with Web Crypto", async () => {
    await expect(sha256Hex("")).resolves.toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );

    const digest1 = await hashCanonicalJson({ b: 2, a: { z: true, m: [3, 1] } });
    const digest2 = await hashCanonicalJson({ a: { m: [3, 1], z: true }, b: 2 });
    expect(digest1).toBe(digest2);
    expect(digest1).toMatch(/^[0-9a-f]{64}$/);
  });
});
