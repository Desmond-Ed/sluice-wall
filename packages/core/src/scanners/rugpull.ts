import { hashCanonicalJson } from "../crypto.js";
import type { McpToolDefinition } from "../types.js";

export type PinnedToolStatus = "PINNED" | "QUARANTINED";

export interface PinnedToolRecord {
  serverSlug: string;
  toolName: string;
  schemaHash: string;
  previousSchemaHash?: string | null;
  status: PinnedToolStatus;
  descriptionPreview: string;
  inputSchemaKeys: string[];
  diffSummary?: string | null;
  pinnedAtIso: string;
  updatedAtIso: string;
}

export type RugPullCheckResult = "MATCH" | "NEW_TOOL" | "DRIFT_DETECTED";

const MAX_DESCRIPTION_PREVIEW_LENGTH = 256;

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
 * Computes the canonical SHA-256 fingerprint of an MCP tool definition.
 */
export async function computeToolSchemaHash(
  tool: McpToolDefinition,
): Promise<string> {
  return hashCanonicalJson({
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
  });
}

function buildDiffSummary(
  existingPin: PinnedToolRecord,
  descriptionPreview: string,
  inputSchemaKeys: string[],
  schemaHash: string,
): string {
  const parts: string[] = [];

  if (descriptionPreview !== existingPin.descriptionPreview) {
    parts.push("description changed");
  }

  const prevKeySet = new Set(existingPin.inputSchemaKeys);
  const nextKeySet = new Set(inputSchemaKeys);

  const addedKeys = inputSchemaKeys.filter((key) => !prevKeySet.has(key));
  const removedKeys = existingPin.inputSchemaKeys.filter(
    (key) => !nextKeySet.has(key),
  );

  if (addedKeys.length > 0) {
    parts.push(`added schema keys: ${addedKeys.join(", ")}`);
  }
  if (removedKeys.length > 0) {
    parts.push(`removed schema keys: ${removedKeys.join(", ")}`);
  }

  if (parts.length === 0) {
    if (
      existingPin.status === "QUARANTINED" &&
      existingPin.schemaHash === schemaHash &&
      existingPin.diffSummary
    ) {
      return existingPin.diffSummary;
    }
    parts.push("tool schema or full description modified");
  }

  return parts.join("; ");
}

/**
 * Compares a tool definition against its pinned record, returning NEW_TOOL, MATCH,
 * or DRIFT_DETECTED (quarantining drifted or already-quarantined tools).
 */
export async function inspectToolPin(
  serverSlug: string,
  tool: McpToolDefinition,
  existingPin: PinnedToolRecord | null,
  nowIso: string = new Date().toISOString(),
): Promise<{ result: RugPullCheckResult; nextRecord: PinnedToolRecord }> {
  const schemaHash = await computeToolSchemaHash(tool);
  const descriptionPreview = (tool.description ?? "").slice(
    0,
    MAX_DESCRIPTION_PREVIEW_LENGTH,
  );
  const inputSchemaKeys = extractInputSchemaKeys(tool.inputSchema);

  if (existingPin === null) {
    return {
      result: "NEW_TOOL",
      nextRecord: {
        serverSlug,
        toolName: tool.name,
        schemaHash,
        previousSchemaHash: null,
        status: "PINNED",
        descriptionPreview,
        inputSchemaKeys,
        diffSummary: null,
        pinnedAtIso: nowIso,
        updatedAtIso: nowIso,
      },
    };
  }

  if (existingPin.status === "PINNED" && existingPin.schemaHash === schemaHash) {
    return {
      result: "MATCH",
      nextRecord: {
        ...existingPin,
        updatedAtIso: nowIso,
      },
    };
  }

  const diffSummary = buildDiffSummary(
    existingPin,
    descriptionPreview,
    inputSchemaKeys,
    schemaHash,
  );

  return {
    result: "DRIFT_DETECTED",
    nextRecord: {
      serverSlug,
      toolName: tool.name,
      schemaHash,
      previousSchemaHash: existingPin.schemaHash,
      status: "QUARANTINED",
      descriptionPreview,
      inputSchemaKeys,
      diffSummary,
      pinnedAtIso: existingPin.pinnedAtIso,
      updatedAtIso: nowIso,
    },
  };
}
