import { canonicalJson } from "../crypto.js";
import type { FirewallVerdict, PolicyBundle } from "../types.js";

export type SafeRegexValidationResult =
  | { valid: true; regex: RegExp }
  | { valid: false; reason: string };

export interface PolicyEvaluationInput {
  serverSlug: string;
  toolName: string;
  arguments: Record<string, unknown>;
  argsDigestSha256: string;
}

const MAX_REGEX_PATTERN_LENGTH = 256;

/**
 * Linear-time `*`-wildcard matcher with zero regex compilation or backtracking.
 */
export function matchWildcard(pattern: string, value: string): boolean {
  if (!pattern.includes("*")) {
    return pattern === value;
  }

  const parts = pattern.split("*");
  const first = parts[0] ?? "";
  const last = parts[parts.length - 1] ?? "";

  if (value.length < first.length + last.length) {
    return false;
  }
  if (!value.startsWith(first)) {
    return false;
  }

  let pos = first.length;
  for (let i = 1; i < parts.length - 1; i++) {
    const part = parts[i] ?? "";
    if (part.length === 0) {
      continue;
    }
    const foundIdx = value.indexOf(part, pos);
    if (foundIdx === -1) {
      return false;
    }
    pos = foundIdx + part.length;
  }

  if (last.length === 0) {
    return true;
  }

  return value.length - pos >= last.length && value.endsWith(last);
}

function isQuantifierChar(ch: string | undefined): boolean {
  return ch === "+" || ch === "*" || ch === "?" || ch === "{";
}

/**
 * Validates that a user-supplied regex pattern is bounded, free of backreferences,
 * lookarounds, quantified alternations, and nested/stacked unbounded quantifiers
 * before compiling with `"i"`.
 */
export function validateSafeRegex(pattern: string): SafeRegexValidationResult {
  if (pattern.length > MAX_REGEX_PATTERN_LENGTH) {
    return {
      valid: false,
      reason: `Pattern exceeds maximum length of ${MAX_REGEX_PATTERN_LENGTH} characters`,
    };
  }

  let inCharClass = false;
  const groupStack: Array<{
    hasQuantifier: boolean;
    hasAlternation: boolean;
    branchUnboundedCount: number;
    maxBranchUnboundedCount: number;
  }> = [];
  let topBranchUnboundedCount = 0;

  const recordUnboundedQuantifier = (): string | null => {
    if (groupStack.length > 0) {
      const top = groupStack[groupStack.length - 1]!;
      top.branchUnboundedCount++;
      if (top.branchUnboundedCount > 1) {
        return "Multiple unbounded quantifiers in a sequence are not allowed";
      }
      return null;
    }
    topBranchUnboundedCount++;
    if (topBranchUnboundedCount > 1) {
      return "Multiple unbounded quantifiers in a sequence are not allowed";
    }
    return null;
  };

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;

    if (ch === "\\") {
      const next = pattern[i + 1];
      if (next !== undefined && ((next >= "1" && next <= "9") || next === "k")) {
        return {
          valid: false,
          reason: "Backreferences are not allowed",
        };
      }
      i++;
      continue;
    }

    if (inCharClass) {
      if (ch === "]") {
        inCharClass = false;
      }
      continue;
    }

    if (ch === "[") {
      inCharClass = true;
      continue;
    }

    if (ch === "(") {
      if (pattern[i + 1] === "?") {
        const prefix2 = pattern.slice(i, i + 3);
        const prefix3 = pattern.slice(i, i + 4);
        if (
          prefix2 === "(?=" ||
          prefix2 === "(?!" ||
          prefix3 === "(?<=" ||
          prefix3 === "(?<!"
        ) {
          return {
            valid: false,
            reason: "Lookaround assertions are not allowed",
          };
        }
      }
      groupStack.push({
        hasQuantifier: false,
        hasAlternation: false,
        branchUnboundedCount: 0,
        maxBranchUnboundedCount: 0,
      });
      continue;
    }

    if (ch === ")") {
      const frame = groupStack.pop();
      const next = pattern[i + 1];
      const frameMaxUnbounded = frame
        ? Math.max(frame.maxBranchUnboundedCount, frame.branchUnboundedCount)
        : 0;

      if (isQuantifierChar(next)) {
        if (frame?.hasQuantifier || frame?.hasAlternation) {
          return {
            valid: false,
            reason: "Nested quantifiers or quantified alternations are not allowed",
          };
        }
        if (groupStack.length > 0) {
          groupStack[groupStack.length - 1]!.hasQuantifier = true;
        }
      } else {
        if (frameMaxUnbounded > 0) {
          for (let k = 0; k < frameMaxUnbounded; k++) {
            const err = recordUnboundedQuantifier();
            if (err) {
              return { valid: false, reason: err };
            }
          }
        }
        if (frame?.hasQuantifier && groupStack.length > 0) {
          groupStack[groupStack.length - 1]!.hasQuantifier = true;
        }
      }
      continue;
    }

    if (ch === "|") {
      if (groupStack.length > 0) {
        const top = groupStack[groupStack.length - 1]!;
        top.hasAlternation = true;
        top.maxBranchUnboundedCount = Math.max(
          top.maxBranchUnboundedCount,
          top.branchUnboundedCount,
        );
        top.branchUnboundedCount = 0;
      } else {
        topBranchUnboundedCount = 0;
      }
      continue;
    }

    if (ch === "+" || ch === "*") {
      const err = recordUnboundedQuantifier();
      if (err) {
        return { valid: false, reason: err };
      }
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasQuantifier = true;
      }
      continue;
    }

    if (ch === "{") {
      const closeBrace = pattern.indexOf("}", i + 1);
      if (closeBrace !== -1) {
        const braceBody = pattern.slice(i + 1, closeBrace);
        if (/^\d+,\s*$/.test(braceBody)) {
          const err = recordUnboundedQuantifier();
          if (err) {
            return { valid: false, reason: err };
          }
        }
      }
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasQuantifier = true;
      }
      continue;
    }

    if (ch === "?" && groupStack.length > 0) {
      const prev = pattern[i - 1];
      if (prev !== "(") {
        groupStack[groupStack.length - 1]!.hasQuantifier = true;
      }
    }
  }

  try {
    return { valid: true, regex: new RegExp(pattern, "i") };
  } catch (err) {
    const message = err instanceof Error ? err.message : "Invalid RegExp syntax";
    return { valid: false, reason: message };
  }
}

/**
 * Evaluates a PolicyBundle against an outbound MCP tool call in ascending rule priority order.
 */
export function evaluatePolicy(
  bundle: PolicyBundle,
  input: PolicyEvaluationInput,
): FirewallVerdict {
  const sortedRules = [...bundle.rules].sort((a, b) => a.priority - b.priority);
  let serializedArgs: string | null = null;

  for (const rule of sortedRules) {
    if (
      !matchWildcard(rule.serverPattern, input.serverSlug) ||
      !matchWildcard(rule.toolPattern, input.toolName)
    ) {
      continue;
    }

    if (rule.argRegexBlock !== undefined) {
      const validation = validateSafeRegex(rule.argRegexBlock);
      if (!validation.valid) {
        return {
          decision: "BLOCK",
          ruleId: rule.id,
          threatCategory: "POLICY_BLOCKED",
          reason: `Unsafe or invalid argRegexBlock in rule "${rule.id}": ${validation.reason}`,
          matchedFindings: ["UNSAFE_OR_INVALID_ARG_REGEX"],
          argsDigestSha256: input.argsDigestSha256,
        };
      }

      if (serializedArgs === null) {
        serializedArgs = canonicalJson(input.arguments);
      }

      const matched = validation.regex.test(serializedArgs);
      if (rule.action === "BLOCK") {
        if (!matched) {
          continue;
        }
        return {
          decision: "BLOCK",
          ruleId: rule.id,
          threatCategory: "POLICY_BLOCKED",
          reason: `${rule.description} (argRegexBlock matched)`,
          matchedFindings: ["ARG_REGEX_BLOCK_MATCHED"],
          argsDigestSha256: input.argsDigestSha256,
        };
      }

      if (matched) {
        return {
          decision: "BLOCK",
          ruleId: rule.id,
          threatCategory: "POLICY_BLOCKED",
          reason: `Blocked by argRegexBlock in rule "${rule.id}"`,
          matchedFindings: ["ARG_REGEX_BLOCK_MATCHED"],
          argsDigestSha256: input.argsDigestSha256,
        };
      }

      return {
        decision: rule.action,
        ruleId: rule.id,
        threatCategory:
          rule.action === "HOLD_FOR_APPROVAL" ? "HITL_HOLD_REQUIRED" : undefined,
        reason: rule.description,
        matchedFindings: [],
        argsDigestSha256: input.argsDigestSha256,
      };
    }

    return {
      decision: rule.action,
      ruleId: rule.id,
      threatCategory:
        rule.action === "BLOCK"
          ? "POLICY_BLOCKED"
          : rule.action === "HOLD_FOR_APPROVAL"
            ? "HITL_HOLD_REQUIRED"
            : undefined,
      reason: rule.description,
      matchedFindings: [],
      argsDigestSha256: input.argsDigestSha256,
    };
  }

  return {
    decision: bundle.defaultAction,
    threatCategory:
      bundle.defaultAction === "BLOCK"
        ? "POLICY_BLOCKED"
        : bundle.defaultAction === "HOLD_FOR_APPROVAL"
          ? "HITL_HOLD_REQUIRED"
          : undefined,
    reason: `No policy rule matched; applied defaultAction (${bundle.defaultAction})`,
    matchedFindings: [],
    argsDigestSha256: input.argsDigestSha256,
  };
}

export const FAIL_CLOSED_POLICY_BUNDLE: PolicyBundle = {
  version: "1.0",
  defaultAction: "BLOCK",
  rules: [],
};

export const DEFAULT_DEMO_POLICY_BUNDLE: PolicyBundle = {
  version: "1.0",
  defaultAction: "BLOCK",
  rules: [
    {
      id: "allow-read-docs",
      description: "Allow read-only documentation lookups",
      serverPattern: "*",
      toolPattern: "read_docs",
      action: "ALLOW",
      priority: 10,
    },
    {
      id: "allow-fetch-issue",
      description: "Allow read-only issue fetches",
      serverPattern: "*",
      toolPattern: "fetch_issue",
      action: "ALLOW",
      priority: 20,
    },
    {
      id: "allow-search-notes",
      description: "Allow searching internal notes",
      serverPattern: "*",
      toolPattern: "search_notes",
      action: "ALLOW",
      priority: 30,
    },
    {
      id: "hold-send-email",
      description: "Hold outbound email sends for human approval",
      serverPattern: "*",
      toolPattern: "send_email",
      action: "HOLD_FOR_APPROVAL",
      priority: 40,
    },
  ],
};
