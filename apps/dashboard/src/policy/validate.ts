import { PolicyBundleSchema, validateSafeRegex } from "@sluicewall/core";
import type { PolicyBundle } from "@sluicewall/core";

export type PolicyValidationResult =
  | { valid: true; bundle: PolicyBundle }
  | { valid: false; errors: string[] };

/**
 * Parses and validates a raw JSON string into a PolicyBundle, enforcing Zod
 * schema constraints and linear-time ReDoS safety on every `argRegexBlock`.
 */
export function validatePolicyJson(rawJson: string): PolicyValidationResult {
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawJson);
  } catch (err) {
    const detail = err instanceof Error ? err.message : "Syntax error";
    return {
      valid: false,
      errors: [`Invalid JSON: ${detail}`],
    };
  }

  const parsedBundle = PolicyBundleSchema.safeParse(parsedJson);
  if (!parsedBundle.success) {
    const errors = parsedBundle.error.issues.map((issue) => {
      const path = issue.path.length > 0 ? issue.path.join(".") : "root";
      return `${path}: ${issue.message}`;
    });
    return {
      valid: false,
      errors,
    };
  }

  const regexErrors: string[] = [];
  for (const rule of parsedBundle.data.rules) {
    if (rule.argRegexBlock !== undefined) {
      const check = validateSafeRegex(rule.argRegexBlock);
      if (!check.valid) {
        regexErrors.push(
          `Rule "${rule.id}" argRegexBlock invalid: ${check.reason}`,
        );
      }
    }
  }

  if (regexErrors.length > 0) {
    return {
      valid: false,
      errors: regexErrors,
    };
  }

  return {
    valid: true,
    bundle: parsedBundle.data,
  };
}
