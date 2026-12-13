export type OriginValidationResult =
  | { allowed: true; matchedOrigin: string | null }
  | { allowed: false; reason: string };

/**
 * Parses comma-separated exact origins from ALLOWED_ORIGINS.
 */
export function parseAllowedOrigins(raw: string | undefined): Set<string> {
  const origins = new Set<string>();
  if (!raw) {
    return origins;
  }

  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (trimmed.length > 0) {
      origins.add(trimmed);
    }
  }
  return origins;
}

/**
 * Fail-closed Origin validation:
 * - Empty ALLOWED_ORIGINS denies all requests.
 * - Non-browser MCP clients omitting Origin are permitted when ALLOWED_ORIGINS is configured.
 * - Any present Origin header (including "null" or "") must match ALLOWED_ORIGINS exactly.
 */
export function validateOrigin(
  originHeader: string | null,
  rawAllowedOrigins: string | undefined,
): OriginValidationResult {
  const allowedSet = parseAllowedOrigins(rawAllowedOrigins);
  if (allowedSet.size === 0) {
    return {
      allowed: false,
      reason: "ALLOWED_ORIGINS is empty (fail-closed)",
    };
  }

  if (originHeader === null) {
    return { allowed: true, matchedOrigin: null };
  }

  if (allowedSet.has(originHeader)) {
    return { allowed: true, matchedOrigin: originHeader };
  }

  return {
    allowed: false,
    reason: "Origin is not in ALLOWED_ORIGINS",
  };
}
