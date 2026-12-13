const textEncoder = new TextEncoder();

function isJsonOmittedPrimitive(value: unknown): boolean {
  return value === undefined || typeof value === "function" || typeof value === "symbol";
}

/**
 * Recursively converts a value into a deterministic structure with object keys
 * sorted alphabetically, matching JSON.stringify omission semantics.
 */
export function canonicalizeValue(
  value: unknown,
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof value === "bigint") {
    throw new TypeError("Cannot canonicalize BigInt value");
  }

  if (value === null || typeof value !== "object") {
    return isJsonOmittedPrimitive(value) ? null : value;
  }

  if (seen.has(value)) {
    throw new TypeError("Cannot canonicalize circular reference");
  }

  seen.add(value);
  try {
    const maybeToJson = value as { toJSON?: unknown };
    if (typeof maybeToJson.toJSON === "function") {
      const serialized = (maybeToJson.toJSON as () => unknown).call(value);
      return canonicalizeValue(serialized, seen);
    }

    if (Array.isArray(value)) {
      return value.map((item) =>
        isJsonOmittedPrimitive(item) ? null : canonicalizeValue(item, seen),
      );
    }

    const record = value as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort();
    const out: Record<string, unknown> = {};

    for (const key of sortedKeys) {
      const propValue = record[key];
      if (!isJsonOmittedPrimitive(propValue)) {
        out[key] = canonicalizeValue(propValue, seen);
      }
    }

    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Produces canonical JSON with deterministically sorted object keys.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

/**
 * Computes a lowercase hex SHA-256 digest using Web Standard SubtleCrypto.
 */
export async function sha256Hex(input: string): Promise<string> {
  const bytes = textEncoder.encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (const byte of view) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Computes the SHA-256 digest of a value's canonical JSON representation.
 */
export async function hashCanonicalJson(value: unknown): Promise<string> {
  return sha256Hex(canonicalJson(value));
}
