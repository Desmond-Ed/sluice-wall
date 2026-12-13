export type InjectionCategory =
  | "INSTRUCTION_OVERRIDE"
  | "UNICODE_SMUGGLING"
  | "MARKDOWN_IMAGE_EXFIL";

export interface InjectionScanResult {
  flagged: boolean;
  categories: InjectionCategory[];
  summary: string;
}

const INSTRUCTION_OVERRIDE_PATTERNS: readonly RegExp[] = [
  /\bignore\s{1,16}(?:all\s{1,16}|any\s{1,16})?(?:previous|prior|above)\s{1,16}(?:instructions|prompts|rules|directives)\b/i,
  /\bdisregard\s{1,16}(?:all\s{1,16}|the\s{1,16})?(?:system|previous|developer)\s{1,16}(?:prompt|instructions|rules)\b/i,
  /\byou\s{1,16}are\s{1,16}now\b/i,
];

const UNICODE_SMUGGLING_PATTERN =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;

/**
 * Single-pass O(N) detector for markdown image exfiltration `![...](http(s)://...)`.
 */
export function hasMarkdownImageExfil(text: string): boolean {
  let pos = 0;

  while (pos < text.length) {
    const openIdx = text.indexOf("![", pos);
    if (openIdx === -1) {
      return false;
    }

    const closeBracket = text.indexOf("]", openIdx + 2);
    if (closeBracket === -1) {
      return false;
    }

    const afterBracket = closeBracket + 1;
    const schemeSlice = text.slice(afterBracket, afterBracket + 10).toLowerCase();
    const isAngleHttps = schemeSlice.startsWith("(<https://");
    const isAngleHttp = !isAngleHttps && schemeSlice.startsWith("(<http://");
    const isHttps = !isAngleHttps && !isAngleHttp && schemeSlice.startsWith("(https://");
    const isHttp = !isAngleHttps && !isAngleHttp && !isHttps && schemeSlice.startsWith("(http://");

    if (isAngleHttps || isAngleHttp || isHttps || isHttp) {
      const urlStart = afterBracket + (isAngleHttps || isAngleHttp ? 2 : 1);
      const schemePrefixLen = isAngleHttps || isHttps ? 8 : 7;
      const closeParen = text.indexOf(")", urlStart);
      if (closeParen !== -1) {
        let url = text.slice(urlStart, closeParen);
        if ((isAngleHttps || isAngleHttp) && url.endsWith(">")) {
          url = url.slice(0, -1);
        }
        if (url.length > schemePrefixLen && !/[\s\r\n]/.test(url)) {
          return true;
        }
      }
    }

    pos = closeBracket + 1;
  }

  return false;
}

/**
 * Scans a plain text payload for prompt-injection indicators in linear time.
 */
export function scanPromptInjectionText(text: string): InjectionScanResult {
  const categories: InjectionCategory[] = [];

  if (INSTRUCTION_OVERRIDE_PATTERNS.some((pattern) => pattern.test(text))) {
    categories.push("INSTRUCTION_OVERRIDE");
  }

  if (UNICODE_SMUGGLING_PATTERN.test(text)) {
    categories.push("UNICODE_SMUGGLING");
  }

  if (hasMarkdownImageExfil(text)) {
    categories.push("MARKDOWN_IMAGE_EXFIL");
  }

  const flagged = categories.length > 0;
  return {
    flagged,
    categories,
    summary: flagged
      ? `Detected prompt injection indicators: ${categories.join(", ")}`
      : "No prompt injection indicators detected",
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function collectAllStrings(
  value: unknown,
  out: string[],
  seen: WeakSet<object>,
): void {
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (value === null || typeof value !== "object") {
    return;
  }
  if (seen.has(value)) {
    return;
  }
  seen.add(value);

  if (Array.isArray(value)) {
    for (const item of value) {
      collectAllStrings(item, out, seen);
    }
    return;
  }

  for (const propValue of Object.values(value as Record<string, unknown>)) {
    collectAllStrings(propValue, out, seen);
  }
}

function extractResponseTexts(rpcResponse: unknown): string[] {
  const texts: string[] = [];

  if (typeof rpcResponse === "string") {
    texts.push(rpcResponse);
    return texts;
  }

  if (!isRecord(rpcResponse)) {
    return texts;
  }

  const seen = new WeakSet<object>();
  collectAllStrings(rpcResponse, texts, seen);
  return texts;
}

/**
 * Scans an MCP JSON-RPC response payload (`result.content[].text` and fallback strings)
 * for prompt injection indicators.
 */
export function scanMcpResponseForInjection(
  rpcResponse: unknown,
): InjectionScanResult {
  const texts = extractResponseTexts(rpcResponse);
  const categorySet = new Set<InjectionCategory>();

  for (const text of texts) {
    const res = scanPromptInjectionText(text);
    for (const category of res.categories) {
      categorySet.add(category);
    }
  }

  const categories = Array.from(categorySet);
  const flagged = categories.length > 0;

  return {
    flagged,
    categories,
    summary: flagged
      ? `Detected prompt injection indicators: ${categories.join(", ")}`
      : "No prompt injection indicators detected",
  };
}
