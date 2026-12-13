import { canonicalJson } from "../crypto.js";

export type DlpCategory =
  | "GITHUB_PAT"
  | "AWS_ACCESS_KEY"
  | "JWT_TOKEN"
  | "CREDIT_CARD"
  | "EMAIL"
  | "SSN_US"
  | "PRIVATE_KEY_HEADER";

export interface DlpScanOptions {
  blockEmails?: boolean;
  maxPreviewLength?: number;
}

export interface DlpScanResult {
  blocked: boolean;
  categories: DlpCategory[];
  redactedPreview: string;
}

interface MatchedSpan {
  start: number;
  end: number;
  category: DlpCategory;
  priority: number;
}

const DEFAULT_MAX_PREVIEW_LENGTH = 512;

const DLP_RULES: readonly {
  category: DlpCategory;
  priority: number;
  regex: RegExp;
  precheck?: (serialized: string) => boolean;
  validate?: (match: string) => boolean;
}[] = [
  {
    category: "PRIVATE_KEY_HEADER",
    priority: 1,
    precheck: (s) => s.includes("-----BEGIN "),
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  {
    category: "GITHUB_PAT",
    priority: 2,
    precheck: (s) => s.includes("gh") && (s.includes("_")),
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{20,255})\b/g,
  },
  {
    category: "AWS_ACCESS_KEY",
    priority: 3,
    precheck: (s) => s.includes("AKIA") || s.includes("ASIA"),
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    category: "JWT_TOKEN",
    priority: 4,
    precheck: (s) => s.includes("eyJ") && s.includes("."),
    regex: /\beyJ[A-Za-z0-9_-]{5,1024}\.eyJ[A-Za-z0-9_-]{5,2048}\.[A-Za-z0-9_-]{8,1024}\b/g,
  },
  {
    category: "CREDIT_CARD",
    priority: 5,
    precheck: (s) => /\d/.test(s),
    regex: /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g,
    validate: (match: string) => passesLuhn(match.replace(/[ -]/g, "")),
  },
  {
    category: "SSN_US",
    priority: 6,
    precheck: (s) => s.includes("-"),
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
];

const EMAIL_LOCAL_CHAR_REGEX = /[A-Za-z0-9._%+-]/;
const EMAIL_DOMAIN_STICKY_REGEX = /[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/y;
const EMAIL_TLD_REGEX = /^[A-Za-z]{2,24}$/;

function collectEmailSpans(serialized: string, spans: MatchedSpan[]): void {
  let searchFrom = 0;
  let minLocalStart = 0;

  while (searchFrom < serialized.length) {
    const atIdx = serialized.indexOf("@", searchFrom);
    if (atIdx === -1) {
      break;
    }

    let localStart = atIdx;
    const earliest = Math.max(minLocalStart, atIdx - 64);
    while (
      localStart > earliest &&
      EMAIL_LOCAL_CHAR_REGEX.test(serialized[localStart - 1]!)
    ) {
      localStart--;
    }

    if (localStart === atIdx) {
      searchFrom = atIdx + 1;
      continue;
    }

    EMAIL_DOMAIN_STICKY_REGEX.lastIndex = atIdx + 1;
    const domainMatch = EMAIL_DOMAIN_STICKY_REGEX.exec(serialized);
    if (!domainMatch) {
      searchFrom = atIdx + 1;
      continue;
    }

    const domain = domainMatch[0];
    const domainEnd = atIdx + 1 + domain.length;
    const lastDot = domain.lastIndexOf(".");
    const tld = lastDot === -1 ? "" : domain.slice(lastDot + 1);

    if (EMAIL_TLD_REGEX.test(tld)) {
      spans.push({
        start: localStart,
        end: domainEnd,
        category: "EMAIL",
        priority: 7,
      });
      minLocalStart = domainEnd;
      searchFrom = domainEnd;
    } else {
      searchFrom = atIdx + 1;
    }
  }
}

/**
 * Validates a digits-only credit card candidate (13-19 digits, non-zero) via mod-10 Luhn.
 */
export function passesLuhn(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) {
    return false;
  }

  let hasNonZero = false;
  let sum = 0;
  let shouldDouble = false;

  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    const digit = digitsOnly.charCodeAt(i) - 48;
    if (digit !== 0) {
      hasNonZero = true;
    }
    let val = digit;
    if (shouldDouble) {
      val *= 2;
      if (val > 9) {
        val -= 9;
      }
    }
    sum += val;
    shouldDouble = !shouldDouble;
  }

  return hasNonZero && sum % 10 === 0;
}

/**
 * Scans serialized outbound arguments for secrets and PII using linear-time patterns,
 * returning redaction categories, a truncated redacted preview, and a block verdict.
 */
export function scanOutboundDlp(
  input: unknown,
  options?: DlpScanOptions,
): DlpScanResult {
  const serialized = canonicalJson(input);
  const spans: MatchedSpan[] = [];

  for (const rule of DLP_RULES) {
    if (rule.precheck && !rule.precheck(serialized)) {
      continue;
    }
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(serialized)) !== null) {
      const text = match[0];
      if (rule.validate && !rule.validate(text)) {
        continue;
      }
      spans.push({
        start: match.index,
        end: match.index + text.length,
        category: rule.category,
        priority: rule.priority,
      });
    }
  }

  if (serialized.includes("@")) {
    collectEmailSpans(serialized, spans);
  }

  spans.sort(
    (a, b) => a.start - b.start || a.priority - b.priority || b.end - a.end,
  );

  const accepted: MatchedSpan[] = [];
  let cursor = 0;
  for (const span of spans) {
    if (span.start < cursor) {
      continue;
    }
    accepted.push(span);
    cursor = span.end;
  }

  const categorySet = new Set<DlpCategory>();
  const chunks: string[] = [];
  let pos = 0;

  for (const span of accepted) {
    if (span.start > pos) {
      chunks.push(serialized.slice(pos, span.start));
    }
    chunks.push(`[REDACTED:${span.category}]`);
    categorySet.add(span.category);
    pos = span.end;
  }

  if (pos < serialized.length) {
    chunks.push(serialized.slice(pos));
  }

  const maxPreviewLength = Math.max(
    0,
    options?.maxPreviewLength ?? DEFAULT_MAX_PREVIEW_LENGTH,
  );
  const fullRedacted = chunks.join("");
  const redactedPreview =
    fullRedacted.length <= maxPreviewLength
      ? fullRedacted
      : fullRedacted.slice(0, maxPreviewLength);

  const categories = Array.from(categorySet);
  const blockEmails = options?.blockEmails === true;
  const blocked = categories.some(
    (category) => category !== "EMAIL" || blockEmails,
  );

  return {
    blocked,
    categories,
    redactedPreview,
  };
}
