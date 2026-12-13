import { GENESIS_HASH } from "../constants.js";
import { sha256Hex } from "../crypto.js";
import type { AuditChainVerificationResult, AuditEventRecord } from "../types.js";

export type AuditHashInput = Pick<
  AuditEventRecord,
  | "prevHash"
  | "seq"
  | "serverSlug"
  | "mcpMethod"
  | "toolName"
  | "decision"
  | "threatCategory"
  | "argsDigestSha256"
  | "createdAtIso"
>;

/**
 * Computes the canonical SHA-256 hash link for an audit ledger entry.
 */
export async function computeAuditEntryHash(
  entry: AuditHashInput,
): Promise<string> {
  const payload = [
    entry.prevHash,
    String(entry.seq),
    entry.serverSlug,
    entry.mcpMethod,
    entry.toolName ?? "",
    entry.decision,
    entry.threatCategory ?? "",
    entry.argsDigestSha256,
    entry.createdAtIso,
  ].join("|");

  return sha256Hex(payload);
}

/**
 * Verifies sequence continuity, prevHash chaining, and SHA-256 entry hashes
 * across audit events in ascending `seq` order.
 */
export async function verifyAuditChain(
  events: readonly AuditEventRecord[],
): Promise<AuditChainVerificationResult> {
  if (events.length === 0) {
    return {
      valid: true,
      totalEntries: 0,
      headHash: GENESIS_HASH,
    };
  }

  const sorted = [...events].sort((a, b) => a.seq - b.seq);
  let expectedPrevHash = GENESIS_HASH;
  let prevSeq = 0;

  for (let idx = 0; idx < sorted.length; idx++) {
    const event = sorted[idx]!;
    const expectedSeq = idx === 0 ? event.seq : prevSeq + 1;

    if (event.seq !== expectedSeq) {
      return {
        valid: false,
        brokenAtSeq: event.seq,
        expectedHash: `seq:${expectedSeq}`,
        actualHash: `seq:${event.seq}`,
      };
    }

    if (event.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        brokenAtSeq: event.seq,
        expectedHash: expectedPrevHash,
        actualHash: event.prevHash,
      };
    }

    const expectedEntryHash = await computeAuditEntryHash(event);
    if (event.entryHash !== expectedEntryHash) {
      return {
        valid: false,
        brokenAtSeq: event.seq,
        expectedHash: expectedEntryHash,
        actualHash: event.entryHash,
      };
    }

    expectedPrevHash = event.entryHash;
    prevSeq = event.seq;
  }

  return {
    valid: true,
    totalEntries: sorted.length,
    headHash: expectedPrevHash,
  };
}
