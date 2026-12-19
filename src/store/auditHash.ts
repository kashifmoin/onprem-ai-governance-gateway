import crypto from "node:crypto";
import type { AuditChainVerification, AuditEvent, AuditEventInput } from "../types.js";

export const GENESIS_HASH = "0".repeat(64);

/**
 * Produces deterministic canonical JSON for audit event hashing.
 */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
}

export function computeAuditEventHash(
  id: number,
  timestamp: string,
  prevHash: string,
  input: AuditEventInput
): string {
  const payload = canonicalize({
    id,
    timestamp,
    prevHash,
    actorId: input.actorId,
    actorEmail: input.actorEmail,
    actorRole: input.actorRole,
    action: input.action,
    resource: input.resource,
    outcome: input.outcome,
    ipAddress: input.ipAddress,
    requestId: input.requestId,
    metadata: input.metadata
  });
  return crypto.createHash("sha256").update(payload).digest("hex");
}

export function verifyAuditChain(events: readonly AuditEvent[]): AuditChainVerification {
  let expectedPrevHash = GENESIS_HASH;
  for (const event of events) {
    if (event.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedCount: events.length,
        brokenAtId: event.id,
        reason: `Previous hash mismatch at event ${event.id}.`
      };
    }

    const recomputed = computeAuditEventHash(event.id, event.timestamp, event.prevHash, {
      actorId: event.actorId,
      actorEmail: event.actorEmail,
      actorRole: event.actorRole,
      action: event.action,
      resource: event.resource,
      outcome: event.outcome,
      ipAddress: event.ipAddress,
      requestId: event.requestId,
      metadata: event.metadata
    });

    if (recomputed !== event.eventHash) {
      return {
        valid: false,
        checkedCount: events.length,
        brokenAtId: event.id,
        reason: `Content hash mismatch at event ${event.id}.`
      };
    }

    expectedPrevHash = event.eventHash;
  }

  return {
    valid: true,
    checkedCount: events.length,
    brokenAtId: null,
    reason: null
  };
}
