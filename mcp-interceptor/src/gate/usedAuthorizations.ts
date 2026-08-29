/**
 * usedAuthorizations.ts — Replay protection for the Execution Gate (P1 feature 8)
 *
 * A signed AuthorizationToken must be usable exactly once. Without this,
 * an attacker who observes a valid "approved" token in transit (or a
 * legitimate caller who retries a request) could replay it to trigger a
 * second execution of the same action.
 *
 * CRITICAL SECURITY INVARIANT:
 * The fingerprint is derived from (credential_id, signature) — the
 * signature is unique per signing operation because it covers signed_at,
 * so this also prevents an old, previously-used decision for a *different*
 * action_id/hash from being reinterpreted; a real replay always presents
 * the exact same bytes.
 *
 * Current implementation: in-memory only, matching pendingStore.ts. A
 * production deployment running multiple gate processes would back this
 * with the same SQLite database as auditLog.ts.
 */

import type { AuthorizationToken } from "../types.js";

const usedFingerprints = new Set<string>();

function fingerprint(token: AuthorizationToken): string {
  return `${token.credential_id}:${token.signature}`;
}

/** True if this exact signed token has already been consumed by the gate. */
export function isAuthorizationUsed(token: AuthorizationToken): boolean {
  return usedFingerprints.has(fingerprint(token));
}

/** Mark a token as consumed. Call only after successful independent verification. */
export function markAuthorizationUsed(token: AuthorizationToken): void {
  usedFingerprints.add(fingerprint(token));
}

/** Test-only: reset all tracked usage between test cases. */
export function clearUsedAuthorizations(): void {
  usedFingerprints.clear();
}
