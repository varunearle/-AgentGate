/**
 * policy/types.ts — Shared types for the Deterministic Risk & Policy Engine
 *
 * These types are additive metadata attached alongside a ProposedAction.
 * CRITICAL: PolicyResult is NEVER included in the action_hash computation
 * (see hashing/canonicalize.ts). It describes the action, it is not part of
 * what the human authorization cryptographically binds to.
 */

/** Risk tier assigned to an action by the deterministic rule table. */
export type RiskTier = "LOW" | "MEDIUM" | "HIGH";

/**
 * The policy engine's decision for what should happen to the action.
 *
 * ALLOW            — LOW risk classification. The current AgentGate pipeline
 *                     still requires signed human authorization at the final gate.
 * REQUIRE_APPROVAL — MEDIUM/HIGH risk. Must be sent to the phone.
 * BLOCK            — Reserved for fail-closed evaluation errors
 *                     (e.g. the action could not be classified at all).
 *                     The rule table itself never emits BLOCK for a
 *                     successfully classified action — unclassifiable
 *                     actions fail closed to HIGH / REQUIRE_APPROVAL,
 *                     per the documented fail-closed principle.
 */
export type PolicyDecision = "ALLOW" | "REQUIRE_APPROVAL" | "BLOCK";

/** A single scored contribution to the overall risk score, for phone display. */
export interface RiskFactor {
  readonly label: string;
  readonly points: number;
}

/**
 * The full output of evaluating a single action against the deterministic
 * rule table. This is what gets shown on the phone approval screen and
 * attached to the action forwarded to the relay.
 */
export interface PolicyResult {
  readonly tier: RiskTier;
  readonly decision: PolicyDecision;
  /** 0-100 additive risk score. Deterministic — never AI-generated. */
  readonly score: number;
  /** Human-readable reasons, e.g. "Matches destructive SQL pattern". */
  readonly reasons: readonly string[];
  /** Score breakdown, for a "why is this risky" display on the phone. */
  readonly factors: readonly RiskFactor[];
  /** True if a credential/secret-related pattern was detected (P1 feature 10). */
  readonly secretDetected: boolean;
}
