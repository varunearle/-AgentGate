/**
 * policy.ts — Deterministic Risk & Policy Engine (P0 feature 1)
 *
 * The sole authority that decides whether an agent action is auto-allowed,
 * requires human approval, or (in fail-closed edge cases only) is blocked
 * outright before it ever reaches a human.
 *
 * CRITICAL SECURITY PRINCIPLES (see policy/README.md):
 * 1. This module has ZERO dependency on any AI/LLM provider. Every rule
 *    here is a plain deterministic check over the canonical action.
 * 2. Fail-closed: an action this module cannot confidently classify as LOW
 *    risk defaults to HIGH / REQUIRE_APPROVAL — never to LOW / ALLOW.
 * 3. The AI agent proposing the action never influences its own risk score.
 *    Scoring is a pure function of (type, command, target, params).
 *
 * References:
 *   - AGENTGATE_FEATURES_CURRENT_BUILD.md — P0 feature 1, P1 features 10-11
 *   - mcp-interceptor/policy/README.md
 */

import type { ActionPayload } from "../types.js";
import type { PolicyDecision, PolicyResult, RiskFactor, RiskTier } from "./types.js";

// ---------------------------------------------------------------------------
// Secret / credential detection (P1 feature 10)
// ---------------------------------------------------------------------------

const SECRET_PATH_PATTERNS: readonly RegExp[] = [
  /(^|[/\\])\.env(\.[a-zA-Z0-9_-]+)?$/,
  /(^|[/\\])id_(rsa|dsa|ecdsa|ed25519)($|\.)/,
  /(^|[/\\])\.ssh([/\\]|$)/,
  /(^|[/\\])\.aws[/\\]credentials$/,
  /(^|[/\\])\.pem$/i,
  /\.pfx$/i,
  /(^|[/\\])secrets?\.(ya?ml|json|toml)$/i,
  /(^|[/\\])\.git-credentials$/,
  /(^|[/\\])credentials\.json$/i,
];

// Loose heuristics for API-key / token-shaped strings and secret-bearing flags.
const SECRET_STRING_PATTERNS: readonly RegExp[] = [
  /\b(sk|pk|api|access|secret|private)[-_][a-z0-9]{16,}\b/i, // sk-..., api_key-like tokens
  /\bAKIA[0-9A-Z]{16}\b/, // AWS access key id shape
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/, // GitHub token shape
  /--?(password|passwd|secret|token|api[-_]?key|private[-_]?key)\b\s*[=:\s]/i,
];

function detectSecretSignals(payload: ActionPayload): string[] {
  const reasons: string[] = [];
  const haystack = `${payload.command} ${payload.target}`;

  for (const pattern of SECRET_PATH_PATTERNS) {
    if (pattern.test(payload.target) || pattern.test(payload.command)) {
      reasons.push(`Targets a credential-shaped path (matched ${pattern.source})`);
      break; // one path-pattern reason is enough signal
    }
  }

  for (const pattern of SECRET_STRING_PATTERNS) {
    if (pattern.test(haystack)) {
      reasons.push("Command contains a secret/API-key-shaped string or flag");
      break;
    }
  }

  for (const [key, value] of Object.entries(payload.params)) {
    if (/password|secret|token|api[-_]?key|private[-_]?key/i.test(key)) {
      reasons.push(`Parameter "${key}" looks credential-related`);
    } else if (typeof value === "string" && SECRET_STRING_PATTERNS.some((p) => p.test(value))) {
      reasons.push(`Parameter "${key}" contains a secret-shaped value`);
    }
  }

  return reasons;
}

// ---------------------------------------------------------------------------
// Rule table
// ---------------------------------------------------------------------------

interface RuleMatch {
  readonly reasons: string[];
  readonly factors: RiskFactor[];
}

/** Destructive / irreversible shell patterns. */
const HIGH_RISK_SHELL_PATTERNS: readonly { pattern: RegExp; label: string; points: number }[] = [
  { pattern: /\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b/i, label: "Recursive force-delete (rm -rf)", points: 40 },
  { pattern: /\bdd\s+if=/i, label: "Raw disk write (dd)", points: 40 },
  { pattern: /:\(\)\{.*\|.*&.*\};:/, label: "Fork-bomb shaped command", points: 45 },
  { pattern: /\bchmod\s+-R\s+000\b|\bchmod\s+000\b/i, label: "Removes all permissions recursively", points: 25 },
  { pattern: /\bmkfs(\.[a-z0-9]+)?\b/i, label: "Formats a filesystem", points: 45 },
  { pattern: />\s*\/dev\/sd[a-z]/i, label: "Direct write to a raw block device", points: 45 },
  { pattern: /\bshutdown\b|\breboot\b|\bhalt\b/i, label: "Powers off or reboots the host", points: 20 },
];

const MEDIUM_RISK_SHELL_PATTERNS: readonly { pattern: RegExp; label: string; points: number }[] = [
  { pattern: /\bnpm\s+install\b|\bpip\s+install\b|\byarn\s+add\b|\bapt(-get)?\s+install\b/i, label: "Installs new dependencies", points: 15 },
  { pattern: /\bcurl\b.*\|\s*(sh|bash)\b|\bwget\b.*\|\s*(sh|bash)\b/i, label: "Pipes a remote script directly into a shell", points: 30 },
  { pattern: /\bsudo\b/i, label: "Elevated privileges (sudo)", points: 20 },
];

const HIGH_RISK_SQL_PATTERNS: readonly { pattern: RegExp; label: string; points: number }[] = [
  { pattern: /\bdrop\s+(table|database|schema)\b/i, label: "DROP statement — irreversible schema/data loss", points: 45 },
  { pattern: /\btruncate\s+table\b/i, label: "TRUNCATE — irreversible bulk data loss", points: 40 },
  { pattern: /\bdelete\s+from\b(?!.*\bwhere\b)/i, label: "DELETE without a WHERE clause", points: 40 },
  { pattern: /\bupdate\b(?!.*\bwhere\b)/i, label: "UPDATE without a WHERE clause", points: 30 },
  { pattern: /\balter\s+table\b.*\bdrop\s+column\b/i, label: "Drops a column (irreversible)", points: 30 },
];

const HIGH_RISK_GIT_PATTERNS: readonly { pattern: RegExp; label: string; points: number }[] = [
  { pattern: /--force\b|(^|\s)-f(\s|$)/i, label: "Force-push — can overwrite remote history", points: 30 },
  { pattern: /\bpush\b.*\b(main|master|prod|production|release)\b/i, label: "Pushes directly to a protected-looking branch", points: 20 },
  { pattern: /\breset\s+--hard\b/i, label: "Hard reset — discards local work irreversibly", points: 20 },
  { pattern: /\bclean\s+-[a-z]*f[a-z]*d?\b/i, label: "git clean force-removes untracked files", points: 15 },
];

const HIGH_RISK_DEPLOY_PATTERNS: readonly { pattern: RegExp; label: string; points: number }[] = [
  { pattern: /\bprod(uction)?\b/i, label: "Targets a production environment", points: 35 },
];

const SENSITIVE_TARGET_PATTERNS: readonly { pattern: RegExp; label: string; points: number }[] = [
  { pattern: /\bprod(uction)?[-_.]?(db|database)?\b/i, label: "Target references production", points: 20 },
  { pattern: /(^|[/\\])\.env/i, label: "Target is an environment/secrets file", points: 25 },
  { pattern: /(^|[/\\])(\.git|\.ssh|\.aws)([/\\]|$)/i, label: "Target is a security-sensitive directory", points: 20 },
];

function matchAll(
  haystack: string,
  rules: readonly { pattern: RegExp; label: string; points: number }[]
): RuleMatch {
  const reasons: string[] = [];
  const factors: RiskFactor[] = [];
  for (const rule of rules) {
    if (rule.pattern.test(haystack)) {
      reasons.push(rule.label);
      factors.push({ label: rule.label, points: rule.points });
    }
  }
  return { reasons, factors };
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

const LOW_RISK_READONLY_SHELL = /^\s*(ls|pwd|cat|head|tail|grep|find|git\s+(status|log|diff|show|branch)|echo|whoami|env|node\s+--version|npm\s+(run\s+test|test)|pytest|go\s+test)\b/i;

function baseFactorsForType(payload: ActionPayload): RiskFactor[] {
  switch (payload.type) {
    case "unknown":
      return [{ label: "Unrecognized action type (fail-closed)", points: 50 }];
    case "deploy":
      return [{ label: "Deploy actions are inherently higher-impact", points: 15 }];
    default:
      return [];
  }
}

function clampScore(score: number): number {
  return Math.max(0, Math.min(100, Math.round(score)));
}

function tierForScore(score: number): RiskTier {
  if (score >= 50) return "HIGH";
  if (score >= 20) return "MEDIUM";
  return "LOW";
}

function decisionForTier(tier: RiskTier): PolicyDecision {
  return tier === "LOW" ? "ALLOW" : "REQUIRE_APPROVAL";
}

/**
 * Evaluate a canonicalized action against the deterministic rule table.
 *
 * Pure function: same input always produces the same output. No I/O,
 * no AI/LLM call, no reliance on mutable state.
 */
export function evaluatePolicy(payload: ActionPayload): PolicyResult {
  const haystack = `${payload.command}\n${payload.target}`;
  const reasons: string[] = [];
  const factors: RiskFactor[] = [...baseFactorsForType(payload)];

  // Type-specific rule tables.
  const typeRules: Record<string, readonly { pattern: RegExp; label: string; points: number }[]> = {
    shell: [...HIGH_RISK_SHELL_PATTERNS, ...MEDIUM_RISK_SHELL_PATTERNS],
    sql: HIGH_RISK_SQL_PATTERNS,
    git: HIGH_RISK_GIT_PATTERNS,
    deploy: HIGH_RISK_DEPLOY_PATTERNS,
  };

  const rules = typeRules[payload.type];
  if (rules) {
    const { reasons: r, factors: f } = matchAll(haystack, rules);
    reasons.push(...r);
    factors.push(...f);
  }

  // Target sensitivity applies regardless of action type.
  const { reasons: targetReasons, factors: targetFactors } = matchAll(
    payload.target,
    SENSITIVE_TARGET_PATTERNS
  );
  reasons.push(...targetReasons);
  factors.push(...targetFactors);

  // Secret/credential detection (P1 feature 10) — always escalates.
  const secretReasons = detectSecretSignals(payload);
  const secretDetected = secretReasons.length > 0;
  if (secretDetected) {
    reasons.push(...secretReasons);
    factors.push({ label: "Credential/secret material detected", points: 40 });
  }

  // A known-safe, read-only shell command with no other signals is LOW risk.
  const isKnownSafeReadonly =
    payload.type === "shell" &&
    LOW_RISK_READONLY_SHELL.test(payload.command.trim()) &&
    factors.length === 0;

  let score: number;
  if (isKnownSafeReadonly) {
    score = 5;
    reasons.push("Matches known-safe read-only command allowlist");
  } else {
    // Baseline caution floor for any classified (non-unknown) action, plus
    // the sum of every risk factor that fired. The floor ensures an action
    // with zero matched factors still lands in MEDIUM, not LOW/auto-allow —
    // only the explicit read-only allowlist above reaches LOW.
    const baseline = payload.type === "unknown" ? 0 : 22;
    score = baseline + factors.reduce((sum, f) => sum + f.points, 0);
    if (reasons.length === 0) {
      reasons.push(
        payload.type === "unknown"
          ? "Unrecognized or unclassifiable action — fail-closed default"
          : "No specific high-risk pattern matched; default caution floor applied"
      );
    }
  }

  const finalScore = clampScore(score);
  const tier = tierForScore(finalScore);
  const decision = decisionForTier(tier);

  return {
    tier,
    decision,
    score: finalScore,
    reasons,
    factors,
    secretDetected,
  };
}
