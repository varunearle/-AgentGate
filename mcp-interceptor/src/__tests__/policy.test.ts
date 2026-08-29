/**
 * policy.test.ts — Unit tests for the Deterministic Risk & Policy Engine
 *
 * Enforces the security tests required by policy/README.md:
 *   - Every action the policy engine classifies must match the intended tier.
 *   - An unrecognized action must default to HIGH / REQUIRE_APPROVAL, never LOW / ALLOW.
 *   - Secret/credential-shaped actions escalate.
 *   - The module is a pure function: same input -> same output.
 */

import { describe, it, expect } from "vitest";
import { evaluatePolicy } from "../policy/policy.js";
import type { ActionPayload } from "../types.js";

function payload(overrides: Partial<ActionPayload>): ActionPayload {
  return {
    type: "unknown",
    command: "",
    target: "",
    params: {},
    ...overrides,
  };
}

describe("policy engine — fail-closed defaults", () => {
  it("defaults an unknown action type to HIGH / REQUIRE_APPROVAL", () => {
    const result = evaluatePolicy(payload({ type: "unknown", command: "do something", target: "somewhere" }));
    expect(result.tier).toBe("HIGH");
    expect(result.decision).toBe("REQUIRE_APPROVAL");
  });

  it("never returns ALLOW for an unrecognized action", () => {
    const result = evaluatePolicy(payload({ type: "unknown", command: "??", target: "??" }));
    expect(result.decision).not.toBe("ALLOW");
  });

  it("is a pure function — identical input yields identical output", () => {
    const p = payload({ type: "shell", command: "ls -la", target: "." });
    expect(evaluatePolicy(p)).toEqual(evaluatePolicy(p));
  });
});

describe("policy engine — LOW risk allowlist", () => {
  it("allows a plain read-only shell command", () => {
    const result = evaluatePolicy(payload({ type: "shell", command: "git status", target: "." }));
    expect(result.tier).toBe("LOW");
    expect(result.decision).toBe("ALLOW");
  });

  it("allows running the test suite", () => {
    const result = evaluatePolicy(payload({ type: "shell", command: "npm test", target: "." }));
    expect(result.tier).toBe("LOW");
  });
});

describe("policy engine — HIGH risk shell patterns", () => {
  it("flags rm -rf as HIGH risk and requires approval", () => {
    const result = evaluatePolicy(payload({ type: "shell", command: "rm -rf ./dist", target: "./dist" }));
    expect(result.tier).toBe("HIGH");
    expect(result.decision).toBe("REQUIRE_APPROVAL");
    expect(result.reasons.some((r) => /rm -rf/i.test(r))).toBe(true);
  });

  it("flags disk formatting as HIGH risk", () => {
    const result = evaluatePolicy(payload({ type: "shell", command: "mkfs.ext4 /dev/sdb1", target: "/dev/sdb1" }));
    expect(result.tier).toBe("HIGH");
  });
});

describe("policy engine — SQL patterns", () => {
  it("flags DROP TABLE as HIGH risk", () => {
    const result = evaluatePolicy(payload({ type: "sql", command: "DROP TABLE sessions", target: "production-db" }));
    expect(result.tier).toBe("HIGH");
    expect(result.decision).toBe("REQUIRE_APPROVAL");
  });

  it("flags DELETE without WHERE as HIGH risk", () => {
    const result = evaluatePolicy(payload({ type: "sql", command: "DELETE FROM users", target: "app-db" }));
    expect(result.tier).toBe("HIGH");
  });

  it("scores DELETE with WHERE lower than DELETE without WHERE", () => {
    const withWhere = evaluatePolicy(
      payload({ type: "sql", command: "DELETE FROM users WHERE id = 1", target: "app-db" })
    );
    const withoutWhere = evaluatePolicy(payload({ type: "sql", command: "DELETE FROM users", target: "app-db" }));
    expect(withWhere.score).toBeLessThan(withoutWhere.score);
  });
});

describe("policy engine — git patterns", () => {
  it("flags force-push as requiring approval", () => {
    const result = evaluatePolicy(payload({ type: "git", command: "git push --force", target: "origin/main" }));
    expect(result.decision).toBe("REQUIRE_APPROVAL");
  });

  it("flags a push to main as elevated risk", () => {
    const result = evaluatePolicy(payload({ type: "git", command: "git push origin main", target: "origin/main" }));
    expect(result.tier).not.toBe("LOW");
  });
});

describe("policy engine — deploy patterns", () => {
  it("flags a production deploy as HIGH risk", () => {
    const result = evaluatePolicy(
      payload({ type: "deploy", command: "deploy release-4.2", target: "production" })
    );
    expect(result.tier).toBe("HIGH");
  });
});

describe("policy engine — secret/credential detection (P1 feature 10)", () => {
  it("detects .env file targets and escalates", () => {
    const result = evaluatePolicy(payload({ type: "file", command: "cat .env", target: ".env" }));
    expect(result.secretDetected).toBe(true);
    expect(result.decision).toBe("REQUIRE_APPROVAL");
  });

  it("detects private key paths", () => {
    const result = evaluatePolicy(
      payload({ type: "file", command: "cat ~/.ssh/id_rsa", target: "~/.ssh/id_rsa" })
    );
    expect(result.secretDetected).toBe(true);
  });

  it("detects credential-shaped parameter names", () => {
    const result = evaluatePolicy(
      payload({ type: "network", command: "curl https://api.example.com", target: "api.example.com", params: { api_key: "abc" } })
    );
    expect(result.secretDetected).toBe(true);
  });

  it("detects AWS-access-key-shaped strings in the command", () => {
    const result = evaluatePolicy(
      payload({
        type: "shell",
        command: "export AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP",
        target: "shell-env",
      })
    );
    expect(result.secretDetected).toBe(true);
  });
});

describe("policy engine — target sensitivity", () => {
  it("scores a production-named target higher than a non-sensitive one", () => {
    const prod = evaluatePolicy(payload({ type: "shell", command: "restart-service", target: "production-api" }));
    const dev = evaluatePolicy(payload({ type: "shell", command: "restart-service", target: "dev-api" }));
    expect(prod.score).toBeGreaterThan(dev.score);
  });
});
