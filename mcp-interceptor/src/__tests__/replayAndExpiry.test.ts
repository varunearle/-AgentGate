/**
 * replayAndExpiry.test.ts — Execution Gate replay protection & expiry (P1 features 8-9)
 *
 * Mandatory tests per AGENTGATE_FEATURES_CURRENT_BUILD.md:
 *   8. Replay Protection: Authorization used once -> reuse same authorization -> BLOCK
 *   9. Expiry: Authorization expires -> execution attempted -> BLOCK
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import crypto from "node:crypto";
import {
  evaluateAuthorization,
  verifyAndExecute,
  signAuthorizationToken,
  DEFAULT_AUTHORIZATION_TTL_MS,
} from "../gate/executionGate.js";
import { registerCredential, clearCredentials } from "../gate/credentialRegistry.js";
import { clearAuditLog } from "../gate/auditLog.js";
import { clearStore } from "../pendingStore.js";
import { clearUsedAuthorizations } from "../gate/usedAuthorizations.js";
import { buildProposedAction } from "../interceptor.js";
import type { ProposedAction } from "../types.js";

interface TestKeypair {
  credential_id: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

function generateEd25519Keypair(credential_id: string): TestKeypair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { credential_id, publicKeyPem: publicKey, privateKeyPem: privateKey };
}

function createSampleAction(): ProposedAction {
  return buildProposedAction({
    type: "sql",
    command: "DROP TABLE sessions",
    target: "production-db",
    params: {},
  });
}

let device: TestKeypair;

beforeEach(() => {
  clearStore();
  clearCredentials();
  clearAuditLog();
  clearUsedAuthorizations();
  device = generateEd25519Keypair("cred-iqoo-phone-001");
  registerCredential(device.credential_id, device.publicKeyPem, "iQOO 12");
});

afterEach(() => {
  clearStore();
  clearCredentials();
  clearAuditLog();
  clearUsedAuthorizations();
});

describe("Execution Gate — Replay Protection", () => {
  it("allows a fresh, valid authorization exactly once", () => {
    const action = createSampleAction();
    const token = signAuthorizationToken(action, "approved", device.credential_id, device.privateKeyPem);

    const result = evaluateAuthorization(action, token);
    expect(result.valid).toBe(true);
  });

  it("blocks a second presentation of the exact same signed authorization", async () => {
    const action = createSampleAction();
    const token = signAuthorizationToken(action, "approved", device.credential_id, device.privateKeyPem);

    const first = await verifyAndExecute(action, token, () => "ok");
    expect(first.allowed).toBe(true);

    const second = await verifyAndExecute(action, token, () => "ok-again");
    expect(second.allowed).toBe(false);
    expect(second.status).toBe("BLOCKED");
    expect(second.reason).toMatch(/replay/i);
  });

  it("does not mark a token as used when verification fails for another reason", async () => {
    const action = createSampleAction();
    const token = signAuthorizationToken(action, "denied", device.credential_id, device.privateKeyPem);

    const first = await verifyAndExecute(action, token);
    expect(first.allowed).toBe(false);
    expect(first.status).toBe("DENIED");

    // A denial should not consume replay-protection state — re-evaluating
    // the same denial token again must still report DENIED, not a replay BLOCK,
    // since it was never a successful authorization to begin with.
    const second = evaluateAuthorization(action, token);
    expect(second.status).toBe("DENIED");
    expect(second.reason).not.toMatch(/replay/i);
  });
});

describe("Execution Gate — Expiry", () => {
  it("accepts an authorization signed within the TTL window", () => {
    const action = createSampleAction();
    const signedAt = new Date(Date.now() - 1000).toISOString(); // 1s ago
    const token = signAuthorizationToken(
      action,
      "approved",
      device.credential_id,
      device.privateKeyPem,
      signedAt
    );

    const result = evaluateAuthorization(action, token);
    expect(result.valid).toBe(true);
  });

  it("blocks an authorization signed longer ago than the default TTL", () => {
    const action = createSampleAction();
    const signedAt = new Date(Date.now() - (DEFAULT_AUTHORIZATION_TTL_MS + 60_000)).toISOString();
    const token = signAuthorizationToken(
      action,
      "approved",
      device.credential_id,
      device.privateKeyPem,
      signedAt
    );

    const result = evaluateAuthorization(action, token);
    expect(result.valid).toBe(false);
    expect(result.status).toBe("BLOCKED");
    expect(result.reason).toMatch(/expired/i);
  });

  it("honors a custom TTL passed via GateOptions", () => {
    const action = createSampleAction();
    const signedAt = new Date(Date.now() - 10_000).toISOString(); // 10s ago
    const token = signAuthorizationToken(
      action,
      "approved",
      device.credential_id,
      device.privateKeyPem,
      signedAt
    );

    const strict = evaluateAuthorization(action, token, { authorizationTtlMs: 5_000 });
    expect(strict.valid).toBe(false);
    expect(strict.reason).toMatch(/expired/i);

    const lenient = evaluateAuthorization(action, token, { authorizationTtlMs: 60_000 });
    expect(lenient.valid).toBe(true);
  });

  it("blocks an authorization signed too far in the future", () => {
    const action = createSampleAction();
    const signedAt = new Date(Date.now() + 60_000).toISOString();
    const token = signAuthorizationToken(
      action,
      "approved",
      device.credential_id,
      device.privateKeyPem,
      signedAt
    );

    const result = evaluateAuthorization(action, token);
    expect(result.valid).toBe(false);
    expect(result.status).toBe("BLOCKED");
    expect(result.reason).toMatch(/future/i);
  });

  it("blocks a malformed signed_at timestamp", () => {
    const action = createSampleAction();
    const token = signAuthorizationToken(
      action,
      "approved",
      device.credential_id,
      device.privateKeyPem,
      "not-a-real-timestamp"
    );

    // Malformed signed_at also breaks the signature (it's part of the signed
    // statement), so this should already be BLOCKED for signature reasons —
    // confirming the gate never falls through to an unguarded date parse.
    const result = evaluateAuthorization(action, token);
    expect(result.valid).toBe(false);
    expect(result.status).toBe("BLOCKED");
  });
});
