/**
 * ecdsaBrowserSignature.test.ts — Confirms the Execution Gate can verify a
 * signature in the exact format the phone-pwa's Web Crypto SubtleCrypto
 * produces: ECDSA P-256 / SHA-256, IEEE-P1363 (raw r||s) encoding — not the
 * DER encoding Node's crypto.sign() uses by default for EC keys.
 *
 * This is what actually flows between phone-pwa/src/lib/authKey.js and
 * executionGate.ts's verifyTokenSignature() in production; without the
 * ieee-p1363 fallback, every real phone-issued approval would be BLOCKED.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import crypto from "node:crypto";
import { evaluateAuthorization, createAuthorizationStatement } from "../gate/executionGate.js";
import { registerCredential, clearCredentials } from "../gate/credentialRegistry.js";
import { clearAuditLog } from "../gate/auditLog.js";
import { clearStore } from "../pendingStore.js";
import { clearUsedAuthorizations } from "../gate/usedAuthorizations.js";
import { buildProposedAction } from "../interceptor.js";
import type { AuthorizationToken } from "../types.js";

beforeEach(() => {
  clearStore();
  clearCredentials();
  clearAuditLog();
  clearUsedAuthorizations();
});

afterEach(() => {
  clearStore();
  clearCredentials();
  clearAuditLog();
  clearUsedAuthorizations();
});

describe("Execution Gate — ECDSA P-256 IEEE-P1363 (phone-issued) signatures", () => {
  it("verifies a signature encoded exactly as Web Crypto's SubtleCrypto.sign() produces it", () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1", // P-256
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    registerCredential("cred-phone-ecdsa-001", publicKey, "iQOO 12 (app key)");

    const action = buildProposedAction({
      type: "deploy",
      command: "deploy release-4.2",
      target: "production",
      params: {},
    });

    const signed_at = new Date().toISOString();
    const statement = createAuthorizationStatement(action.action_id, "approved", action.action_hash, signed_at);

    // ieee-p1363 is exactly the raw r||s format Web Crypto's ECDSA sign()
    // returns natively — this reproduces that byte layout from Node.
    const signature = crypto
      .sign("sha256", Buffer.from(statement, "utf8"), {
        key: privateKey,
        dsaEncoding: "ieee-p1363",
      })
      .toString("base64");

    const token: AuthorizationToken = {
      action_id: action.action_id,
      decision: "approved",
      credential_id: "cred-phone-ecdsa-001",
      signature,
      signed_at,
      action_hash: action.action_hash,
    };

    const result = evaluateAuthorization(action, token);
    expect(result.valid).toBe(true);
    expect(result.status).toBe("APPROVED");
  });

  it("still rejects a tampered IEEE-P1363 signature", () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    registerCredential("cred-phone-ecdsa-002", publicKey, "iQOO 12 (app key)");

    const action = buildProposedAction({
      type: "sql",
      command: "DROP TABLE sessions",
      target: "production-db",
      params: {},
    });
    const signed_at = new Date().toISOString();
    const statement = createAuthorizationStatement(action.action_id, "approved", action.action_hash, signed_at);
    const signature = crypto
      .sign("sha256", Buffer.from(statement, "utf8"), { key: privateKey, dsaEncoding: "ieee-p1363" })
      .toString("base64");

    const tamperedAction = { ...action, action_hash: "f".repeat(64) };

    const token: AuthorizationToken = {
      action_id: action.action_id,
      decision: "approved",
      credential_id: "cred-phone-ecdsa-002",
      signature,
      signed_at,
      action_hash: action.action_hash, // still claims the original hash
    };

    const result = evaluateAuthorization(tamperedAction, token);
    expect(result.valid).toBe(false);
    expect(result.status).toBe("BLOCKED");
  });
});
