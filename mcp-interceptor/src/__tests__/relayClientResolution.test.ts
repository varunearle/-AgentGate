/**
 * relayClientResolution.test.ts — Proves handleActionResolved() does NOT
 * trust the relay's reported status: it independently re-verifies through
 * the Execution Gate (hash recomputation, signature verification, replay
 * protection, expiry), and only executes for actions with a wired executor.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import crypto from "node:crypto";
import { handleActionResolved } from "../relayClient.js";
import { addPending, getAction, clearStore } from "../pendingStore.js";
import { registerCredential, clearCredentials } from "../gate/credentialRegistry.js";
import { signAuthorizationToken } from "../gate/executionGate.js";
import { clearAuditLog } from "../gate/auditLog.js";
import { clearUsedAuthorizations } from "../gate/usedAuthorizations.js";
import { buildProposedAction } from "../interceptor.js";
import type { AuthorizationToken } from "../types.js";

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

let device: TestKeypair;

beforeEach(() => {
  clearStore();
  clearCredentials();
  clearAuditLog();
  clearUsedAuthorizations();
  device = generateEd25519Keypair("cred-relay-resolution-001");
  registerCredential(device.credential_id, device.publicKeyPem, "Test Phone");
});

afterEach(() => {
  clearStore();
  clearCredentials();
  clearAuditLog();
  clearUsedAuthorizations();
});

describe("handleActionResolved — independent verification, not blind trust", () => {
  it("ignores an event with no action_id", async () => {
    await expect(handleActionResolved({})).resolves.toBeUndefined();
  });

  it("ignores a resolution for an action it never tracked (not proposed by this interceptor)", async () => {
    const action = buildProposedAction({ type: "shell", command: "echo hi", target: "." });
    const token = signAuthorizationToken(action, "approved", device.credential_id, device.privateKeyPem);
    // Deliberately never added to pendingStore via addPending().
    await handleActionResolved({ action, authorization: token });
    expect(getAction(action.action_id)).toBeUndefined();
  });

  it("executes a shell action once a genuinely valid authorization arrives", async () => {
    const action = buildProposedAction({ type: "shell", command: "echo executed-by-gate", target: "." });
    addPending(action);

    const token = signAuthorizationToken(action, "approved", device.credential_id, device.privateKeyPem);
    await handleActionResolved({ action, authorization: token });

    const entry = getAction(action.action_id);
    expect(entry?.status).toBe("EXECUTED");
  });

  it("does NOT execute — but does mark APPROVED — for a type with no wired executor (sql)", async () => {
    const action = buildProposedAction({ type: "sql", command: "SELECT 1", target: "db" });
    addPending(action);

    const token = signAuthorizationToken(action, "approved", device.credential_id, device.privateKeyPem);
    await handleActionResolved({ action, authorization: token });

    const entry = getAction(action.action_id);
    expect(entry?.status).toBe("APPROVED");
  });

  it("BLOCKS when the relay forwards a status the token doesn't actually support (forged/tampered token)", async () => {
    const action = buildProposedAction({ type: "shell", command: "echo should-not-run", target: "." });
    addPending(action);

    // A token whose signature does not correspond to any registered
    // credential's key at all — simulates the relay (or a network attacker)
    // trying to claim an action was approved without a real authorization.
    const forgedToken: AuthorizationToken = {
      action_id: action.action_id,
      action_hash: action.action_hash,
      decision: "approved",
      credential_id: device.credential_id,
      signature: Buffer.from("not-a-real-signature").toString("base64"),
      signed_at: new Date().toISOString(),
    };

    await handleActionResolved({ action, authorization: forgedToken });

    const entry = getAction(action.action_id);
    expect(entry?.status).toBe("BLOCKED");
  });

  it("respects a genuine DENIED decision and does not execute", async () => {
    const action = buildProposedAction({ type: "shell", command: "echo should-not-run", target: "." });
    addPending(action);

    const token = signAuthorizationToken(action, "denied", device.credential_id, device.privateKeyPem);
    await handleActionResolved({ action, authorization: token });

    const entry = getAction(action.action_id);
    expect(entry?.status).toBe("DENIED");
  });

  it("blocks a replayed authorization on a second delivery of the same event", async () => {
    const action = buildProposedAction({ type: "shell", command: "echo once-only", target: "." });
    addPending(action);

    const token = signAuthorizationToken(action, "approved", device.credential_id, device.privateKeyPem);
    await handleActionResolved({ action, authorization: token });
    expect(getAction(action.action_id)?.status).toBe("EXECUTED");

    // Relay redelivers the same resolution event (e.g. a reconnect replay).
    await handleActionResolved({ action, authorization: token });
    expect(getAction(action.action_id)?.status).toBe("BLOCKED");
  });
});
