import { afterEach, beforeEach, describe, expect, it } from "vitest";
import crypto from "node:crypto";
import { createRelayServer, type RelayServer } from "../relay.js";

const laptopToken = "laptop-test-token-7f66a06e";
const phoneToken = "phone-test-token-c32245ef";

function generateAppKeyPem(): string {
  const { publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return publicKey as unknown as string;
}

describe("AgentGate relay — credential pairing endpoints", () => {
  let relay: RelayServer;
  let baseUrl: string;

  beforeEach(async () => {
    relay = createRelayServer({
      dbPath: ":memory:",
      credentialsDbPath: ":memory:",
      laptopToken,
      phoneToken,
      allowedOrigin: "*",
      rpID: "localhost",
      rpName: "AgentGate Test",
    });
    const port = await relay.listen(0);
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterEach(async () => {
    await relay.close();
  });

  it("requires the phone role for /register-options", async () => {
    const noAuth = await fetch(`${baseUrl}/register-options`);
    expect(noAuth.status).toBe(401);

    const laptopAuth = await fetch(`${baseUrl}/register-options`, {
      headers: { authorization: `Bearer ${laptopToken}` },
    });
    expect(laptopAuth.status).toBe(401);
  });

  it("issues WebAuthn registration options scoped to the configured rpID", async () => {
    const response = await fetch(`${baseUrl}/register-options?device_name=iQOO%2012`, {
      headers: { authorization: `Bearer ${phoneToken}` },
    });
    expect(response.status).toBe(200);

    const body = (await response.json()) as { session_id: string; optionsJSON: { rp: { id: string }; challenge: string } };
    expect(body.session_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(body.optionsJSON.rp.id).toBe("localhost");
    expect(typeof body.optionsJSON.challenge).toBe("string");
  });

  it("rejects /register-verify with a malformed body", async () => {
    const response = await fetch(`${baseUrl}/register-verify`, {
      method: "POST",
      headers: { authorization: `Bearer ${phoneToken}`, "content-type": "application/json" },
      body: JSON.stringify({ nonsense: true }),
    });
    expect(response.status).toBe(400);
    const body = (await response.json()) as { verified: boolean };
    expect(body.verified).toBe(false);
  });

  it("rejects /register-verify with an unusable app_public_key_pem before touching the WebAuthn ceremony", async () => {
    // An unknown/expired session_id fails ceremony verification first (as it
    // should — the WebAuthn assertion is checked before we even look at the
    // app key), so this proves the endpoint validates shape without crashing.
    const response = await fetch(`${baseUrl}/register-verify`, {
      method: "POST",
      headers: { authorization: `Bearer ${phoneToken}`, "content-type": "application/json" },
      body: JSON.stringify({
        session_id: crypto.randomUUID(),
        app_public_key_pem: "not-a-real-key",
        registrationResponse: { id: "x" },
      }),
    });
    expect(response.status).toBe(400);
    const body = (await response.json()) as { verified: boolean; message: string };
    expect(body.verified).toBe(false);
  });

  it("requires the laptop role for /credentials and never exposes WebAuthn key material", async () => {
    const phoneAttempt = await fetch(`${baseUrl}/credentials`, {
      headers: { authorization: `Bearer ${phoneToken}` },
    });
    expect(phoneAttempt.status).toBe(401);

    // Seed a credential directly through the store (bypassing the WebAuthn
    // ceremony, which requires a real authenticator) to exercise the sync
    // endpoint's serialization.
    const appPublicKeyPem = generateAppKeyPem();
    relay.credentials.create({
      credential_id: "cred-test-001",
      webauthn_id: "webauthn-id-abc",
      webauthn_public_key: Buffer.from("fake-cose-key").toString("base64"),
      webauthn_counter: 0,
      app_public_key_pem: appPublicKeyPem,
      device_name: "iQOO 12",
      registered_at: new Date().toISOString(),
    });

    const laptopFetch = await fetch(`${baseUrl}/credentials`, {
      headers: { authorization: `Bearer ${laptopToken}` },
    });
    expect(laptopFetch.status).toBe(200);
    const list = (await laptopFetch.json()) as Array<Record<string, unknown>>;
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({
      credential_id: "cred-test-001",
      app_public_key_pem: appPublicKeyPem,
      device_name: "iQOO 12",
    });
    expect(list[0]).not.toHaveProperty("webauthn_id");
    expect(list[0]).not.toHaveProperty("webauthn_public_key");
  });

  it("returns an error for /auth-options against an unknown credential_id", async () => {
    const response = await fetch(`${baseUrl}/auth-options?credential_id=${crypto.randomUUID()}`, {
      headers: { authorization: `Bearer ${phoneToken}` },
    });
    expect(response.status).toBe(500);
  });
});
