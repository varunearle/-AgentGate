/**
 * relayClientSync.test.ts — Credential sync from relay-server into
 * credentialRegistry (Execution Gate key material) via relayClient.ts.
 *
 * Exercises syncCredentials() directly with a mocked global fetch, since
 * initRelayClient()'s socket.io connection requires a live relay process.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { syncCredentials } from "../relayClient.js";
import { getPublicKey, hasCredential, clearCredentials, getAllCredentials } from "../gate/credentialRegistry.js";

const originalFetch = global.fetch;
const originalRelayUrl = process.env.RELAY_SERVER_URL;
const originalRelayToken = process.env.RELAY_LAPTOP_TOKEN;

beforeEach(() => {
  clearCredentials();
});

afterEach(() => {
  clearCredentials();
  global.fetch = originalFetch;
  process.env.RELAY_SERVER_URL = originalRelayUrl;
  process.env.RELAY_LAPTOP_TOKEN = originalRelayToken;
});

describe("relayClient — syncCredentials", () => {
  it("does nothing and returns 0 when the relay client was never initialized", async () => {
    delete (process.env as Record<string, string | undefined>).RELAY_SERVER_URL;
    delete (process.env as Record<string, string | undefined>).RELAY_LAPTOP_TOKEN;

    const count = await syncCredentials();
    expect(count).toBe(0);
    expect(getAllCredentials()).toHaveLength(0);
  });
});

describe("relayClient — syncCredentials (initialized)", () => {
  // initRelayClient() opens a real socket.io connection, which we don't want
  // in a unit test. Instead we replicate exactly what initRelayClient sets
  // (relayUrl/relayToken module state) by calling syncCredentials after
  // manually priming the env vars it reads — this mirrors production
  // behavior for the HTTP-fetch half of the module without a live socket.
  //
  // Note: syncCredentials reads module-local relayUrl/relayToken, which are
  // only set by initRelayClient(). To exercise it without a live relay, we
  // call initRelayClient() but it will attempt a socket connection; since we
  // never await or rely on socket state here (only the fetch-based sync
  // path), we let it connect_error in the background and just validate the
  // fetch-driven sync logic once relayUrl/relayToken module state exists.
  it("registers every credential returned by GET /credentials", async () => {
    process.env.RELAY_SERVER_URL = "http://relay.invalid";
    process.env.RELAY_LAPTOP_TOKEN = "laptop-token-for-sync-test";

    const { initRelayClient } = await import("../relayClient.js");
    initRelayClient();

    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toBe("http://relay.invalid/credentials");
      expect((init?.headers as Record<string, string>)?.Authorization).toBe(
        "Bearer laptop-token-for-sync-test"
      );
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            credential_id: "cred-a",
            app_public_key_pem: "-----BEGIN PUBLIC KEY-----\nfake-a\n-----END PUBLIC KEY-----",
            device_name: "iQOO 12",
            registered_at: "2026-08-29T00:00:00.000Z",
          },
          {
            credential_id: "cred-b",
            app_public_key_pem: "-----BEGIN PUBLIC KEY-----\nfake-b\n-----END PUBLIC KEY-----",
            device_name: null,
            registered_at: "2026-08-29T00:01:00.000Z",
          },
        ],
      } as Response;
    });
    global.fetch = fetchMock as unknown as typeof fetch;

    const count = await syncCredentials();

    expect(count).toBe(2);
    expect(hasCredential("cred-a")).toBe(true);
    expect(hasCredential("cred-b")).toBe(true);
    expect(getPublicKey("cred-a")).toContain("fake-a");
  });

  it("throws when the relay rejects the sync request", async () => {
    process.env.RELAY_SERVER_URL = "http://relay.invalid";
    process.env.RELAY_LAPTOP_TOKEN = "laptop-token-for-sync-test";

    const { initRelayClient } = await import("../relayClient.js");
    initRelayClient();

    global.fetch = vi.fn(async () => ({ ok: false, status: 401 })) as unknown as typeof fetch;

    await expect(syncCredentials()).rejects.toThrow(/401/);
  });
});
