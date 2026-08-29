/**
 * relayClient.ts — Interface boundary for the relay-server connection
 *
 * This module connects to the relay server to forward pending actions,
 * listens for resolution events (approved/denied) from the phone, and
 * syncs paired phones' application signing keys into the local
 * credentialRegistry so the Execution Gate can independently verify
 * their authorization signatures.
 */

import { io, type Socket } from "socket.io-client";
import { getAction } from "./pendingStore.js";
import { registerCredential } from "./gate/credentialRegistry.js";
import { verifyAndExecute } from "./gate/executionGate.js";
import { getExecutorFor } from "./executor.js";
import type { AuthorizationToken, ProposedAction } from "./types.js";

let socket: Socket | null = null;
let relayUrl: string | null = null;
let relayToken: string | null = null;

/**
 * Shape returned by GET /credentials on the relay server — see
 * relay-server/src/relay.ts serializeCredential(). Never includes WebAuthn
 * key material, only the application signing public key.
 */
interface SyncedCredential {
  readonly credential_id: string;
  readonly app_public_key_pem: string;
  readonly device_name: string | null;
  readonly registered_at: string;
}

/**
 * Handles a decision arriving from the phone via the relay.
 *
 * SECURITY: does NOT trust relayAction.status — that is only what the relay
 * *stored*, and the relay is not a trust boundary. Independently re-verifies
 * through the Execution Gate: it recomputes the action hash, re-verifies the
 * signature against the registered credential, checks replay/expiry, and
 * only then executes (for action types with a wired executor — see
 * executor.ts). Exported directly so it can be exercised without a live
 * Socket.IO connection.
 */
export async function handleActionResolved(relayAction: {
  action?: ProposedAction;
  authorization?: AuthorizationToken;
}): Promise<void> {
  try {
    const actionId = relayAction?.action?.action_id;
    if (!actionId) {
      console.error("[relayClient] received action:resolved event with no action_id — ignoring");
      return;
    }

    const pending = getAction(actionId);
    if (!pending) {
      console.error(`[relayClient] received resolution for unknown/untracked action ${actionId} — ignoring`);
      return;
    }

    const executor = getExecutorFor(pending.action);
    const result = await verifyAndExecute(pending.action, relayAction.authorization, executor);

    console.error(
      `[relayClient] Execution Gate decision for ${actionId}: status=${result.status} allowed=${result.allowed} executed=${result.executed} (${result.reason})`
    );
  } catch (err) {
    console.error("[relayClient] error processing action:resolved event:", err);
  }
}

/**
 * Initialize the connection to the relay server.
 * This sets up the Socket.IO client to listen for action resolution events
 * and paired-device registration events, and performs an initial credential
 * sync so the Execution Gate has every already-paired phone's key on startup.
 */
export function initRelayClient(): void {
  relayUrl = process.env.RELAY_SERVER_URL || "http://127.0.0.1:3001";
  relayToken = process.env.RELAY_LAPTOP_TOKEN || "";

  if (!relayToken) {
    console.error("[relayClient] WARNING: RELAY_LAPTOP_TOKEN is not set. Relay connection will fail.");
  }

  socket = io(relayUrl, {
    auth: { token: relayToken },
    transports: ["websocket", "polling"],
  });

  socket.on("connect", () => {
    console.error(`[relayClient] connected to relay at ${relayUrl}`);
    syncCredentials().catch((err) => {
      console.error("[relayClient] initial credential sync failed:", err);
    });
  });

  socket.on("connect_error", (err) => {
    console.error("[relayClient] connection error:", err.message);
  });

  socket.on("action:resolved", handleActionResolved);

  // A phone just paired — register its app signing key immediately rather
  // than waiting for the next poll, so it can be used for approvals right away.
  socket.on("credential:registered", (record: SyncedCredential) => {
    try {
      applyCredential(record);
      console.error(
        `[relayClient] registered new credential ${record.credential_id} (${record.device_name ?? "unnamed device"})`
      );
    } catch (err) {
      console.error("[relayClient] failed to register synced credential:", err);
    }
  });
}

function applyCredential(record: SyncedCredential): void {
  registerCredential(record.credential_id, record.app_public_key_pem, record.device_name ?? undefined);
}

/**
 * Fetch every paired device's application signing key from the relay and
 * register it locally. Safe to call repeatedly — registerCredential()
 * overwrites by credential_id, so re-syncing is idempotent.
 *
 * Called automatically on connect. Callers may also invoke this on a timer
 * or in response to an operator action for defense-in-depth against a
 * missed socket event.
 */
export async function syncCredentials(): Promise<number> {
  if (!relayUrl || !relayToken) {
    console.error("[relayClient] STUB: cannot sync credentials (client not initialized)");
    return 0;
  }

  const response = await fetch(`${relayUrl}/credentials`, {
    headers: { Authorization: `Bearer ${relayToken}` },
  });

  if (!response.ok) {
    throw new Error(`Relay rejected credential sync with status ${response.status}`);
  }

  const records = (await response.json()) as SyncedCredential[];
  for (const record of records) {
    applyCredential(record);
  }
  console.error(`[relayClient] synced ${records.length} paired credential(s) from relay`);
  return records.length;
}

/**
 * Notify the relay server that a new action is pending approval.
 * Posts the action to the relay's /actions endpoint.
 */
export async function notifyRelay(action: ProposedAction): Promise<void> {
  // If not initialized, fallback to stub behavior
  if (!relayUrl || !relayToken) {
    console.error(
      `[relayClient] STUB: would forward action ${action.action_id} to relay-server (client not initialized)`
    );
    return;
  }

  try {
    const response = await fetch(`${relayUrl}/actions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${relayToken}`,
      },
      body: JSON.stringify(action),
    });

    if (!response.ok) {
      const text = await response.text();
      console.error(
        `[relayClient] failed to forward ${action.action_id} to relay: ${response.status} ${text}`
      );
      throw new Error(`Relay rejected with status ${response.status}`);
    }

    console.error(`[relayClient] successfully forwarded action ${action.action_id} to relay`);
  } catch (err) {
    console.error(`[relayClient] failed to reach relay for action ${action.action_id}:`, err);
    throw err;
  }
}
