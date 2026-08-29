/**
 * relayApi.js - REST + Socket.IO client for the phone's relay-server connection
 *
 * Configuration comes from Vite build-time env vars (see phone-pwa/.env.example):
 *   VITE_RELAY_URL          - base URL of the relay-server
 *   VITE_RELAY_PHONE_TOKEN  - the shared "phone" bearer token
 *
 * The phone token is a build-time secret baked into this PWA bundle. That is
 * an accepted tradeoff for this hackathon build (see relay-server/README and
 * .env.example): it is the "invite" that lets a device attempt WebAuthn
 * pairing at all, not a substitute for the actual per-action WebAuthn +
 * app-key authorization, which is what the Execution Gate independently
 * verifies.
 */

import { io } from "socket.io-client"

export const RELAY_URL = import.meta.env.VITE_RELAY_URL || "http://127.0.0.1:3001"
const PHONE_TOKEN = import.meta.env.VITE_RELAY_PHONE_TOKEN || ""

function authHeaders(extra = {}) {
  return {
    Authorization: `Bearer ${PHONE_TOKEN}`,
    ...extra,
  }
}

async function requestJson(path, options = {}) {
  const { headers: extraHeaders, ...restOptions } = options
  const response = await fetch(`${RELAY_URL}${path}`, {
    ...restOptions,
    headers: {
      Accept: "application/json",
      ...authHeaders(extraHeaders || {}),
    },
  })

  const payload = await response.json().catch(() => ({}))

  if (!response.ok) {
    throw new Error(payload?.message || payload?.error || `Request failed (${response.status})`)
  }

  return payload
}

export function isRelayConfigured() {
  return Boolean(PHONE_TOKEN)
}

// ---------------------------------------------------------------------------
// WebAuthn pairing / unlock ceremonies
// ---------------------------------------------------------------------------

export function fetchRegistrationOptions(deviceName) {
  const query = deviceName ? `?device_name=${encodeURIComponent(deviceName)}` : ""
  return requestJson(`/register-options${query}`)
}

export function verifyRegistration({ session_id, registrationResponse, app_public_key_pem, device_name }) {
  return requestJson("/register-verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id, registrationResponse, app_public_key_pem, device_name }),
  })
}

export function fetchAuthenticationOptions(credentialId) {
  return requestJson(`/auth-options?credential_id=${encodeURIComponent(credentialId)}`)
}

export function verifyAuthentication({ session_id, authenticationResponse }) {
  return requestJson("/auth-verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ session_id, authenticationResponse }),
  })
}

// ---------------------------------------------------------------------------
// Pending actions
// ---------------------------------------------------------------------------

export function fetchAction(actionId) {
  return requestJson(`/actions/${actionId}`)
}

/** Fetch the current pending-action snapshot for REST polling fallback. */
export function fetchPendingActions() {
  return requestJson('/actions?status=PENDING').then((payload) => payload.actions || [])
}

/** Submit a signed AuthorizationToken for a pending action. */
export function respondToAction(actionId, authorizationToken) {
  return requestJson(`/actions/${actionId}/respond`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(authorizationToken),
  })
}

// ---------------------------------------------------------------------------
// Realtime connection
// ---------------------------------------------------------------------------

let socket = null

/**
 * Connect (or return the existing connection) as the "phone" role.
 * Emits standard socket.io-client events plus the relay's own:
 *   "actions:pending" - snapshot sent once on connect
 *   "action:new"      - a newly proposed action to show for approval
 */
export function connectRelaySocket() {
  if (socket) return socket
  socket = io(RELAY_URL, {
    auth: { token: PHONE_TOKEN },
    transports: ["websocket", "polling"],
  })
  return socket
}

export function disconnectRelaySocket() {
  if (socket) {
    socket.close()
    socket = null
  }
}
