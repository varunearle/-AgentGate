/**
 * webauthnFlow.js - Combines the WebAuthn ceremony (device + user verification)
 * with the on-device app signing key (authKey.js) into the two flows the UI
 * actually needs: pairing this phone, and signing one approve/deny decision.
 */

import { startRegistration, startAuthentication } from "@simplewebauthn/browser"
import {
  getOrCreateAppKeyPair,
  exportPublicKeyPem,
  signStatement,
  setStoredCredentialId,
  getStoredCredentialId,
  setStoredDeviceName,
} from "./authKey.js"
import { createAuthorizationStatement } from "./canonicalStatement.js"
import {
  fetchRegistrationOptions,
  verifyRegistration,
  fetchAuthenticationOptions,
  verifyAuthentication,
} from "./relayApi.js"

// Browsers already time out an unanswered WebAuthn ceremony (~60s), but this
// belt-and-braces timeout guarantees the UI never sits on "REGISTERING..."
// or "VERIFYING..." indefinitely even if some step upstream (network,
// IndexedDB, an unusual platform authenticator) never settles at all.
const FLOW_TIMEOUT_MS = 75_000

function withTimeout(promise, message) {
  let timer
  const timeout = new Promise((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(message)), FLOW_TIMEOUT_MS)
  })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}

/**
 * Pair this phone: run the WebAuthn registration ceremony, generate the
 * on-device app signing keypair, and register both with the relay.
 * Returns the minted credential_id on success.
 */
export async function registerDevice(deviceName) {
  return withTimeout(registerDeviceInner(deviceName), "Device registration timed out - please try again.")
}

async function registerDeviceInner(deviceName) {
  const { session_id, optionsJSON } = await fetchRegistrationOptions(deviceName)
  const registrationResponse = await startRegistration({ optionsJSON })

  const appKeyPair = await getOrCreateAppKeyPair()
  const app_public_key_pem = await exportPublicKeyPem(appKeyPair.publicKey)

  const result = await verifyRegistration({
    session_id,
    registrationResponse,
    app_public_key_pem,
    device_name: deviceName,
  })

  if (!result?.verified || !result?.credential_id) {
    throw new Error(result?.message || "Registration verification failed")
  }

  setStoredCredentialId(result.credential_id)
  if (deviceName) setStoredDeviceName(deviceName)

  return result.credential_id
}

/**
 * Run a standalone WebAuthn "unlock" ceremony against the already-paired
 * credential, without signing any specific action. Used by the "Test
 * Authorization" button as a pairing sanity check.
 */
export async function testAuthorization() {
  return withTimeout(testAuthorizationInner(), "Authorization timed out - please try again.")
}

async function testAuthorizationInner() {
  const credentialId = getStoredCredentialId()
  if (!credentialId) {
    throw new Error("No paired device on this phone yet - register first.")
  }

  const { session_id, optionsJSON } = await fetchAuthenticationOptions(credentialId)
  const authenticationResponse = await startAuthentication({ optionsJSON })
  const result = await verifyAuthentication({ session_id, authenticationResponse })

  if (!result?.verified) {
    throw new Error(result?.message || "Authorization verification failed")
  }

  return result.credential_id
}

/**
 * The real per-action flow: unlock with a live WebAuthn ceremony (proves
 * device + biometric/PIN presence right now), then sign the exact
 * authorization statement for this decision with the on-device app key.
 *
 * Returns an AuthorizationToken ready to POST to /actions/:id/respond.
 */
export async function signApprovalDecision(action, decision) {
  return withTimeout(
    signApprovalDecisionInner(action, decision),
    "Approval timed out - please try again."
  )
}

async function signApprovalDecisionInner(action, decision) {
  const credentialId = getStoredCredentialId()
  if (!credentialId) {
    throw new Error("No paired device on this phone yet - register first.")
  }

  // 1. WebAuthn unlock - proves this is the paired device, verified live.
  const { session_id, optionsJSON } = await fetchAuthenticationOptions(credentialId)
  const authenticationResponse = await startAuthentication({ optionsJSON })
  const unlockResult = await verifyAuthentication({ session_id, authenticationResponse })
  if (!unlockResult?.verified) {
    throw new Error(unlockResult?.message || "WebAuthn user verification failed")
  }

  // 2. Sign the exact action-bound statement with the app key. signed_at is
  // fixed here, once, and becomes part of what is signed - the Execution
  // Gate uses it for both replay-independent expiry and (together with
  // action_id/decision/action_hash) the exact bytes it re-verifies.
  const appKeyPair = await getOrCreateAppKeyPair()
  const signed_at = new Date().toISOString()
  const statement = createAuthorizationStatement(action.action_id, decision, action.action_hash, signed_at)
  const signature = await signStatement(appKeyPair.privateKey, statement)

  return {
    action_id: action.action_id,
    action_hash: action.action_hash,
    decision,
    credential_id: credentialId,
    signature,
    signed_at,
  }
}
