/**
 * authKey.js - The phone's application-level authorization signing key.
 *
 * This is deliberately separate from the WebAuthn credential (see
 * webauthn.js). WebAuthn proves "this device, this person, verified just
 * now" at registration and before every approve/deny decision. This module
 * holds the actual key whose signature the laptop's Execution Gate verifies
 * against AuthorizationToken.signature - an ECDSA P-256 keypair generated
 * once on-device with Web Crypto, private key stored non-extractable in
 * IndexedDB so it can never leave the browser, not even to this app's own
 * JS in a form that could be exfiltrated.
 *
 * Algorithm choice: ECDSA P-256 was chosen over Ed25519 because Web Crypto's
 * SubtleCrypto ECDSA/P-256 support is universal across current mobile
 * browsers (Chrome, Safari), whereas Ed25519 support in SubtleCrypto is
 * still inconsistent. The Execution Gate's verifyTokenSignature() supports
 * both, trying Ed25519 first and falling back to ECDSA/RSA SHA-256 -
 * including the raw IEEE-P1363 signature encoding Web Crypto produces
 * natively (Node's crypto.verify defaults to DER for EC keys otherwise).
 */

const DB_NAME = "agentgate-keys"
const STORE_NAME = "keypairs"
const KEY_RECORD_ID = "app-authorization-key"
const CREDENTIAL_ID_STORAGE_KEY = "agentgate.credential_id"
const DEVICE_NAME_STORAGE_KEY = "agentgate.device_name"

const ECDSA_PARAMS = { name: "ECDSA", namedCurve: "P-256" }
const SIGN_PARAMS = { name: "ECDSA", hash: "SHA-256" }

/** True if this browser/context can actually run the app-key flow at all. */
export function hasRequiredCryptoSupport() {
  return Boolean(window.indexedDB && window.crypto?.subtle)
}

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1)
    request.onupgradeneeded = () => {
      request.result.createObjectStore(STORE_NAME)
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error || new Error("Failed to open IndexedDB"))
    // Without this, a stale connection held open in another tab (e.g. an
    // earlier copy of this page left open) can leave this request neither
    // resolving nor rejecting - the UI would look permanently stuck on
    // "REGISTERING..." with no error. Reject explicitly instead so the
    // caller's catch block can show a real message.
    request.onblocked = () =>
      reject(
        new Error(
          "Another open AgentGate tab is blocking device-key storage - close other AgentGate tabs and retry."
        )
      )
  })
}

async function idbGet(key) {
  const db = await openDb()
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly")
      const req = tx.objectStore(STORE_NAME).get(key)
      req.onsuccess = () => resolve(req.result ?? null)
      req.onerror = () => reject(req.error || new Error("IndexedDB read failed"))
    })
  } finally {
    db.close()
  }
}

async function idbSet(key, value) {
  const db = await openDb()
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite")
      tx.objectStore(STORE_NAME).put(value, key)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error || new Error("IndexedDB write failed"))
    })
  } finally {
    db.close()
  }
}

/**
 * Load the existing on-device keypair, or generate and persist a new one.
 * The private key is generated non-extractable, so even this function can
 * never read out raw private key bytes after creation.
 */
export async function getOrCreateAppKeyPair() {
  const existing = await idbGet(KEY_RECORD_ID)
  if (existing?.privateKey && existing?.publicKey) {
    return existing
  }

  const keyPair = await crypto.subtle.generateKey(ECDSA_PARAMS, false, ["sign", "verify"])
  await idbSet(KEY_RECORD_ID, keyPair)
  return keyPair
}

/** True if an app keypair has already been generated on this device. */
export async function hasAppKeyPair() {
  const existing = await idbGet(KEY_RECORD_ID)
  return Boolean(existing?.privateKey && existing?.publicKey)
}

function toBase64(bytes) {
  let binary = ""
  const view = new Uint8Array(bytes)
  for (let i = 0; i < view.length; i += 1) binary += String.fromCharCode(view[i])
  return btoa(binary)
}

function wrapPem(base64Der, label) {
  const lines = base64Der.match(/.{1,64}/g) ?? []
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`
}

/** Export the public key as an SPKI PEM string - sent to the relay at registration. */
export async function exportPublicKeyPem(publicKey) {
  const spki = await crypto.subtle.exportKey("spki", publicKey)
  return wrapPem(toBase64(spki), "PUBLIC KEY")
}

/**
 * Sign a canonical authorization statement string with the app private key.
 * Web Crypto's ECDSA sign() produces a raw (r || s) "IEEE P1363" signature -
 * the Execution Gate's verifyTokenSignature() knows to try this encoding.
 * Returns base64.
 */
export async function signStatement(privateKey, statement) {
  const data = new TextEncoder().encode(statement)
  const signature = await crypto.subtle.sign(SIGN_PARAMS, privateKey, data)
  return toBase64(signature)
}

// ---------------------------------------------------------------------------
// Pairing identity - non-secret, safe in localStorage
// ---------------------------------------------------------------------------

export function getStoredCredentialId() {
  return localStorage.getItem(CREDENTIAL_ID_STORAGE_KEY)
}

export function setStoredCredentialId(credentialId) {
  localStorage.setItem(CREDENTIAL_ID_STORAGE_KEY, credentialId)
}

export function getStoredDeviceName() {
  return localStorage.getItem(DEVICE_NAME_STORAGE_KEY)
}

export function setStoredDeviceName(deviceName) {
  localStorage.setItem(DEVICE_NAME_STORAGE_KEY, deviceName)
}

export function clearPairing() {
  localStorage.removeItem(CREDENTIAL_ID_STORAGE_KEY)
  localStorage.removeItem(DEVICE_NAME_STORAGE_KEY)
}
