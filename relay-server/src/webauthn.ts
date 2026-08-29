/**
 * webauthn.ts — WebAuthn ceremony support for phone pairing and unlock
 *
 * This is the real device-possession + user-verification (biometric/PIN)
 * ceremony described in the README's Security Model. It is deliberately
 * scoped to two moments:
 *
 *   1. Registration ("pairing") — done once per phone. Produces a WebAuthn
 *      credential AND accepts a separately-generated application signing
 *      public key (see credentialStore.ts) from the same device.
 *
 *   2. Authentication ("unlock") — run immediately before the phone signs
 *      an approve/deny decision with its application key. Proves the same
 *      physical device, with a live biometric/PIN check, is present.
 *
 * Challenges are single-use and short-lived, tracked in memory keyed by a
 * random session_id the client must echo back on verification. This never
 * persists across a relay restart, which is acceptable: a ceremony in
 * flight during a restart simply has to be retried.
 */

import crypto from "node:crypto";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import type {
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
  WebAuthnCredential,
} from "@simplewebauthn/server";
import { CredentialStore } from "./credentialStore.js";

const SESSION_TTL_MS = 5 * 60 * 1000; // 5 minutes to complete a ceremony

export interface WebAuthnConfig {
  readonly rpID: string;
  readonly rpName: string;
  readonly origin: string;
}

interface PendingSession {
  readonly challenge: string;
  readonly kind: "registration" | "authentication";
  /** Present for authentication sessions — which credential is being unlocked. */
  readonly credential_id?: string;
  readonly expiresAt: number;
}

export class WebAuthnCeremonies {
  private readonly sessions = new Map<string, PendingSession>();

  constructor(
    private readonly config: WebAuthnConfig,
    private readonly credentials: CredentialStore
  ) {}

  private mintSessionId(): string {
    return crypto.randomUUID();
  }

  private pruneExpired(): void {
    const now = Date.now();
    for (const [id, session] of this.sessions) {
      if (session.expiresAt < now) this.sessions.delete(id);
    }
  }

  private takeSession(session_id: string, kind: PendingSession["kind"]): PendingSession {
    this.pruneExpired();
    const session = this.sessions.get(session_id);
    if (!session) {
      throw new Error("Unknown or expired WebAuthn session — request new options and retry");
    }
    if (session.kind !== kind) {
      throw new Error(`WebAuthn session kind mismatch: expected ${kind}, got ${session.kind}`);
    }
    // Single-use: remove immediately so this exact challenge can never be
    // presented for verification twice.
    this.sessions.delete(session_id);
    return session;
  }

  async createRegistrationOptions(deviceName: string) {
    this.pruneExpired();
    const options = await generateRegistrationOptions({
      rpName: this.config.rpName,
      rpID: this.config.rpID,
      userName: deviceName || "agentgate-phone",
      attestationType: "none",
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
        authenticatorAttachment: "platform",
      },
    });

    const session_id = this.mintSessionId();
    this.sessions.set(session_id, {
      challenge: options.challenge,
      kind: "registration",
      expiresAt: Date.now() + SESSION_TTL_MS,
    });

    return { session_id, optionsJSON: options };
  }

  async verifyRegistration(
    session_id: string,
    response: RegistrationResponseJSON
  ): Promise<{ webauthn_id: string; webauthn_public_key: Buffer; counter: number }> {
    const session = this.takeSession(session_id, "registration");

    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: session.challenge,
      expectedOrigin: this.config.origin,
      expectedRPID: this.config.rpID,
      requireUserVerification: true,
    });

    if (!verification.verified || !verification.registrationInfo) {
      throw new Error("WebAuthn registration could not be verified");
    }

    const { credential } = verification.registrationInfo;
    return {
      webauthn_id: credential.id,
      webauthn_public_key: Buffer.from(credential.publicKey),
      counter: credential.counter,
    };
  }

  async createAuthenticationOptions(credential_id: string) {
    this.pruneExpired();
    const stored = this.credentials.getByCredentialId(credential_id);
    if (!stored) {
      throw new Error(`Unknown credential_id: ${credential_id}`);
    }

    const options = await generateAuthenticationOptions({
      rpID: this.config.rpID,
      userVerification: "required",
      allowCredentials: [{ id: stored.webauthn_id }],
    });

    const session_id = this.mintSessionId();
    this.sessions.set(session_id, {
      challenge: options.challenge,
      kind: "authentication",
      credential_id,
      expiresAt: Date.now() + SESSION_TTL_MS,
    });

    return { session_id, optionsJSON: options };
  }

  async verifyAuthentication(
    session_id: string,
    response: AuthenticationResponseJSON
  ): Promise<{ credential_id: string }> {
    const session = this.takeSession(session_id, "authentication");
    if (!session.credential_id) {
      throw new Error("Authentication session missing credential_id");
    }

    const stored = this.credentials.getByCredentialId(session.credential_id);
    if (!stored) {
      throw new Error(`Unknown credential_id: ${session.credential_id}`);
    }

    const webAuthnCredential: WebAuthnCredential = {
      id: stored.webauthn_id,
      publicKey: new Uint8Array(Buffer.from(stored.webauthn_public_key, "base64")),
      counter: stored.webauthn_counter,
    };

    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: session.challenge,
      expectedOrigin: this.config.origin,
      expectedRPID: this.config.rpID,
      credential: webAuthnCredential,
      requireUserVerification: true,
    });

    if (!verification.verified) {
      throw new Error("WebAuthn authentication could not be verified");
    }

    this.credentials.updateCounter(stored.webauthn_id, verification.authenticationInfo.newCounter);

    return { credential_id: session.credential_id };
  }
}
