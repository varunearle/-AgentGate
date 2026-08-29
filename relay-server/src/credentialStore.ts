import { DatabaseSync } from "node:sqlite";

/**
 * A paired device credential.
 *
 * Two keys are stored per pairing, serving two distinct purposes:
 *
 * 1. webauthn_id / webauthn_public_key / webauthn_counter — the actual
 *    WebAuthn credential. Used ONLY to run a real WebAuthn ceremony (device
 *    possession + user verification via biometric/PIN) at registration time
 *    and before every approve/deny decision ("unlock").
 *
 * 2. app_public_key_pem — a separate application-level signing key
 *    (ECDSA P-256), generated on-device and never sent anywhere in private
 *    form. This is the key whose signature the Execution Gate verifies
 *    against AuthorizationToken.signature (see mcp-interceptor's
 *    executionGate.ts). It is bound to the same pairing/credential_id as
 *    the WebAuthn credential, but WebAuthn's own assertion signature format
 *    (over authenticatorData + clientDataHash) is intentionally kept out of
 *    the action-authorization signature path so the already-audited,
 *    independently-tested Execution Gate verification logic does not need
 *    to change to consume raw WebAuthn assertions.
 */
export interface StoredCredential {
  readonly credential_id: string;
  readonly webauthn_id: string;
  readonly webauthn_public_key: string; // base64
  webauthn_counter: number;
  readonly app_public_key_pem: string;
  readonly device_name: string | null;
  readonly registered_at: string;
}

export class CredentialStore {
  private readonly db: DatabaseSync;

  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS credentials (
        credential_id TEXT PRIMARY KEY,
        webauthn_id TEXT NOT NULL UNIQUE,
        webauthn_public_key TEXT NOT NULL,
        webauthn_counter INTEGER NOT NULL DEFAULT 0,
        app_public_key_pem TEXT NOT NULL,
        device_name TEXT,
        registered_at TEXT NOT NULL
      );
    `);
  }

  create(record: StoredCredential): void {
    this.db
      .prepare(
        `INSERT INTO credentials
           (credential_id, webauthn_id, webauthn_public_key, webauthn_counter, app_public_key_pem, device_name, registered_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.credential_id,
        record.webauthn_id,
        record.webauthn_public_key,
        record.webauthn_counter,
        record.app_public_key_pem,
        record.device_name,
        record.registered_at
      );
  }

  getByCredentialId(credential_id: string): StoredCredential | undefined {
    return this.db
      .prepare(`SELECT * FROM credentials WHERE credential_id = ?`)
      .get(credential_id) as StoredCredential | undefined;
  }

  getByWebauthnId(webauthn_id: string): StoredCredential | undefined {
    return this.db
      .prepare(`SELECT * FROM credentials WHERE webauthn_id = ?`)
      .get(webauthn_id) as StoredCredential | undefined;
  }

  updateCounter(webauthn_id: string, counter: number): void {
    this.db
      .prepare(`UPDATE credentials SET webauthn_counter = ? WHERE webauthn_id = ?`)
      .run(counter, webauthn_id);
  }

  listAll(): StoredCredential[] {
    return this.db
      .prepare(`SELECT * FROM credentials ORDER BY registered_at ASC`)
      .all() as unknown as StoredCredential[];
  }

  close(): void {
    this.db.close();
  }
}
