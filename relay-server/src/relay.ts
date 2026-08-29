import crypto from "node:crypto";
import http from "node:http";
import express, { type NextFunction, type Request, type Response } from "express";
import cors from "cors";
import { Server as SocketIoServer, type Socket } from "socket.io";
import { z } from "zod";
import { ActionStore } from "./actionStore.js";
import { CredentialStore, type StoredCredential } from "./credentialStore.js";
import { WebAuthnCeremonies } from "./webauthn.js";
import {
  AuthorizationTokenSchema,
  ProposedActionSchema,
  type RelayAction,
} from "./types.js";

type Role = "laptop" | "phone";

export interface RelayConfig {
  readonly dbPath: string;
  readonly credentialsDbPath: string;
  readonly laptopToken: string;
  readonly phoneToken: string;
  readonly allowedOrigin: string;
  /** WebAuthn Relying Party ID — the domain the phone PWA is served from. */
  readonly rpID: string;
  /** WebAuthn Relying Party display name shown by the platform authenticator. */
  readonly rpName: string;
}

export interface RelayServer {
  readonly app: express.Express;
  readonly httpServer: http.Server;
  readonly io: SocketIoServer;
  readonly store: ActionStore;
  readonly credentials: CredentialStore;
  listen(port: number): Promise<number>;
  close(): Promise<void>;
}

function tokenMatches(candidate: string | undefined, expected: string): boolean {
  if (!candidate || candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(expected));
}

function bearerToken(request: Request): string | undefined {
  const header = request.get("authorization");
  return header?.startsWith("Bearer ") ? header.slice(7) : undefined;
}

function roleForToken(token: string | undefined, config: RelayConfig): Role | undefined {
  if (tokenMatches(token, config.laptopToken)) return "laptop";
  if (tokenMatches(token, config.phoneToken)) return "phone";
  return undefined;
}

function serializeAction(record: RelayAction): RelayAction {
  return record;
}

/** Public, non-secret view of a stored credential — shape the Execution Gate syncs. */
function serializeCredential(record: StoredCredential) {
  return {
    credential_id: record.credential_id,
    app_public_key_pem: record.app_public_key_pem,
    device_name: record.device_name,
    registered_at: record.registered_at,
  };
}

const RegisterVerifyBodySchema = z.object({
  session_id: z.string().uuid(),
  device_name: z.string().min(1).max(128).optional(),
  // App-level ECDSA P-256 SPKI PEM public key generated on-device — this is
  // the key the Execution Gate independently verifies AuthorizationToken
  // signatures against. Never a private key.
  app_public_key_pem: z.string().min(1).max(4_096),
  // RegistrationResponseJSON from @simplewebauthn/browser's startRegistration().
  registrationResponse: z.record(z.string(), z.unknown()),
});

const AuthOptionsQuerySchema = z.object({
  credential_id: z.string().uuid(),
});

const AuthVerifyBodySchema = z.object({
  session_id: z.string().uuid(),
  // AuthenticationResponseJSON from @simplewebauthn/browser's startAuthentication().
  authenticationResponse: z.record(z.string(), z.unknown()),
});

export function createRelayServer(config: RelayConfig): RelayServer {
  if (!config.laptopToken || !config.phoneToken || config.laptopToken === config.phoneToken) {
    throw new Error("Relay requires distinct non-empty laptop and phone tokens");
  }

  const store = new ActionStore(config.dbPath);
  const credentials = new CredentialStore(config.credentialsDbPath);
  const ceremonies = new WebAuthnCeremonies(
    { rpID: config.rpID, rpName: config.rpName, origin: config.allowedOrigin },
    credentials
  );
  const app = express();
  const httpServer = http.createServer(app);
  const io = new SocketIoServer(httpServer, {
    cors: { origin: config.allowedOrigin, methods: ["GET", "POST"] },
  });

  app.disable("x-powered-by");
  // Without this, every fetch() call the browser makes to the REST endpoints
  // below (register-options, actions, etc.) is silently blocked by the
  // browser's CORS check before it even reaches Express — the earlier
  // Socket.IO-only CORS config had no effect on these plain HTTP routes.
  app.use(
    cors({
      origin: config.allowedOrigin,
      methods: ["GET", "POST"],
      allowedHeaders: ["Content-Type", "Authorization"],
    })
  );
  app.use(express.json({ limit: "32kb", strict: true }));

  const requireRole = (...roles: Role[]) =>
    (request: Request, response: Response, next: NextFunction): void => {
      const role = roleForToken(bearerToken(request), config);
      if (!role || !roles.includes(role)) {
        response.status(401).json({ error: "Unauthorized" });
        return;
      }
      response.locals.role = role;
      next();
    };

  app.get("/health", (_request, response) => {
    response.status(200).json({ ok: true });
  });

  // -------------------------------------------------------------------------
  // WebAuthn pairing ("register") and unlock ("auth")
  // -------------------------------------------------------------------------
  //
  // Requiring the phone bearer token on these endpoints (not just an open
  // ceremony) means possession of the shared phone token — configured
  // out-of-band into the PWA build, per relay-server/.env.example — is the
  // "invite" that lets a device attempt pairing at all. WebAuthn itself then
  // proves possession of the physical device plus a live biometric/PIN check.

  app.get("/register-options", requireRole("phone"), async (request, response, next) => {
    try {
      const deviceName = typeof request.query.device_name === "string" ? request.query.device_name : "";
      const { session_id, optionsJSON } = await ceremonies.createRegistrationOptions(deviceName);
      response.status(200).json({ session_id, optionsJSON });
    } catch (error) {
      next(error);
    }
  });

  app.post("/register-verify", requireRole("phone"), async (request, response) => {
    const parsed = RegisterVerifyBodySchema.safeParse(request.body);
    if (!parsed.success) {
      response.status(400).json({ verified: false, message: "Invalid registration payload" });
      return;
    }

    try {
      const { session_id, registrationResponse, app_public_key_pem, device_name } = parsed.data;
      const verified = await ceremonies.verifyRegistration(
        session_id,
        registrationResponse as never
      );

      // Reject an app key that isn't a usable ECDSA/Ed25519 public key PEM
      // before persisting it — the Execution Gate would otherwise silently
      // fail closed (BLOCKED) on every future decision from this device.
      try {
        crypto.createPublicKey(app_public_key_pem);
      } catch {
        response.status(400).json({ verified: false, message: "app_public_key_pem is not a valid public key" });
        return;
      }

      const credential_id = crypto.randomUUID();
      const registered_at = new Date().toISOString();
      credentials.create({
        credential_id,
        webauthn_id: verified.webauthn_id,
        webauthn_public_key: verified.webauthn_public_key.toString("base64"),
        webauthn_counter: verified.counter,
        app_public_key_pem,
        device_name: device_name ?? null,
        registered_at,
      });

      io.to("role:laptop").emit("credential:registered", {
        credential_id,
        app_public_key_pem,
        device_name: device_name ?? null,
        registered_at,
      });

      response.status(201).json({ verified: true, credential_id });
    } catch (error) {
      response.status(400).json({
        verified: false,
        message: error instanceof Error ? error.message : "Registration verification failed",
      });
    }
  });

  app.get("/auth-options", requireRole("phone"), async (request, response, next) => {
    const parsed = AuthOptionsQuerySchema.safeParse(request.query);
    if (!parsed.success) {
      response.status(400).json({ message: "credential_id query parameter is required" });
      return;
    }
    try {
      const { session_id, optionsJSON } = await ceremonies.createAuthenticationOptions(parsed.data.credential_id);
      response.status(200).json({ session_id, optionsJSON });
    } catch (error) {
      next(error);
    }
  });

  app.post("/auth-verify", requireRole("phone"), async (request, response) => {
    const parsed = AuthVerifyBodySchema.safeParse(request.body);
    if (!parsed.success) {
      response.status(400).json({ verified: false, message: "Invalid authentication payload" });
      return;
    }
    try {
      const { session_id, authenticationResponse } = parsed.data;
      const result = await ceremonies.verifyAuthentication(session_id, authenticationResponse as never);
      response.status(200).json({ verified: true, credential_id: result.credential_id });
    } catch (error) {
      response.status(400).json({
        verified: false,
        message: error instanceof Error ? error.message : "Authentication verification failed",
      });
    }
  });

  // Laptop-only: the Execution Gate syncs paired devices' app signing keys
  // from here into its local credentialRegistry (see mcp-interceptor's
  // relayClient.ts syncCredentials()). Never exposes WebAuthn key material.
  app.get("/credentials", requireRole("laptop"), (_request, response) => {
    response.status(200).json(credentials.listAll().map(serializeCredential));
  });

  app.post("/actions", requireRole("laptop"), (request, response, next) => {
    try {
      const action = ProposedActionSchema.parse(request.body);
      const record = store.create(action);
      io.to("role:phone").emit("action:new", serializeAction(record));
      response.status(201).json(serializeAction(record));
    } catch (error) {
      next(error);
    }
  });

  // Phone-only REST snapshot used as a fallback when Socket.IO is unavailable.
  app.get("/actions", requireRole("phone"), (request, response) => {
    if (request.query.status && request.query.status !== "PENDING") {
      response.status(400).json({ error: "Only status=PENDING is supported" });
      return;
    }
    response.status(200).json({ actions: store.listPending().map(serializeAction) });
  });

  app.get("/actions/:id", requireRole("laptop", "phone"), (request, response) => {
    const actionId = request.params.id;
    if (typeof actionId !== "string") {
      response.status(400).json({ error: "Invalid action id" });
      return;
    }
    const action = store.get(actionId);
    if (!action) {
      response.status(404).json({ error: "Action not found" });
      return;
    }
    response.status(200).json(serializeAction(action));
  });

  app.post("/actions/:id/respond", requireRole("phone"), (request, response, next) => {
    try {
      const actionId = request.params.id;
      if (typeof actionId !== "string") {
        response.status(400).json({ error: "Invalid action id" });
        return;
      }
      const authorization = AuthorizationTokenSchema.parse(request.body);
      if (authorization.action_id !== actionId) {
        response.status(400).json({ error: "Authorization action_id does not match URL" });
        return;
      }

      const current = store.get(actionId);
      if (!current) {
        response.status(404).json({ error: "Action not found" });
        return;
      }
      if (authorization.action_hash !== current.action.action_hash) {
        response.status(400).json({ error: "Authorization action_hash does not match action" });
        return;
      }

      const resolved = store.resolve(actionId, authorization);
      io.to("role:laptop").emit("action:resolved", serializeAction(resolved));
      response.status(200).json(serializeAction(resolved));
    } catch (error) {
      next(error);
    }
  });

  app.use((error: unknown, _request: Request, response: Response, _next: NextFunction) => {
    if (error instanceof z.ZodError) {
      response.status(400).json({ error: "Invalid request payload" });
      return;
    }
    if (error instanceof Error && /Action (already exists|is already resolved)/.test(error.message)) {
      response.status(409).json({ error: error.message });
      return;
    }
    response.status(500).json({ error: "Internal relay error" });
  });

  io.use((socket, next) => {
    const token = typeof socket.handshake.auth.token === "string" ? socket.handshake.auth.token : undefined;
    const role = roleForToken(token, config);
    if (!role) return next(new Error("Unauthorized"));
    socket.data.role = role;
    next();
  });

  io.on("connection", (socket: Socket) => {
    const role = socket.data.role as Role;
    socket.join(`role:${role}`);
    if (role === "phone") {
      socket.emit("actions:pending", store.listPending().map(serializeAction));
    }
  });

  return {
    app,
    httpServer,
    io,
    store,
    credentials,
    listen: (port) =>
      new Promise((resolve, reject) => {
        httpServer.once("error", reject);
        httpServer.listen(port, "127.0.0.1", () => {
          httpServer.off("error", reject);
          const address = httpServer.address();
          if (!address || typeof address === "string") {
            reject(new Error("Relay did not bind a TCP port"));
            return;
          }
          resolve(address.port);
        });
      }),
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        io.close((error) => (error ? reject(error) : resolve()));
      });
      store.close();
      credentials.close();
    },
  };
}

function loadRuntimeConfig(): RelayConfig {
  const laptopToken = process.env.RELAY_LAPTOP_TOKEN;
  const phoneToken = process.env.RELAY_PHONE_TOKEN;
  const dbPath = process.env.RELAY_DB_PATH;
  const credentialsDbPath = process.env.RELAY_CREDENTIALS_DB_PATH;
  const allowedOrigin = process.env.RELAY_ALLOWED_ORIGIN;
  const rpID = process.env.RELAY_RP_ID;
  const rpName = process.env.RELAY_RP_NAME ?? "AgentGate";
  if (!laptopToken || !phoneToken || !dbPath || !credentialsDbPath || !allowedOrigin || !rpID) {
    throw new Error(
      "RELAY_LAPTOP_TOKEN, RELAY_PHONE_TOKEN, RELAY_DB_PATH, RELAY_CREDENTIALS_DB_PATH, RELAY_ALLOWED_ORIGIN, and RELAY_RP_ID are required"
    );
  }
  return { laptopToken, phoneToken, dbPath, credentialsDbPath, allowedOrigin, rpID, rpName };
}

if (process.argv[1]?.endsWith("relay.js")) {
  const config = loadRuntimeConfig();
  const port = Number.parseInt(process.env.PORT ?? "3001", 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("PORT must be an integer between 1 and 65535");
  }
  const relay = createRelayServer(config);
  relay.listen(port).then((boundPort) => {
    console.error(`[relay] listening on ${boundPort}`);
  });
}
