# AgentGate

An independent, phone-based human authorization layer for AI coding agents — the AI can propose an action, but only a signed, action-bound authorization from a separate device can let it execute.

**[Try the browser demo](https://varunearle.github.io/-AgentGate/)**: play both the agent and the phone. It uses the real risk rules, and nothing is ever run.

## Problem

AI coding agents are moving from suggesting code to autonomously executing commands, modifying files, pushing code, accessing databases, and deploying applications. Existing agent workflows often provide confirmation prompts, but these approvals can remain inside the same environment controlled by the agent — making the human approval mechanism a weak trust boundary. Developers face a gap between giving AI the autonomy needed to work efficiently and retaining meaningful human control over high-impact actions.

## Solution

AgentGate introduces an independent, phone-based human authorization layer between an AI agent and protected execution. Risky actions are intercepted before execution, evaluated through a deterministic policy engine, and sent to the user's phone for approval. The execution gate independently verifies that the authorization corresponds to the exact requested action before allowing it to execute — keeping final authority with the human while still letting the AI reason and propose.

## Core Concept

The strongest technical property of AgentGate: the Execution Gate does not simply trust "the phone says approved." Before any action runs, it independently re-verifies:

- the exact action being executed (via a recomputed action hash)
- the authorization signature
- that the authorization has not already been used or has not expired

This action-bound, independently-verified authorization is what separates AgentGate from a same-machine confirmation dialog.

## How It Works

```
AI agent proposes an action
    ↓
AgentGate intercepts the action
    ↓
Policy engine evaluates risk (deterministic, rule-based — not AI)
    ↓
Phone receives the pending action
    ↓
Human reviews on the phone
    ↓
Human authorizes or denies
    ↓
Authorization is cryptographically bound to the exact action
    ↓
Execution Gate independently re-verifies the authorization and the action
    ↓
Execute (if valid) or block (if denied, tampered, replayed, or expired)
```

## Security Model

Authorization is built on WebAuthn: the phone holds a device-bound credential and requires device user verification (biometric or PIN, whichever the device provides) before every pairing and every approve/deny decision. Implementation note: the phone actually signs each authorization statement with a *second*, application-level key — an ECDSA P-256 keypair generated on-device with Web Crypto, private key non-extractable and never leaving the browser — rather than with the WebAuthn credential's own assertion signature. WebAuthn's role is to gate that signing operation behind a live device-and-user-verification ceremony every time; the application key is what the Execution Gate's signature verification actually consumes. Both keys are paired to the same `credential_id` at registration (`relay-server/src/webauthn.ts`, `relay-server/src/credentialStore.ts`).

The signed authorization is bound to a hash of the exact proposed action, so the Execution Gate can detect if the action is swapped after approval (tamper) and reject it. Authorizations are also single-use (replay protection) and expire a fixed interval after they are signed.

The Execution Gate — running alongside the interceptor, not on the phone — independently recomputes the action hash and re-verifies the signature itself before executing; it does not rely on a "verified" flag from any other component. A denial is also a signed, action-bound response, so it is enforced the same way an approval is, rather than being a simple UI state.

The documented trust model: **the protected execution environment exposes protected actions only through AgentGate, and the Execution Gate independently verifies the authorization before execution.** Two boundaries matter here: the phone provides the human authorization boundary — the only place a decision can be signed — and the Execution Gate provides the enforcement boundary — the only place a decision can take effect, and only after independently re-verifying the action hash and authorization. Office Kit (see below) is a development/demo workflow tool only; it is not part of the cryptographic authorization protocol. If the demonstrated setup ever grants the AI agent an access path that reaches execution without going through AgentGate's proposal path, that path is explicitly outside this trust model.

## Phone-First Hackathon Fit

This section describes the demo and build strategy from `TECHNICAL_APPROACH_V2.md`. The iQOO phone, laptop-hosted interceptor/policy/gate, and WebAuthn-based user verification described below are now implemented — see Current Status for exactly what's built and tested. Office Kit workflow and on-device local-model explanation remain planned, not implemented.

- **iQOO phone:** the primary approval surface — pending actions, risk level (from the Policy Engine), action detail, approve/deny, and WebAuthn-based user verification all happen on-device (`phone-pwa/`).
- **Office Kit:** per the official hackathon guide, the event alternates between Green Light (both phone and laptop usable) and Red Light (iQOO phone only, via Office Kit). AgentGate's build plan treats Office Kit — screen mirroring, clipboard, file transfer, remote control — as the intended bridge for continuing development on the laptop-hosted codebase during Red Light windows. This remains a planned development workflow, not an implemented capability, and Office Kit is not part of the authorization mechanism itself.
- **Laptop:** hosts the interceptor, policy engine, and Execution Gate (`mcp-interceptor/`) — the component that holds actual execution permission.
- **Local/open-source AI:** still planned as the first-attempted source (after a no-AI static fallback) for generating human-readable explanations of risky actions on the phone. On-device inference targeting the Snapdragon NPU is noted in the roadmap only as a stretch item, to be attempted after the core product and local-model integration are stable — not a current or guaranteed capability.
- **Creative phone use:** the phone-as-security-console approach (live pending actions, user verification) is implemented; audit/history and AI explanations remain planned.

## Planned Architecture

```mermaid
flowchart TD
    Agent[AI Agent] -->|propose_action| Interceptor[MCP Interceptor - laptop]
    Interceptor --> Policy[Policy Engine - rule-based]
    Policy --> Relay[Relay Server]
    Relay --> Phone[Phone PWA]
    Phone -->|WebAuthn user verification| Phone
    Phone -->|signed authorization| Relay
    Relay --> Gate[Execution Gate - laptop]
    Gate -->|independently re-verify hash + signature| Gate
    Gate -->|approved| Execute[Protected action executes]
    Gate -->|denied / tampered / expired| Block[Blocked]
```

## Planned Tech Stack

As selected in `TECHNICAL_APPROACH_V2.md` (none of this is set up yet):

- **Phone app:** PWA (React + Vite), installed to the phone home screen
- **Phone ↔ laptop communication:** Node.js + Socket.IO relay, planned to be hosted on a free tier (Render/Railway/Replit) — availability of any specific free-tier service is not guaranteed and is not an official hackathon commitment
- **Laptop interceptor:** Node.js MCP server (stdio), agent-agnostic — a preferred MCP-capable agent (e.g. Claude Code) or a CLI/manual invocation can both call the same interceptor path
- **Authentication:** WebAuthn (browser platform authenticator)
- **Local data:** SQLite, for an internal audit/attempt log
- **AI:** provider-abstracted layer, attempted only after the P0 security pipeline (see Implementation Roadmap) is complete and stable — P0: static template (no AI, zero network dependency), P1: local/open-source model attempted first, P2: Gemini free tier / official hackathon AI credits, P3: on-device Snapdragon NPU inference as a stretch item only. At every tier, AI's role is limited to producing a human-readable explanation of an action the policy engine has already classified — it never decides risk and never authorizes or denies execution. Authorization is decided by the human on the phone and independently verified by the Execution Gate, per the Security Model above.

The team's design choice is for the core product to function without requiring a paid external AI API — this is a project design decision reflected in the roadmap, not an official hackathon requirement.

## Implementation Roadmap

Full detail lives in `TECHNICAL_APPROACH_V2.md`; summary only:

- **Pre-event (current stage):** repository setup, documentation, environment setup, dependency research, planning and architecture preparation. No application/source code is written at this stage, per the official rule that submitted work must be original code written during the event window.
- **Phases 0–2 (event build window):** initial application scaffolding and phone app skeleton, created only after the official build window opens
- **Phases 3–5:** WebAuthn registration/signing, Execution Gate, action hashing and authorization binding — the core enforcement mechanism
- **Phase 6:** agent proposal path (MCP-capable agent, with an agent-agnostic CLI/manual fallback)
- **Phases 7–8:** phone ↔ laptop communication, first complete end-to-end run
- **Phases 9–10:** deny/block flow, tamper/replay/expiry/failure testing
- **Phases 11–13:** AI explanation (local model first, then Gemini/hackathon credits), phone-side Creative Phone Use features (audit/history screen, action detail view)
- **Phase 14:** Office Kit development workflow
- **Phases 15–20:** UX polish, evaluation-round preparation, pitch preparation, final demo rehearsal, submission

The roadmap defines a minimal P0 (propose → intercept → policy → phone → user verification → action-bound authorization → independent verification → execute/block → tamper rejection → deny rejection) that must be complete and stable before any AI, local model, or polish work begins.

## Current Status

**Core P0 security pipeline implemented and tested end-to-end.** The build
window is open: `mcp-interceptor`, `relay-server`, and `phone-pwa` are real,
tested TypeScript/React packages, not a skeleton.

Implemented and covered by automated tests:

- **MCP Interceptor** (`mcp-interceptor/`) — stdio MCP server exposing
  `propose_action` and `check_action_status`. Validates, normalizes, hashes,
  and stores every proposed action; never executes anything itself.
- **Deterministic Risk & Policy Engine** (`mcp-interceptor/src/policy/`) —
  rule-based risk classification (LOW/MEDIUM/HIGH, ALLOW/REQUIRE_APPROVAL),
  with credential/secret-pattern detection. Zero AI/LLM dependency, computed
  once per action, attached as metadata that is deliberately excluded from
  `action_hash`.
- **Action hashing** (`mcp-interceptor/src/hashing/`) — canonical
  serialization + SHA-256 over the semantic payload only.
- **Relay Server** (`relay-server/`) — Express + Socket.IO, SQLite-backed
  action store, role-scoped bearer auth (separate laptop/phone tokens), plus
  real WebAuthn pairing endpoints (`/register-options`, `/register-verify`,
  `/auth-options`, `/auth-verify`) and a laptop-only `/credentials` sync
  endpoint.
- **Execution Gate** (`mcp-interceptor/src/gate/`) — independent signature
  re-verification (Ed25519 and ECDSA P-256, including the raw IEEE-P1363
  encoding the phone's Web Crypto produces natively), independent action-hash
  recomputation, replay protection (single-use authorizations), expiry
  (TTL derived from the signed `signed_at`), and a SQLite audit log. Fails
  closed on every unverified path. The relay's reported status is never
  trusted directly: `relayClient.ts`'s `action:resolved` handler always
  re-runs the full Execution Gate verification itself before treating a
  decision as real.
- **Command execution** (`mcp-interceptor/src/executor.ts`) — once (and only
  once) the Execution Gate independently verifies an approval, `shell`,
  `git`, and `deploy` actions are actually run (30s timeout, bounded output).
  `sql`, `network`, `file`, and `unknown` actions are verified and marked
  APPROVED but intentionally left unexecuted — no client/transport is wired
  for those yet, so nothing silently runs.
- **Phone PWA** (`phone-pwa/`) — WebAuthn device pairing UI, an on-device
  ECDSA P-256 application signing key (non-extractable, IndexedDB), a live
  Socket.IO pending-actions feed with risk display, and WebAuthn-gated
  approve/deny.

Two-key design note: WebAuthn proves *this device, this person, verified
live* at pairing and before every decision. A separate application signing
key — generated on-device, private key never extractable — produces the
actual signature the Execution Gate verifies against the exact action hash.
This keeps the independently-tested Execution Gate crypto path simple and
auditable while still requiring a live biometric/PIN check for every
decision.

Not yet implemented: local/open-source AI explanation (P1), audit/history UI
on the phone (P1), Office Kit development workflow notes, and UX polish.

## Repository Structure

```
.
├── README.md
├── ROADMAP FINAL.md
├── TEAM_EXECUTION_PLAN_FINAL.md
├── AGENTGATE_FEATURES_CURRENT_BUILD.md
├── AgentGate_Judge_Submission.md
├── .gitignore
│
├── mcp-interceptor/                 ← laptop-side interception + policy + gate
│   ├── src/
│   │   ├── interceptor.ts           ← MCP server (propose_action, check_action_status)
│   │   ├── pendingStore.ts          ← in-memory PENDING action store
│   │   ├── relayClient.ts           ← Socket.IO/HTTP client to relay-server + credential sync
│   │   ├── policy/                  ← Deterministic Risk & Policy Engine
│   │   ├── hashing/                 ← canonicalization + SHA-256 action hashing
│   │   ├── gate/                    ← Execution Gate, credentialRegistry, auditLog,
│   │   │                              usedAuthorizations (replay protection)
│   │   └── __tests__/
│   ├── demo-agent/                  ← example MCP client config for a coding agent
│   └── policy/README.md, gate/README.md, hashing/README.md  ← module design docs
│
├── relay-server/                    ← Node/Express relay between laptop and phone
│   └── src/
│       ├── relay.ts                 ← HTTP + Socket.IO server, role-scoped auth
│       ├── actionStore.ts           ← SQLite-backed pending/resolved actions
│       ├── credentialStore.ts       ← SQLite-backed paired-device credentials
│       ├── webauthn.ts              ← WebAuthn registration/authentication ceremonies
│       └── __tests__/
│
├── phone-pwa/                       ← React + Vite PWA, the approval surface
│   └── src/
│       ├── components/              ← StatusSection (pairing), PendingActionsSection (approve/deny)
│       └── lib/                     ← authKey.js (app signing key), webauthnFlow.js,
│                                       relayApi.js, canonicalStatement.js
│
└── tests/README.md                  ← cross-package test strategy notes
```

## Getting Started

Each package is independent; run them in three terminals during development.

```bash
# 1. Relay server — copy relay-server/.env.example to .env and fill in
#    RELAY_LAPTOP_TOKEN / RELAY_PHONE_TOKEN / RELAY_RP_ID / RELAY_ALLOWED_ORIGIN
cd relay-server && npm install && npm run build && npm start

# 2. MCP interceptor — copy mcp-interceptor/.env.example to .env
#    (RELAY_SERVER_URL, RELAY_LAPTOP_TOKEN — must match the relay's laptop token)
cd mcp-interceptor && npm install && npm run build
# Point your MCP-capable agent at dist/interceptor.js (see demo-agent/mcp.json.example)

# 3. Phone PWA — copy phone-pwa/.env.example to .env.local
#    (VITE_RELAY_URL, VITE_RELAY_PHONE_TOKEN — must match the relay's phone token)
cd phone-pwa && npm install && npm run build && npm run preview
```

Each package also has `npm test` (Vitest) and `npm run typecheck` (`tsc --noEmit`).

To pair a phone: open the PWA, tap **Register Device**, and complete the
platform authenticator prompt (fingerprint/PIN). The relay then pushes the
new device's application signing key to every connected interceptor
(`credential:registered`) so the Execution Gate can start verifying its
decisions immediately.

## Hackathon Build Strategy

During the official build window, the team will implement the roadmap in `TECHNICAL_APPROACH_V2.md` in dependency order, starting with the core enforcement path (interception, WebAuthn-based authorization, action hashing, and the Execution Gate) before any AI explanation, local model integration, or phone UI polish. Development is planned around the event's Green Light (both devices) and Red Light (phone-only, via Office Kit) structure, with feature work gated behind a working, tested core at each stage.

## Team

- Team Member 1
- Team Member 2
- Team Member 3

## License

No license has been added to this repository yet.
