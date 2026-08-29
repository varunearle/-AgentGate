/**
 * canonicalStatement.js — MUST produce byte-identical output to
 * mcp-interceptor/src/gate/executionGate.ts's createAuthorizationStatement().
 *
 * This is what the phone signs with its application key. The Execution Gate
 * reconstructs the exact same string server-side and verifies the signature
 * against it — any drift here (key order, whitespace, field set) breaks
 * every approval. If you change one, change both.
 */
export function createAuthorizationStatement(actionId, decision, actionHash, signedAt) {
  return JSON.stringify({
    action_id: actionId,
    action_hash: actionHash,
    decision,
    signed_at: signedAt,
  })
}
