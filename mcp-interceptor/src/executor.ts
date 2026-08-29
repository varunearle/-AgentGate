/**
 * executor.ts — Maps a verified ActionPayload to real execution.
 *
 * Only ever invoked by the Execution Gate's verifyAndExecute() AFTER
 * independent action-hash and signature verification has already succeeded
 * (see gate/executionGate.ts). This is deliberately the only place in the
 * codebase that spawns a process on the AI agent's behalf.
 *
 * SECURITY: An executor is only wired for action types where `command` is
 * unambiguously a shell-executable string — shell, git, deploy. For sql,
 * network, file, and unknown, no executor is provided: the gate still
 * independently verifies the authorization and marks the action APPROVED,
 * but nothing is automatically run. That is an intentional default, not a
 * silent gap — wiring a real executor for those types (a SQL client, an
 * HTTP client, etc.) is a deliberate future extension.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { ProposedAction } from "./types.js";

const execFileAsync = promisify(execFile);

const EXECUTABLE_TYPES = new Set(["shell", "git", "deploy"]);

const EXECUTION_TIMEOUT_MS = 30_000;
const MAX_OUTPUT_BYTES = 64 * 1024;

/**
 * Returns an executor function for this action, or undefined if this
 * action's type has no wired executor — meaning the gate will independently
 * verify the authorization and report APPROVED, but execute nothing.
 */
export function getExecutorFor(action: ProposedAction): (() => Promise<string>) | undefined {
  if (!EXECUTABLE_TYPES.has(action.payload.type)) {
    return undefined;
  }

  return async () => {
    const shell = process.platform === "win32" ? "cmd.exe" : "/bin/sh";
    const shellFlag = process.platform === "win32" ? "/c" : "-c";

    const { stdout, stderr } = await execFileAsync(shell, [shellFlag, action.payload.command], {
      timeout: EXECUTION_TIMEOUT_MS,
      maxBuffer: MAX_OUTPUT_BYTES,
      cwd: process.cwd(),
    });

    const combined = `${stdout}${stderr}`.trim();
    return combined.length > 0 ? combined : "(command produced no output)";
  };
}
