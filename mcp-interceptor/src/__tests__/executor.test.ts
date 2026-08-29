/**
 * executor.test.ts — Tests for getExecutorFor(), the only module that
 * spawns a real process on the agent's behalf, and only ever invoked by
 * the Execution Gate after independent verification succeeds.
 */

import { describe, it, expect } from "vitest";
import { getExecutorFor } from "../executor.js";
import { buildProposedAction } from "../interceptor.js";

describe("getExecutorFor — action type selection", () => {
  it("provides an executor for shell actions", () => {
    const action = buildProposedAction({ type: "shell", command: "echo hi", target: "." });
    expect(getExecutorFor(action)).toBeTypeOf("function");
  });

  it("provides an executor for git actions", () => {
    const action = buildProposedAction({ type: "git", command: "git status", target: "." });
    expect(getExecutorFor(action)).toBeTypeOf("function");
  });

  it("provides an executor for deploy actions", () => {
    const action = buildProposedAction({ type: "deploy", command: "echo deploying", target: "prod" });
    expect(getExecutorFor(action)).toBeTypeOf("function");
  });

  it("provides no executor for sql actions (verified but not auto-executed)", () => {
    const action = buildProposedAction({ type: "sql", command: "SELECT 1", target: "db" });
    expect(getExecutorFor(action)).toBeUndefined();
  });

  it("provides no executor for network actions", () => {
    const action = buildProposedAction({ type: "network", command: "curl x", target: "api" });
    expect(getExecutorFor(action)).toBeUndefined();
  });

  it("provides no executor for file actions", () => {
    const action = buildProposedAction({ type: "file", command: "cat x", target: "x" });
    expect(getExecutorFor(action)).toBeUndefined();
  });

  it("provides no executor for unknown actions", () => {
    const action = buildProposedAction({ type: "not-a-real-type", command: "x", target: "x" });
    expect(getExecutorFor(action)).toBeUndefined();
  });
});

describe("getExecutorFor — actually running a command", () => {
  it("runs a trivial shell command and returns its output", async () => {
    const action = buildProposedAction({ type: "shell", command: "echo agentgate-executor-test", target: "." });
    const executor = getExecutorFor(action);
    expect(executor).toBeDefined();

    const output = await executor!();
    expect(output).toContain("agentgate-executor-test");
  });

  it("captures a non-zero exit as a rejection rather than silently succeeding", async () => {
    const action = buildProposedAction({ type: "shell", command: "exit 1", target: "." });
    const executor = getExecutorFor(action);

    await expect(executor!()).rejects.toBeTruthy();
  });
});
