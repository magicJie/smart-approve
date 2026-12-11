import assert from "node:assert/strict";
import { test } from "node:test";
import { compactSubject, DecisionRecorder, formatDecisionToast, type DecisionRecord } from "./decision.ts";
import type { ExtensionCtx } from "./types.ts";

function ctx(): ExtensionCtx {
  return {
    hasUI: true,
    sessionManager: { getSessionId: () => "session-1" },
    ui: { confirm: async () => true, setStatus: () => undefined },
  };
}

function loggedRecord(logs: string[]): DecisionRecord {
  assert.equal(logs.length, 1);
  assert.ok(logs[0].startsWith("decision "));
  return JSON.parse(logs[0].slice("decision ".length)) as DecisionRecord;
}

test("recordDecision writes the same complete compact record to both sinks", () => {
  const entries: Array<{ type: string; data: unknown }> = [];
  const logs: string[] = [];
  const recorder = new DecisionRecorder(
    { appendEntry: (type, data) => entries.push({ type, data }) },
    { log: (line) => logs.push(line) },
  );
  recorder.recordDecision(ctx(), {
    tool: "bash",
    decision: "deny",
    reason: "deny_severe",
    verdict: "deny_severe",
    severe: true,
    behaviors: ["Model review required", " 需要模型审查 ", "Delete root or home"],
    subject: "cat <<'EOF'\n  第一行   😀\nEOF",
    cwd: "/work/project",
  });

  assert.equal(entries.length, 1);
  assert.equal(entries[0].type, "smart-approve");
  const appended = entries[0].data as DecisionRecord;
  assert.deepEqual(appended, loggedRecord(logs));
  assert.equal(appended.v, 1);
  assert.equal(appended.sessionId, "session-1");
  assert.match(appended.ts, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.equal(appended.subject, "cat <<'EOF' 第一行 😀 EOF");
  assert.deepEqual(appended.behaviors, ["Delete root or home"]);
  assert.equal(appended.severe, true);
});

test("toast and log subjects truncate Chinese and emoji by code point", () => {
  const subject = `前缀   ${"中文😀".repeat(80)}`;
  const toast = formatDecisionToast("阻断", subject);
  const summary = toast.slice("[smart-approve] 阻断 · ".length);
  assert.equal(Array.from(summary).length, 100);
  assert.ok(Array.from(summary).length <= 100);
  assert.ok(summary.endsWith("…"));
  assert.equal(summary, `${Array.from(subject.replace(/\s+/gu, " ").trim()).slice(0, 99).join("")}…`);
  assert.equal(compactSubject("😀😀", 1), "😀");
  assert.equal(compactSubject("ab", 0), "");

  const entries: unknown[] = [];
  const logs: string[] = [];
  const recorder = new DecisionRecorder(
    { appendEntry: (_type, data) => entries.push(data) },
    { log: (line) => logs.push(line) },
  );
  recorder.recordDecision(ctx(), {
    tool: "bash", decision: "allow", subject, cwd: "/work/project",
  });
  const logged = loggedRecord(logs);
  assert.deepEqual(entries[0], logged);
  assert.equal(Array.from(logged.subject).length, 200);
  assert.ok(Array.from(logged.subject).length <= 200);
  assert.ok(logged.subject.endsWith("…"));
  assert.equal(logged.subject, `${Array.from(subject.replace(/\s+/gu, " ").trim()).slice(0, 199).join("")}…`);
  for (const value of [summary, logged.subject]) {
    assert.ok(!/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value));
  }
});

test("appendEntry may be absent or throw without losing the log or throwing", () => {
  const logs: string[] = [];
  const withoutHost = new DecisionRecorder(undefined, { log: (line) => logs.push(line) });
  assert.doesNotThrow(() => withoutHost.recordDecision(ctx(), {
    tool: "bash", decision: "allow", subject: "git push", cwd: "/work",
  }));
  assert.equal(loggedRecord(logs).decision, "allow");

  logs.length = 0;
  const throwingHost = new DecisionRecorder(
    { appendEntry: () => { throw new Error("session unavailable"); } },
    { log: (line) => logs.push(line) },
  );
  assert.doesNotThrow(() => throwingHost.recordDecision(ctx(), {
    tool: "bash", decision: "rewrite", hint: "Narrow it", subject: "rm -rf dist", cwd: "/work",
  }));
  assert.equal(loggedRecord(logs).hint, "Narrow it");
});

test("logger failure does not lose the session entry or throw", () => {
  const entries: unknown[] = [];
  const recorder = new DecisionRecorder(
    { appendEntry: (_type, data) => entries.push(data) },
    { log: () => { throw new Error("disk full"); } },
  );
  assert.doesNotThrow(() => recorder.recordDecision(ctx(), {
    tool: "bash", decision: "user_denied", subject: "git push", cwd: "/work",
  }));
  assert.equal((entries[0] as DecisionRecord).decision, "user_denied");
});

test("session id failure omits only sessionId and preserves both audit sinks", () => {
  const entries: DecisionRecord[] = [];
  const logs: string[] = [];
  const throwingCtx = ctx();
  throwingCtx.sessionManager = { getSessionId: () => { throw new Error("session id unavailable"); } };
  const recorder = new DecisionRecorder(
    { appendEntry: (_type, data) => entries.push(data as DecisionRecord) },
    { log: (line) => logs.push(line) },
  );
  assert.doesNotThrow(() => recorder.recordDecision(throwingCtx, {
    tool: "bash", decision: "allow", subject: "git push", cwd: "/work",
  }));
  assert.equal(entries.length, 1);
  assert.deepEqual(entries[0], loggedRecord(logs));
  assert.ok(!("sessionId" in entries[0]));
});

test("reason and hint are single-line and capped at 200 code points", () => {
  const reason = `  模型理由\n${"原因😀".repeat(80)}`;
  const hint = `  重写建议\n${"建议😀".repeat(80)}`;
  const entries: DecisionRecord[] = [];
  const logs: string[] = [];
  const recorder = new DecisionRecorder(
    { appendEntry: (_type, data) => entries.push(data as DecisionRecord) },
    { log: (line) => logs.push(line) },
  );
  recorder.recordDecision(ctx(), {
    tool: "bash", decision: "rewrite", reason, hint, subject: "rm -rf dist", cwd: "/work",
  });
  const appended = entries[0];
  assert.deepEqual(appended, loggedRecord(logs));
  for (const [actual, input] of [[appended.reason, reason], [appended.hint, hint]] as const) {
    assert.ok(actual);
    assert.equal(Array.from(actual).length, 200);
    assert.ok(Array.from(actual).length <= 200);
    assert.ok(!actual.includes("\n"));
    assert.equal(actual, `${Array.from(input.replace(/\s+/gu, " ").trim()).slice(0, 199).join("")}…`);
  }
});
