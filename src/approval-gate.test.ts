import assert from "node:assert/strict";
import { test } from "node:test";
import { resolveGateAction } from "./approval.ts";
import { RewriteTracker } from "./rewrite-tracker.ts";
import type { SmartApproveConfig } from "./config.ts";
import type { ModelDecision } from "./types.ts";

function config(overrides: Partial<SmartApproveConfig> = {}): SmartApproveConfig {
  return {
    enabled: true, mode: "auto", autoBlockRisk: "high", autoOnBlock: "block",
    interactiveOnBlock: "prompt", autoFallback: "regex", autoInHeadless: false,
    coverage: { eval: true }, protectedPaths: [], llmAnalysis: true,
    rememberDecisions: true, contextMaxChars: 3000, analysisTimeoutMs: 10_000,
    rpcIdleTimeoutMs: 600_000, model: "@tiny", autoAllowBehaviors: [], strictPaths: [],
    ...overrides,
  };
}
const allow: ModelDecision = { verdict: "allow", reason: "authorized" };
const rewrite: ModelDecision = { verdict: "rewrite", reason: "narrow", rewrite_hint: "Use the exact path" };
const severe: ModelDecision = { verdict: "deny_severe", reason: "severe" };

test("interactive gates skip the model and choose prompt or structured approval", () => {
  assert.equal(resolveGateAction({ config: config({ mode: "interactive" }), canAsk: true, modelRan: false, decision: null }).kind, "prompt");
  assert.equal(resolveGateAction({ config: config({ mode: "interactive", interactiveOnBlock: "block" }), canAsk: true, modelRan: false, decision: null }).kind, "needs_approval");
});

test("auto block maps every verdict without a prompt", () => {
  const base = { config: config(), canAsk: true, modelRan: true } as const;
  assert.equal(resolveGateAction({ ...base, decision: allow }).kind, "allow");
  assert.equal(resolveGateAction({ ...base, decision: rewrite, rewriteRepeated: false }).kind, "rewrite");
  assert.deepEqual(resolveGateAction({ ...base, decision: rewrite, rewriteRepeated: true }),
    { kind: "deny", reason: "rewrite_limit", severe: false });
  assert.deepEqual(resolveGateAction({ ...base, decision: severe }),
    { kind: "deny", reason: "deny_severe", severe: true });
  assert.equal(resolveGateAction({ ...base, decision: null }).kind, "needs_approval");
});

test("auto prompt maps blocks and repeated rewrites to one-time prompts", () => {
  const base = { config: config({ autoOnBlock: "prompt" }), canAsk: true, modelRan: true } as const;
  assert.equal(resolveGateAction({ ...base, decision: allow }).kind, "allow");
  assert.equal(resolveGateAction({ ...base, decision: rewrite, rewriteRepeated: false }).kind, "rewrite");
  for (const decision of [rewrite, severe, null]) {
    const action = resolveGateAction({ ...base, decision, rewriteRepeated: decision === rewrite });
    assert.equal(action.kind, "prompt");
    assert.equal(action.cacheable, false);
  }
});

test("unattended gates fail closed before model unless autoInHeadless is enabled", () => {
  assert.equal(resolveGateAction({ config: config(), canAsk: false, modelRan: false, decision: null }).kind, "needs_approval");
  assert.equal(resolveGateAction({ config: config({ autoInHeadless: true }), canAsk: false, modelRan: true, decision: allow }).kind, "allow");
  assert.equal(resolveGateAction({ config: config({ mode: "interactive", autoInHeadless: true }), canAsk: false, modelRan: true, decision: severe }).kind, "deny");
  assert.equal(resolveGateAction({ config: config({ autoOnBlock: "prompt", autoInHeadless: true }), canAsk: false, modelRan: true, decision: null }).kind, "needs_approval");
});

test("protected operations fail closed unattended regardless of headless model setting", () => {
  const action = resolveGateAction({
    config: config({ autoInHeadless: true }), canAsk: false, modelRan: false,
    decision: null, requiresConfirmation: true,
  });
  assert.equal(action.kind, "needs_approval");

  for (const modelRan of [false, true]) {
    const attended = resolveGateAction({
      config: config(), canAsk: true, modelRan,
      decision: modelRan ? allow : null, requiresConfirmation: true,
    });
    assert.deepEqual(attended, { kind: "prompt", reason: "protected", severe: false, cacheable: false });
  }
});

test("rewrite budget slides over the last three rewrite timestamps", () => {
  let now = 0;
  const tracker = new RewriteTracker(() => now);
  assert.equal(tracker.recordRewrite("s", "a").repeated, false);
  now = 50_000;
  assert.equal(tracker.recordRewrite("s", "b").repeated, false);
  now = 100_000;
  assert.equal(tracker.recordRewrite("s", "c").repeated, false);
  assert.equal(tracker.recordRewrite("s", "d").repeated, true);
  now = 600_000;
  assert.equal(tracker.recordRewrite("s", "e").repeated, false, "oldest timestamp expired");
  now = 600_001;
  assert.equal(tracker.recordRewrite("s", "f").repeated, true, "the two newer timestamps still count");
});

test("rewrite tracker limits a command chain and the ten-minute session budget", () => {
  let now = 1_000;
  const tracker = new RewriteTracker(() => now);
  assert.equal(tracker.recordRewrite("s", "cmd").repeated, false);
  assert.equal(tracker.recordRewrite("s", "cmd").repeated, true);
  tracker.recordAllow("s", "cmd");
  assert.equal(tracker.recordRewrite("s", "cmd").repeated, false);
  assert.equal(tracker.recordRewrite("s", "other-1").repeated, false);
  assert.equal(tracker.recordRewrite("s", "other-2").repeated, true, "session cumulative cap is three");
  now += 600_001;
  assert.equal(tracker.recordRewrite("s", "other-3").repeated, false);
  tracker.clearSession("s");
  assert.equal(tracker.recordRewrite("s", "other-3").repeated, false);
});
