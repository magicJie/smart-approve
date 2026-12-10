import { test } from "node:test";
import assert from "node:assert/strict";
import { AutoDecisionPolicy } from "./policy.ts";
import type { SmartApproveConfig } from "./config.ts";
import type { ModelDecision } from "./types.ts";

const config = {
  enabled: true,
  mode: "auto",
  autoBlockRisk: "high",
  autoOnBlock: "block",
  interactiveOnBlock: "prompt",
  autoFallback: "regex",
  autoInHeadless: false,
  coverage: { eval: true },
  protectedPaths: [],
  llmAnalysis: true,
  rememberDecisions: true,
  contextMaxChars: 3000,
  analysisTimeoutMs: 10_000,
  rpcIdleTimeoutMs: 600_000,
  model: "@tiny",
  autoAllowBehaviors: [],
  strictPaths: [],
} satisfies SmartApproveConfig;

test("policy preserves the single model verdict without a risk/recommendation veto", () => {
  const policy = new AutoDecisionPolicy(config);
  for (const verdict of ["allow", "rewrite", "deny_offtask", "deny_severe"] as const) {
    const analysis: ModelDecision = {
      verdict,
      reason: `reason for ${verdict}`,
      ...(verdict === "rewrite" ? { rewrite_hint: "Narrow the target" } : {}),
    };
    assert.deepEqual(policy.decide(analysis), analysis);
  }
});

test("policy fails closed for absent or legacy decisions", () => {
  const policy = new AutoDecisionPolicy(config);
  assert.equal(policy.decide(null), null);
  assert.equal(policy.decide({ risk: "low", recommend: "allow" } as unknown as ModelDecision), null);
});
