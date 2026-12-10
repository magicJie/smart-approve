import { test } from "node:test";
import assert from "node:assert/strict";
import { NativeDecisionProtocol } from "./native-decision-protocol.ts";

test("native decisions reject legacy risk and recommendation answers", () => {
  assert.equal(new NativeDecisionProtocol().parse({
    answers: {
      risk: { type: "choice", choice: "high" },
      recommend: { type: "choice", choice: "allow" },
    },
  }, "git status"), null);
});
