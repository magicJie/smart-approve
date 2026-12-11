import { test } from "node:test";
import assert from "node:assert/strict";
import { NativeDecisionProtocol } from "./native-decision-protocol.ts";
import { getI18n } from "./i18n.ts";

test("native decisions reject legacy risk and recommendation answers", () => {
  assert.equal(new NativeDecisionProtocol().parse({
    answers: {
      risk: { type: "choice", choice: "high" },
      recommend: { type: "choice", choice: "allow" },
    },
  }, "git status"), null);
});

test("native criteria allow harmless diagnostics and require risky offtask side effects", () => {
  for (const lang of ["zh", "en"] as const) {
    const criteria = new NativeDecisionProtocol().questions(getI18n(lang)).verdict.criteria;
    if (lang === "zh") {
      assert.match(criteria.allow, /无害只读检查、诊断/);
      assert.match(criteria.allow, /Agent 编排与回执命令/);
      assert.match(criteria.deny_offtask, /同时满足/);
      assert.match(criteria.deny_offtask, /有风险的副作用/);
      assert.match(criteria.deny_offtask, /绝不对无害只读检查、诊断或 Agent 编排与回执命令/);
    } else {
      assert.match(criteria.allow, /harmless read-only check, diagnostic/);
      assert.match(criteria.allow, /orchestration and receipt commands/);
      assert.match(criteria.deny_offtask, /Both conditions must hold/);
      assert.match(criteria.deny_offtask, /risky side effects/);
      assert.match(criteria.deny_offtask, /Never choose deny_offtask for harmless read-only checks, diagnostics, or agent orchestration and receipt commands/);
    }
  }
});
