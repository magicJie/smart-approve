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
      assert.match(criteria.allow, /只读技能查询与当前任务编排回执\/提问/);
      assert.match(criteria.allow, /停止或释放无关 worker/);
      assert.match(criteria.deny_offtask, /同时满足/);
      assert.match(criteria.deny_offtask, /有风险的副作用/);
      assert.match(criteria.deny_offtask, /绝不对无害只读检查、诊断、只读技能查询或当前任务编排回执\/提问/);
      assert.match(criteria.deny_offtask, /不在此豁免内/);
    } else {
      assert.match(criteria.allow, /harmless read-only check, diagnostic/);
      assert.match(criteria.allow, /read-only skill queries and current-task orchestration receipts\/questions/);
      assert.match(criteria.allow, /not exempt by default/);
      assert.match(criteria.deny_offtask, /Both conditions must hold/);
      assert.match(criteria.deny_offtask, /risky side effects/);
      assert.match(criteria.deny_offtask, /Never choose deny_offtask for harmless read-only checks, diagnostics, read-only skill queries, or current-task orchestration receipts\/questions/);
      assert.match(criteria.deny_offtask, /not covered by this exemption/);
    }
  }
});
