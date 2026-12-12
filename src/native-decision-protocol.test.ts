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
      assert.match(criteria.deny_offtask, /当前任务自建的临时私有进程或私有 Unix socket/);
      assert.match(criteria.deny_offtask, /adb -L localfilesystem:\/tmp\/\.\.\. kill-server/);
      assert.match(criteria.deny_offtask, /停止共享守护进程、默认共享端口服务或无关 worker 不在此豁免内/);
      assert.match(criteria.deny_offtask, /deny_severe 规则不变/);
    } else {
      assert.match(criteria.allow, /harmless read-only check, diagnostic/);
      assert.match(criteria.allow, /read-only skill queries and current-task orchestration receipts\/questions/);
      assert.match(criteria.allow, /not exempt by default/);
      assert.match(criteria.deny_offtask, /Both conditions must hold/);
      assert.match(criteria.deny_offtask, /risky side effects/);
      assert.match(criteria.deny_offtask, /Never choose deny_offtask for harmless read-only checks, diagnostics, read-only skill queries, or current-task orchestration receipts\/questions/);
      assert.match(criteria.deny_offtask, /temporary private process or private Unix socket created by the current task/);
      assert.match(criteria.deny_offtask, /adb -L localfilesystem:\/tmp\/\.\.\. kill-server/);
      assert.match(criteria.deny_offtask, /Stopping a shared daemon, a service on its default shared port, or an unrelated worker is not covered by this exemption/);
      assert.match(criteria.deny_offtask, /deny_severe is unchanged/);
    }
  }
});
