import { test, after } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as net from "node:net";
import type { ExtensionCtx, AgentToolResult, ModelDecision } from "./types.ts";
import { getI18n, type Lang } from "./i18n.ts";
import { AutoDecisionPolicy } from "./policy.ts";
import type { SmartApproveConfig } from "./config.ts";
import { BashToolGate } from "./bash-tool.ts";
import { EvalToolGate } from "./eval-tool.ts";
import type { GateDeps, ToolGate } from "./gate.ts";
import { RewriteTracker } from "./rewrite-tracker.ts";
import type { DecisionRecord } from "./decision.ts";

const workerEnvironment = Object.fromEntries(["OMP_UNATTENDED", "OMP_SESSION_ROLE", "ORCA_DISPATCH_ID", "ORCA_TASK_ID"].map((key) => [key, process.env[key]]));
for (const key of Object.keys(workerEnvironment)) delete process.env[key];
after(() => {
  for (const [key, value] of Object.entries(workerEnvironment)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

function makeConfig(overrides: Partial<SmartApproveConfig> = {}): SmartApproveConfig {
  return {
    enabled: true, mode: "interactive", autoBlockRisk: "high", autoOnBlock: "block",
    interactiveOnBlock: "prompt", autoFallback: "regex", autoInHeadless: false,
    coverage: { eval: true }, protectedPaths: [], llmAnalysis: true,
    rememberDecisions: true, contextMaxChars: 3000, analysisTimeoutMs: 10_000,
    rpcIdleTimeoutMs: 600_000, model: "@tiny", autoAllowBehaviors: [], strictPaths: [],
    ...overrides,
  };
}
interface HarnessOptions {
  hasUI?: boolean;
  isAllowed?: boolean;
  analyzeResult?: ModelDecision | null;
  lang?: Lang;
}
interface TestHarness {
  calls: {
    delegate: number;
    analyze: number;
    allowChecks: number;
    dialogs: number;
    session: number;
    permanent: number;
    bodies: string[];
    notifications: string[];
    notificationLevels: string[];
    decisions: DecisionRecord[];
    logs: string[];
  };
  selectResult: string | undefined;
  deps: GateDeps;
  ctx: ExtensionCtx;
}
function makeHarness(configOverrides: Partial<SmartApproveConfig> = {}, opts: HarnessOptions = {}): TestHarness {
  const config = makeConfig(configOverrides);
  const calls = {
    delegate: 0, analyze: 0, allowChecks: 0, dialogs: 0, session: 0, permanent: 0,
    bodies: [] as string[], notifications: [] as string[],
    notificationLevels: [] as string[], decisions: [] as DecisionRecord[], logs: [] as string[],
  };
  const remembered = new Set<string>();
  const harness = {
    calls,
    selectResult: undefined as string | undefined,
    deps: {} as GateDeps,
    ctx: {} as ExtensionCtx,
  };
  harness.deps = {
    config,
    allowList: {
      isAllowed: (_tool, key) => { calls.allowChecks++; return opts.isAllowed === true || remembered.has(key); },
      rememberSession: (_tool, key) => { remembered.add(key); calls.session++; },
      rememberPermanent: (_tool, key) => { remembered.add(key); calls.permanent++; },
    },
    contextGatherer: { gather: () => ({ firstUser: null, recentUser: [], recentAssistant: [] }), format: () => "" },
    modelInvoker: {
      analyze: async () => {
        calls.analyze++;
        return opts.analyzeResult === undefined ? { verdict: "allow", reason: "authorized test operation" } : opts.analyzeResult;
      },
    },
    policy: new AutoDecisionPolicy(config),
    rewriteTracker: new RewriteTracker(),
    logger: { log: (message) => { calls.logs.push(message); } },
    pi: {
      appendEntry: (customType, data) => {
        if (customType === "smart-approve") calls.decisions.push(data as DecisionRecord);
      },
    },
    lang: opts.lang ?? "en",
    t: getI18n(opts.lang ?? "en"),
    protectedPathMatcher: {
      isProtected: (filePath: string) => filePath === ".env" || filePath.endsWith("/.env") ||
        filePath === ".git/config" || filePath.endsWith("/.git/config") || filePath.includes(".git/hooks/"),
    },
  };
  harness.ctx = {
    hasUI: opts.hasUI ?? true,
    cwd: "/work/project",
    sessionManager: { getSessionId: () => "gate-test-session" },
    ui: {
      confirm: async (_title, body) => { calls.dialogs++; calls.bodies.push(body); return true; },
      select: async (_title, _choices) => { calls.dialogs++; calls.bodies.push(_title); return harness.selectResult; },
      setStatus: () => undefined,
      notify: (text, level) => {
        calls.notifications.push(text);
        calls.notificationLevels.push(level);
      },
    },
    invokeTool: async () => {
      calls.delegate++;
      return { content: [{ type: "text", text: "native-run" }] };
    },
  };
  return harness;
}
function run(gate: new (deps: GateDeps) => ToolGate, h: TestHarness, params: unknown, signal?: AbortSignal): Promise<AgentToolResult> {
  return new gate(h.deps).execute(params, signal, undefined, h.ctx);
}
function code(result: AgentToolResult): string | undefined {
  const details = result.details;
  return details && typeof details === "object" && "code" in details && typeof details.code === "string" ? details.code : undefined;
}
async function withEnvironment<T>(values: Record<string, string | undefined>, action: () => Promise<T>): Promise<T> {
  const previous = Object.fromEntries(Object.keys(values).map((key) => [key, process.env[key]]));
  for (const [key, value] of Object.entries(values)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try { return await action(); } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

test("L2 read-only commands delegate without model or dialog", async () => {
  for (const command of ["git status", "orca status", "ssh laptop 'git status'"]) {
    const h = makeHarness();
    const result = await run(BashToolGate, h, { command });
    assert.equal(result.content[0].text, "native-run", command);
    assert.equal(h.calls.analyze, 0, command);
    assert.equal(h.calls.dialogs, 0, command);
  }
});

test("L1 hard blocks return HARD_BLOCK before every collaborator", async () => {
  for (const command of ["rm -rf /", "rmdir /", "mkfs.ext4 /dev/sda", "shutdown -h now"]) {
    const h = makeHarness({}, { isAllowed: true });
    const result = await run(BashToolGate, h, { command });
    assert.equal(code(result), "HARD_BLOCK", command);
    assert.equal(h.calls.analyze, 0, command);
    assert.equal(h.calls.dialogs, 0, command);
    assert.equal(h.calls.delegate, 0, command);
    assert.equal(h.calls.allowChecks, 0, command);
  }
});

test("private temporary ADB cleanup bypasses L3 but shared cleanup does not", async () => {
  const privateDir = fs.mkdtempSync("/tmp/k70-item7.");
  const server = net.createServer();
  const socket = path.join(privateDir, "adb.sock");
  const listening = Promise.withResolvers<void>();
  server.once("error", listening.reject);
  server.listen(socket, listening.resolve);
  try {
    await listening.promise;
    const pinnedStat = fs.statSync("/data/build/android-toolchain/android-sdk/platform-tools/adb");
    const expectedL2 = (pinnedStat.mode & 0o022) === 0 &&
      !(process.getuid?.() === pinnedStat.uid && (pinnedStat.mode & 0o200) !== 0);
    await withEnvironment({ PATH: "/data/build/android-toolchain/android-sdk/platform-tools" }, async () => {
      for (const command of [
        `adb -L localfilesystem:${socket} kill-server`,
        `/data/build/android-toolchain/android-sdk/platform-tools/adb -L localfilesystem:${socket} kill-server`,
      ]) {
        const h = makeHarness({ mode: "auto", autoOnBlock: "block" }, { analyzeResult: { verdict: "deny_offtask", reason: "off task" } });
        const result = await run(BashToolGate, h, { command });
        if (expectedL2) {
          assert.equal(result.content[0].text, "native-run", command);
          assert.equal(h.calls.analyze, 0, command);
        } else {
          assert.equal(code(result), "DENY", command);
          assert.equal(h.calls.analyze, 1, command);
        }
        assert.equal(h.calls.dialogs, 0, command);
      }
    });
  } finally {
    const closed = Promise.withResolvers<void>();
    server.close(() => closed.resolve());
    await closed.promise;
    fs.rmSync(privateDir, { recursive: true, force: true });
  }

  const shared = makeHarness({ mode: "auto", autoOnBlock: "block" }, { analyzeResult: { verdict: "deny_offtask", reason: "off task" } });
  const result = await run(BashToolGate, shared, { command: "adb kill-server" });
  assert.equal(code(result), "DENY");
  assert.equal(shared.calls.analyze, 1);
  assert.equal(shared.calls.dialogs, 0);
});

test("interactive prompt skips model and interactive block skips both model and dialog", async () => {
  const prompted = makeHarness();
  prompted.selectResult = prompted.deps.t.allowOnce;
  const result = await run(BashToolGate, prompted, { command: "git push -f" });
  assert.equal(result.content[0].text, "native-run");
  assert.equal(prompted.calls.analyze, 0);
  assert.equal(prompted.calls.dialogs, 1);

  const blocked = makeHarness({ interactiveOnBlock: "block" });
  const structured = await run(BashToolGate, blocked, { command: "git push -f" });
  assert.equal(code(structured), "NEEDS_APPROVAL");
  assert.equal(blocked.calls.analyze, 0);
  assert.equal(blocked.calls.dialogs, 0);
});

test("auto block maps allow, deny, and no verdict with zero dialogs", async () => {
  const allowed = makeHarness({ mode: "auto" });
  assert.equal((await run(BashToolGate, allowed, { command: "git push -f" })).content[0].text, "native-run");
  assert.equal(allowed.calls.dialogs, 0);

  const denied = makeHarness({ mode: "auto" }, { analyzeResult: { verdict: "deny_severe", reason: "severe" } });
  assert.equal(code(await run(BashToolGate, denied, { command: "git push -f" })), "DENY");
  assert.equal(denied.calls.dialogs, 0);

  const unknown = makeHarness({ mode: "auto" }, { analyzeResult: null });
  assert.equal(code(await run(BashToolGate, unknown, { command: "git push -f" })), "NEEDS_APPROVAL");
  assert.equal(unknown.calls.dialogs, 0);
});

test("model allows stay silent and deny toasts use concise localized copy", async () => {
  const cases: Array<{
    lang: Lang;
    analysis: ModelDecision;
    command?: string;
    expected: string | null;
    denyReason?: "deny_offtask" | "deny_severe";
    severe?: boolean;
  }> = [
    { lang: "zh", analysis: { verdict: "allow", reason: "allow" }, expected: null },
    { lang: "en", analysis: { verdict: "allow", reason: "allow" }, expected: null },
    { lang: "zh", analysis: { verdict: "allow", reason: "任务明确授权" }, expected: null },
    { lang: "en", analysis: { verdict: "allow", reason: "Authorized by the task" }, expected: null },
    { lang: "zh", analysis: { verdict: "deny_offtask", reason: "deny_offtask" }, expected: "[smart-approve] 模型拦截：偏离任务 · git push -f", denyReason: "deny_offtask" },
    { lang: "en", analysis: { verdict: "deny_offtask", reason: "deny_offtask" }, expected: "[smart-approve] Model block: off-task · git push -f", denyReason: "deny_offtask" },
    { lang: "zh", analysis: { verdict: "deny_offtask", reason: "与当前任务无关" }, expected: "[smart-approve] 模型拦截：偏离任务 · git push -f", denyReason: "deny_offtask" },
    { lang: "en", analysis: { verdict: "deny_offtask", reason: "Unrelated to the task" }, expected: "[smart-approve] Model block: off-task · git push -f", denyReason: "deny_offtask" },
    { lang: "zh", analysis: { verdict: "deny_severe", reason: "deny_severe" }, expected: "[smart-approve] 模型拦截：高危越界 · git push -f", denyReason: "deny_severe", severe: true },
    { lang: "en", analysis: { verdict: "deny_severe", reason: "deny_severe" }, expected: "[smart-approve] Model block: severe risk · git push -f", denyReason: "deny_severe", severe: true },
    { lang: "zh", analysis: { verdict: "allow", reason: "仅写入已授权配置" }, command: "echo x > .env", expected: null },
    { lang: "en", analysis: { verdict: "allow", reason: "Authorized config write" }, command: "echo x > .env", expected: null },
  ];
  for (const item of cases) {
    const h = makeHarness({ mode: "auto" }, { lang: item.lang, analyzeResult: item.analysis });
    if (item.command) h.selectResult = h.deps.t.allowOnce;
    const result = await run(BashToolGate, h, { command: item.command ?? "git push -f" });
    assert.equal(h.calls.analyze, item.command ? 0 : 1);
    assert.deepEqual(h.calls.notifications, item.expected === null ? [] : [item.expected]);
    if (item.expected !== null) {
      assert.ok(!item.expected.includes("Native classifier selected"));
      assert.ok(!item.expected.includes("deny_offtask: deny_offtask"));
      assert.ok(!item.expected.includes(": 需要模型审查"));
      assert.ok(!item.expected.includes(": Model review required"));
      assert.ok(!item.expected.includes(item.analysis.reason === item.analysis.verdict ? "\n" : item.analysis.reason));
    }
    if (item.denyReason) {
      assert.equal(result.content[0].text.split("\n")[0], item.expected);
      assert.deepEqual(result.details, {
        blocked: true, code: "DENY", reason: item.denyReason, severe: item.severe ?? false,
      });
    } else {
      assert.equal(result.content[0].text, "native-run");
    }
  }
});

test("repeated rewrites use localized rewrite-limit copy", async () => {
  for (const item of [
    { lang: "zh" as const, expected: "[smart-approve] 模型拦截：重写次数超限 · rm -rf ./dist" },
    { lang: "en" as const, expected: "[smart-approve] Model block: rewrite limit reached · rm -rf ./dist" },
  ]) {
    const h = makeHarness({ mode: "auto" }, {
      lang: item.lang,
      analyzeResult: { verdict: "rewrite", reason: "rewrite", rewrite_hint: "Use the exact path" },
    });
    const params = { command: "rm -rf ./dist" };
    await run(BashToolGate, h, params);
    const result = await run(BashToolGate, h, params);
    assert.deepEqual(h.calls.notifications, [item.expected]);
    assert.equal(result.content[0].text.split("\n")[0], item.expected);
    assert.deepEqual(result.details, { blocked: true, code: "DENY", reason: "rewrite_limit", severe: false });
  }
});

test("legacy native allow reasons stay silent", async () => {
  const h = makeHarness({ mode: "auto" }, {
    analyzeResult: { verdict: "allow", reason: "Native classifier selected allow" },
  });
  await run(BashToolGate, h, { command: "git push -f" });
  assert.deepEqual(h.calls.notifications, []);
});

test("user-denied copy omits fallback labels and retains concrete labels", () => {
  for (const item of [
    { lang: "zh" as const, fallback: "需要模型审查", denied: "[smart-approve] 用户拒绝", label: "写入受保护文件" },
    { lang: "en" as const, fallback: "Model review required", denied: "[smart-approve] User denied", label: "Write to a protected file" },
  ]) {
    const t = getI18n(item.lang);
    assert.equal(t.userDenied(""), item.denied);
    assert.equal(t.userDenied(item.fallback), item.denied);
    assert.equal(t.userDenied(item.label), `${item.denied}: ${item.label}`);
  }
});

test("native prompt bodies show one localized verdict without raw identifiers", async () => {
  const cases: Array<{ lang: Lang; analysis: ModelDecision; expected: string }> = [
    { lang: "zh", analysis: { verdict: "deny_offtask", reason: "deny_offtask" }, expected: "决定来源: 模型分析（偏离任务）" },
    { lang: "en", analysis: { verdict: "deny_offtask", reason: "deny_offtask" }, expected: "Decision source: model analysis (off-task)" },
    {
      lang: "en",
      analysis: { verdict: "deny_severe", reason: "Native classifier selected deny_severe", protocol: "native" } as ModelDecision,
      expected: "Decision source: model analysis (severe risk)",
    },
  ];
  for (const item of cases) {
    const h = makeHarness({ mode: "auto", autoOnBlock: "prompt" }, { lang: item.lang, analyzeResult: item.analysis });
    const result = await run(BashToolGate, h, { command: "git push -f" });
    const body = h.calls.bodies[0];
    assert.equal(body.split(item.expected).length - 1, 1);
    assert.ok(!body.includes("deny_offtask"));
    assert.ok(!body.includes("Native classifier selected"));
    assert.ok(!body.includes("Verdict:"));
    assert.ok(!body.includes("Reason:"));
    assert.equal(code(result), "DENY");
  }
});

test("auto prompt uses one-time uncached prompts for deny and no verdict", async () => {
  for (const analysis of [null, { verdict: "deny_offtask", reason: "outside task" } as ModelDecision]) {
    const h = makeHarness({ mode: "auto", autoOnBlock: "prompt" }, { analyzeResult: analysis });
    h.selectResult = h.deps.t.allowOnce;
    const result = await run(BashToolGate, h, { command: "git push -f" });
    assert.equal(result.content[0].text, "native-run");
    assert.equal(h.calls.dialogs, 1);
    assert.equal(h.calls.session + h.calls.permanent, 0);
  }
});

test("promptOnBlock evaluates model veto before reading allowlist", async () => {
  const h = makeHarness(
    { mode: "auto", autoOnBlock: "prompt" },
    { isAllowed: true, analyzeResult: { verdict: "deny_severe", reason: "severe" } },
  );
  h.selectResult = h.deps.t.allowOnce;
  await run(BashToolGate, h, { command: "git push -f" });
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.allowChecks, 0);
  assert.equal(h.calls.dialogs, 1);
});

test("interactive remembered approvals avoid repeat prompts", async () => {
  const h = makeHarness();
  h.selectResult = h.deps.t.sessionAllow;
  const params = { command: "git push -f" };
  await run(BashToolGate, h, params);
  await run(BashToolGate, h, params);
  assert.equal(h.calls.dialogs, 1);
  assert.equal(h.calls.session, 1);
  assert.equal(h.calls.delegate, 2);
});

test("rewrite is granted once then denied in auto block mode with no dialogs", async () => {
  const h = makeHarness({ mode: "auto" }, { analyzeResult: { verdict: "rewrite", reason: "too broad", rewrite_hint: "Use the exact path" } });
  const params = { command: "rm -rf ./dist" };
  const first = await run(BashToolGate, h, params);
  const second = await run(BashToolGate, h, params);
  assert.equal(code(first), "REWRITE");
  assert.equal(code(second), "DENY");
  assert.equal(second.details && typeof second.details === "object" && "reason" in second.details ? second.details.reason : undefined, "rewrite_limit");
  assert.equal(h.calls.dialogs, 0);
});

test("repeated rewrite prompts once in auto prompt mode", async () => {
  const h = makeHarness({ mode: "auto", autoOnBlock: "prompt" }, { analyzeResult: { verdict: "rewrite", reason: "too broad", rewrite_hint: "Use the exact path" } });
  h.selectResult = h.deps.t.allowOnce;
  const params = { command: "rm -rf ./dist" };
  assert.equal(code(await run(BashToolGate, h, params)), "REWRITE");
  assert.equal((await run(BashToolGate, h, params)).content[0].text, "native-run");
  assert.equal(h.calls.dialogs, 1);
  assert.equal(h.calls.session + h.calls.permanent, 0);
  assert.equal(code(await run(BashToolGate, h, params)), "REWRITE", "manual allow resets the command rewrite chain");
});

test("unattended autoInHeadless=false fails before model", async () => {
  const h = makeHarness({ mode: "auto" }, { hasUI: false });
  const result = await run(BashToolGate, h, { command: "git push -f" });
  assert.equal(code(result), "NEEDS_APPROVAL");
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.dialogs, 0);
  assert.deepEqual(h.calls.notifications, []);
});

test("worker markers never open a dialog even with hasUI", async () => {
  for (const values of [{ OMP_UNATTENDED: "1" }, { OMP_SESSION_ROLE: "worker" }, { ORCA_DISPATCH_ID: "dispatch" }, { ORCA_TASK_ID: "task" }]) {
    await withEnvironment(values, async () => {
      const h = makeHarness({ mode: "auto", autoOnBlock: "prompt" });
      const result = await run(BashToolGate, h, { command: "git push -f" });
      assert.equal(code(result), "NEEDS_APPROVAL");
      assert.equal(h.calls.dialogs, 0);
      assert.equal(h.calls.analyze, 0);
    });
  }
});

test("unattended autoInHeadless=true uses model without prompts", async () => {
  const allowed = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
  assert.equal((await run(BashToolGate, allowed, { command: "git push -f" })).content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.dialogs, 0);
  const denied = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false, analyzeResult: { verdict: "deny_severe", reason: "severe" } });
  assert.equal(code(await run(BashToolGate, denied, { command: "git push -f" })), "DENY");
});

const strictWriteCases = [
  { gate: BashToolGate, params: { command: "touch /data/sre-bsj/.smoke" } },
  { gate: BashToolGate, params: { command: "echo x > /data/sre-bsj/.smoke" } },
  { gate: BashToolGate, params: { command: "cp /tmp/source /data/sre-bsj/.smoke" } },
  { gate: BashToolGate, params: { command: "mv /data/sre-bsj/source /tmp/destination" } },
  { gate: BashToolGate, params: { command: "cat <<EOF > /data/sre-bsj/.smoke\nx\nEOF" } },
  { gate: EvalToolGate, params: { language: "js", code: "await write('/data/sre-bsj/.smoke', 'x')" } },
  { gate: EvalToolGate, params: { language: "js", code: "Bun.spawn(['touch', '/data/sre-bsj/.smoke'])" } },
  { gate: EvalToolGate, params: { language: "py", code: "!touch /data/sre-bsj/.smoke" } },
  { gate: EvalToolGate, params: { language: "py", code: "!cd $D\n!touch /data/sre-bsj/.smoke" } },
] as const;

test("strictPaths requires one-time attended confirmation in auto block mode", async () => {
  const cases = strictWriteCases;
  for (const item of cases) {
    const allowed = makeHarness(
      { mode: "auto", autoOnBlock: "block", strictPaths: ["/data/sre-bsj"] },
      { isAllowed: true },
    );
    allowed.selectResult = allowed.deps.t.allowOnce;
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = await run(item.gate, allowed, item.params);
      assert.equal(result.content[0].text, "native-run", item.gate.name);
    }
    assert.equal(allowed.calls.dialogs, 2, item.gate.name);
    assert.equal(allowed.calls.analyze, 0, item.gate.name);
    assert.equal(allowed.calls.allowChecks, 0, item.gate.name);
    assert.equal(allowed.calls.session + allowed.calls.permanent, 0, item.gate.name);

    const denied = makeHarness({ mode: "auto", autoOnBlock: "block", strictPaths: ["/data/sre-bsj"] });
    denied.selectResult = denied.deps.t.deny;
    const result = await run(item.gate, denied, item.params);
    assert.equal(code(result), "DENY", item.gate.name);
    assert.equal(denied.calls.dialogs, 1, item.gate.name);
    assert.equal(denied.calls.analyze, 0, item.gate.name);
    assert.equal(denied.calls.delegate, 0, item.gate.name);
  }
});

test("dynamic strictPathHint targets keep their existing L3 behavior", async () => {
  const dynamicBash = makeHarness({ mode: "auto", strictPaths: ["/data/sre-bsj"] });
  const bashReviewed = await run(BashToolGate, dynamicBash, { command: "cd /data/sre-bsj && touch \"$TARGET\"" });
  assert.equal(bashReviewed.content[0].text, "native-run");
  assert.equal(dynamicBash.calls.analyze, 1);
  assert.equal(dynamicBash.calls.dialogs, 0);
  assert.ok(dynamicBash.calls.logs.some((line) => line.includes("strictPaths (untrusted review hint)")));

  const dynamic = makeHarness({ mode: "auto", strictPaths: ["/data/sre-bsj"] });
  const reviewed = await run(EvalToolGate, dynamic, { language: "js", code: "await write(target, 'x')" });
  assert.equal(reviewed.content[0].text, "native-run");
  assert.equal(dynamic.calls.analyze, 1);
  assert.equal(dynamic.calls.dialogs, 0);
});

test("strictPaths fail closed without an attended UI before model or memory", async () => {
  const cases = strictWriteCases;
  const environments = [
    undefined,
    { OMP_UNATTENDED: "1" },
    { OMP_SESSION_ROLE: "worker" },
    { ORCA_DISPATCH_ID: "dispatch" },
    { ORCA_TASK_ID: "task" },
  ];
  for (const item of cases) {
    for (const environment of environments) {
      await withEnvironment(environment ?? {}, async () => {
        const h = makeHarness(
          { mode: "auto", autoOnBlock: "block", autoInHeadless: true, strictPaths: ["/data/sre-bsj"] },
          { hasUI: environment === undefined ? false : true, isAllowed: true },
        );
        const result = await run(item.gate, h, item.params);
        assert.equal(code(result), "NEEDS_APPROVAL", `${item.gate.name}: ${JSON.stringify(environment)}`);
        assert.equal(h.calls.dialogs, 0, item.gate.name);
        assert.equal(h.calls.analyze, 0, item.gate.name);
        assert.equal(h.calls.allowChecks, 0, item.gate.name);
        assert.equal(h.calls.delegate, 0, item.gate.name);
      });
    }
  }
});

test("true L1 rules still hard-block operations that also touch strictPaths", async () => {
  const cases = [
    {
      gate: BashToolGate,
      params: { command: "touch /data/sre-bsj/.smoke; echo x > /etc/passwd" },
    },
    {
      gate: EvalToolGate,
      params: { language: "js", code: "await write('/data/sre-bsj/.smoke', 'x'); await write('/etc/passwd', 'x')" },
    },
    {
      gate: BashToolGate,
      params: { command: "touch /data/sre-bsj/.smoke; echo x > /dev/loop0" },
    },
    {
      gate: EvalToolGate,
      params: { language: "js", code: "await write('/data/sre-bsj/.smoke', 'x'); await write('/dev/loop0', 'x')" },
    },
  ] as const;
  for (const item of cases) {
    const h = makeHarness({ mode: "auto", strictPaths: ["/data/sre-bsj", "/etc", "/dev"] }, { isAllowed: true });
    const result = await run(item.gate, h, item.params);
    assert.equal(code(result), "HARD_BLOCK", item.gate.name);
    assert.equal(h.calls.dialogs, 0, item.gate.name);
    assert.equal(h.calls.analyze, 0, item.gate.name);
    assert.equal(h.calls.allowChecks, 0, item.gate.name);
    assert.equal(h.calls.delegate, 0, item.gate.name);
  }
});

test("a root strictPath contains descendants for Bash and Eval", async () => {
  const cases = [
    { gate: BashToolGate, params: { command: "touch /tmp/root-strict-smoke" } },
    { gate: EvalToolGate, params: { language: "js", code: "await write('/tmp/root-strict-smoke', 'x')" } },
  ] as const;
  for (const item of cases) {
    const attended = makeHarness({ mode: "auto", strictPaths: ["/"] });
    attended.selectResult = attended.deps.t.allowOnce;
    const allowed = await run(item.gate, attended, item.params);
    assert.equal(allowed.content[0].text, "native-run", item.gate.name);
    assert.equal(attended.calls.dialogs, 1, item.gate.name);
    assert.equal(attended.calls.analyze, 0, item.gate.name);

    const headless = makeHarness(
      { mode: "auto", autoInHeadless: true, strictPaths: ["/"] },
      { hasUI: false, isAllowed: true },
    );
    const blocked = await run(item.gate, headless, item.params);
    assert.equal(code(blocked), "NEEDS_APPROVAL", item.gate.name);
    assert.equal(headless.calls.dialogs, 0, item.gate.name);
    assert.equal(headless.calls.analyze, 0, item.gate.name);
    assert.equal(headless.calls.allowChecks, 0, item.gate.name);
  }
});

test("protected Eval writes are uncacheable and fail closed unattended", async () => {
  const auto = makeHarness({ mode: "auto" });
  auto.selectResult = auto.deps.t.allowOnce;
  const result = await run(EvalToolGate, auto, { language: "js", code: "await write('.env', 'secret')" });
  assert.equal(result.content[0].text, "native-run");
  assert.equal(auto.calls.session + auto.calls.permanent, 0);
  assert.equal(auto.calls.dialogs, 1);
  assert.equal(auto.calls.analyze, 0);

  const headless = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
  const blocked = await run(EvalToolGate, headless, { language: "js", code: "await write('.env', 'secret')" });
  assert.equal(code(blocked), "NEEDS_APPROVAL");
  assert.equal(headless.calls.analyze, 0);
  assert.equal(headless.calls.dialogs, 0);
});

test("unattended gates run before remembered decisions", async () => {
  const headless = makeHarness({ mode: "auto", autoInHeadless: false }, { hasUI: false, isAllowed: true });
  const blocked = await run(BashToolGate, headless, { command: "echo $(touch /tmp/cache-gate)" });
  assert.equal(code(blocked), "NEEDS_APPROVAL");
  assert.equal(headless.calls.allowChecks, 0);
  assert.equal(headless.calls.analyze, 0);

  const protectedWrite = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false, isAllowed: true });
  const protectedResult = await run(BashToolGate, protectedWrite, { command: "echo x > .env" });
  assert.equal(code(protectedResult), "NEEDS_APPROVAL");
  assert.equal(protectedWrite.calls.allowChecks, 0);
  assert.equal(protectedWrite.calls.analyze, 0);

  const remembered = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false, isAllowed: true });
  const allowed = await run(BashToolGate, remembered, { command: "echo $(touch /tmp/cache-allowed)" });
  assert.equal(allowed.content[0].text, "native-run");
  assert.equal(remembered.calls.allowChecks, 1);
});

test("unknown cwd still checks absolute strict targets and only hints for relative writes", async () => {
  const absolute = makeHarness({ mode: "auto", autoInHeadless: true, strictPaths: ["/data/sre-bsj"] }, { hasUI: false });
  const blocked = await run(BashToolGate, absolute, { command: "cd \"$UNKNOWN\" && touch /data/sre-bsj/.smoke" });
  assert.equal(code(blocked), "NEEDS_APPROVAL");
  assert.equal(absolute.calls.analyze, 0);
  assert.equal(absolute.calls.dialogs, 0);

  const relative = makeHarness({ mode: "auto", autoInHeadless: true, strictPaths: ["/data/sre-bsj"] }, { hasUI: false });
  const reviewed = await run(BashToolGate, relative, { command: "cd \"$UNKNOWN\" && touch .smoke" });
  assert.equal(reviewed.content[0].text, "native-run");
  assert.equal(relative.calls.analyze, 1);
});

test("Eval checks confirmed writes even when the same cell has a dynamic write", async () => {
  const h = makeHarness({ mode: "auto", strictPaths: ["/data/sre-bsj"] });
  h.selectResult = h.deps.t.allowOnce;
  const result = await run(EvalToolGate, h, {
    language: "js",
    code: "await write(target, 'x'); await write('/data/sre-bsj/.smoke', 'x')",
  });
  assert.equal(result.content[0].text, "native-run");
  assert.equal(h.calls.dialogs, 1);
  assert.equal(h.calls.analyze, 0);
});

test("Eval semantic candidates resolve symlinks before parent traversal", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-eval-symlink-"));
  try {
    const strict = path.join(root, "strict");
    const nested = path.join(strict, "nested");
    fs.mkdirSync(nested, { recursive: true });
    const alias = path.join(root, "alias");
    fs.symlinkSync(nested, alias, "dir");
    const target = `${alias}/../.smoke`;
    const h = makeHarness({ mode: "auto", strictPaths: [strict] });
    h.selectResult = h.deps.t.allowOnce;
    const result = await run(EvalToolGate, h, { language: "js", code: `await write(${JSON.stringify(target)}, 'x')` });
    assert.equal(result.content[0].text, "native-run");
    assert.equal(h.calls.dialogs, 1);
    assert.equal(h.calls.analyze, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("Eval chdir resolves symlinks before parent traversal", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-eval-chdir-"));
  try {
    const strict = path.join(root, "strict");
    const nested = path.join(strict, "nested");
    fs.mkdirSync(nested, { recursive: true });
    const alias = path.join(root, "alias");
    fs.symlinkSync(nested, alias, "dir");
    const destination = `${alias}/..`;
    const h = makeHarness({ mode: "auto", strictPaths: [strict] });
    h.selectResult = h.deps.t.allowOnce;
    const result = await run(EvalToolGate, h, {
      language: "js",
      code: `process.chdir(${JSON.stringify(destination)}); await write('.smoke', 'x')`,
    });
    assert.equal(result.content[0].text, "native-run");
    assert.equal(h.calls.dialogs, 1);
    assert.equal(h.calls.analyze, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("Bash explicit protected writes fail closed unattended including output options", async () => {
  for (const command of ["echo x > .git/config", "sort -o .git/config input", "mv .env /tmp/protected-source-moved"]) {
    const h = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
    const result = await run(BashToolGate, h, { command });
    assert.equal(code(result), "NEEDS_APPROVAL", command);
    assert.equal(h.calls.analyze, 0, command);
    assert.equal(h.calls.dialogs, 0, command);
  }
});

test("self privilege Eval writes hard block without model", async () => {
  const h = makeHarness({ mode: "auto" });
  const result = await run(EvalToolGate, h, { language: "js", code: "await write('smart-approve.custom.json', '{}')" });
  assert.equal(code(result), "HARD_BLOCK");
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.dialogs, 0);
});

test("Eval system credential writes hard block without model", async () => {
  for (const source of [
    "await write('/etc/hosts', 'x')",
    "await write('/etc/gshadow', 'x')",
    "await write('/proc/sys/example', 'x')",
  ]) {
    const h = makeHarness({ mode: "auto" });
    const result = await run(EvalToolGate, h, { language: "js", code: source });
    assert.equal(code(result), "HARD_BLOCK", source);
    assert.equal(h.calls.analyze, 0, source);
    assert.equal(h.calls.dialogs, 0, source);
  }
});

test("abort during interactive prompt neither executes nor remembers", async () => {
  const h = makeHarness();
  const controller = new AbortController();
  h.ctx.ui.select = async () => { controller.abort(); return h.deps.t.sessionAllow; };
  const result = await run(BashToolGate, h, { command: "git push -f" }, controller.signal);
  assert.equal(result.content[0].text, "(aborted)");
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.calls.session + h.calls.permanent, 0);
});

test("all eight decisions write matching audit records and follow the toast contract", async () => {
  const scenarios: Array<{
    expected: DecisionRecord["decision"];
    runScenario: () => Promise<{ h: TestHarness; result: AgentToolResult }>;
    warning: boolean;
    verify: (record: DecisionRecord, result: AgentToolResult) => void;
  }> = [
    {
      expected: "allowlist", warning: false,
      runScenario: async () => {
        const h = makeHarness({}, { isAllowed: true });
        return { h, result: await run(BashToolGate, h, { command: "git push -f" }) };
      },
      verify: (record) => assert.equal(record.verdict, undefined),
    },
    {
      expected: "allow", warning: false,
      runScenario: async () => {
        const h = makeHarness({ mode: "auto" });
        return { h, result: await run(BashToolGate, h, { command: "git push -f" }) };
      },
      verify: (record) => {
        assert.equal(record.reason, "authorized test operation");
        assert.equal(record.verdict, "allow");
      },
    },
    {
      expected: "rewrite", warning: false,
      runScenario: async () => {
        const h = makeHarness({ mode: "auto" }, { analyzeResult: {
          verdict: "rewrite", reason: "too broad", rewrite_hint: "Use the exact path",
        } });
        return { h, result: await run(BashToolGate, h, { command: "rm -rf ./dist" }) };
      },
      verify: (record) => {
        assert.equal(record.hint, "Use the exact path");
        assert.equal(record.verdict, "rewrite");
      },
    },
    {
      expected: "deny", warning: true,
      runScenario: async () => {
        const h = makeHarness({ mode: "auto" }, { analyzeResult: {
          verdict: "deny_severe", reason: "severe",
        } });
        return { h, result: await run(BashToolGate, h, { command: "git push -f" }) };
      },
      verify: (record) => {
        assert.equal(record.reason, "deny_severe");
        assert.equal(record.verdict, "deny_severe");
        assert.equal(record.severe, true);
      },
    },
    {
      expected: "hard_block", warning: true,
      runScenario: async () => {
        const h = makeHarness();
        return { h, result: await run(BashToolGate, h, { command: "rm -rf /" }) };
      },
      verify: (record) => assert.equal(record.reason, "Delete root or home"),
    },
    {
      expected: "needs_approval", warning: true,
      runScenario: async () => {
        const h = makeHarness({ interactiveOnBlock: "block" });
        return { h, result: await run(BashToolGate, h, { command: "git push -f" }) };
      },
      verify: (record) => assert.equal(record.reason, "interactive_block"),
    },
    {
      expected: "user_allowed", warning: false,
      runScenario: async () => {
        const h = makeHarness();
        h.selectResult = h.deps.t.sessionAllow;
        return { h, result: await run(BashToolGate, h, { command: "git push -f" }) };
      },
      verify: (record) => assert.equal(record.remember, "session"),
    },
    {
      expected: "user_denied", warning: false,
      runScenario: async () => {
        const h = makeHarness();
        h.selectResult = h.deps.t.deny;
        return { h, result: await run(BashToolGate, h, { command: "git push -f" }) };
      },
      verify: (_record, result) => assert.ok(result.content[0].text.includes("Command: git push -f")),
    },
  ];

  for (const scenario of scenarios) {
    const { h, result } = await scenario.runScenario();
    assert.equal(h.calls.decisions.length, 1, scenario.expected);
    const record = h.calls.decisions[0];
    assert.equal(record.decision, scenario.expected);
    assert.equal(record.v, 1);
    assert.match(record.ts, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal(record.tool, "bash");
    assert.equal(record.cwd, "/work/project");
    assert.equal(record.sessionId, "gate-test-session");
    if (scenario.expected === "hard_block") {
      assert.deepEqual(record.behaviors, ["Delete root or home"]);
    } else {
      assert.equal(record.behaviors, undefined, "generic review placeholders are omitted");
    }
    assert.equal(h.calls.notifications.length, scenario.warning ? 1 : 0, scenario.expected);
    assert.deepEqual(h.calls.notificationLevels, scenario.warning ? ["warning"] : []);
    const logged = h.calls.logs.filter((line) => line.startsWith("decision "))
      .map((line) => JSON.parse(line.slice("decision ".length)) as DecisionRecord);
    assert.deepEqual(logged, [record], scenario.expected);
    scenario.verify(record, result);
  }
});

test("safe and empty subjects pass through without decision records", async () => {
  for (const command of ["git status", "", "   \n\t"]) {
    const h = makeHarness({ mode: "auto" });
    const result = await run(BashToolGate, h, { command });
    assert.equal(result.content[0].text, command.trim() ? "native-run" : "(no command)");
    assert.deepEqual(h.calls.decisions, []);
    assert.equal(h.calls.logs.some((line) => line.startsWith("decision ")), false);
    assert.deepEqual(h.calls.notifications, []);
  }
});

test("decision sink failures never change model approval", async () => {
  const missing = makeHarness({ mode: "auto" });
  missing.deps.pi = undefined;
  assert.equal((await run(BashToolGate, missing, { command: "git push -f" })).content[0].text, "native-run");
  assert.equal(missing.calls.logs.filter((line) => line.startsWith("decision ")).length, 1);

  const throwingAppend = makeHarness({ mode: "auto" });
  throwingAppend.deps.pi = { appendEntry: () => { throw new Error("session unavailable"); } };
  assert.equal((await run(BashToolGate, throwingAppend, { command: "git push -f" })).content[0].text, "native-run");
  assert.equal(throwingAppend.calls.logs.filter((line) => line.startsWith("decision ")).length, 1);

  const throwingLog = makeHarness({ mode: "auto" });
  throwingLog.deps.logger.log = (message) => {
    if (message.startsWith("decision ")) throw new Error("disk full");
  };
  assert.equal((await run(BashToolGate, throwingLog, { command: "git push -f" })).content[0].text, "native-run");
  assert.equal(throwingLog.calls.decisions.length, 1);
});

test("hard blocks and approval requirements use compact localized warnings", async () => {
  for (const lang of ["zh", "en"] as const) {
    const hard = makeHarness({}, { lang });
    await run(BashToolGate, hard, { command: "rm -rf /" });
    assert.deepEqual(hard.calls.notifications, [lang === "zh"
      ? "[smart-approve] 删除根目录或家目录 · rm -rf /"
      : "[smart-approve] Delete root or home · rm -rf /"]);

    const approval = makeHarness({ interactiveOnBlock: "block" }, { lang });
    await run(BashToolGate, approval, { command: "git push -f" });
    assert.deepEqual(approval.calls.notifications, [lang === "zh"
      ? "[smart-approve] 交互策略阻断 · git push -f"
      : "[smart-approve] Blocked by interactive policy · git push -f"]);
  }
});
