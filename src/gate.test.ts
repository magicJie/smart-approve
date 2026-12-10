/**
 * ToolGate template-method branch matrix, exercised through the real
 * BashToolGate and EvalToolGate classes with stubbed collaborators.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import type { ExtensionCtx, AgentToolResult, HostToolInfo, RiskAnalysis } from "./types.ts";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { getI18n } from "./i18n.ts";
import type { Lang } from "./i18n.ts";
import { AutoDecisionPolicy } from "./policy.ts";
import type { SmartApproveConfig } from "./config.ts";
import { BashToolGate, UNRESOLVED_CWD } from "./bash-tool.ts";
import { EvalToolGate } from "./eval-tool.ts";
import { configureAutoAllow } from "./behaviors.ts";
import type { GateDeps, ToolGate } from "./gate.ts";

function makeConfig(overrides: Partial<SmartApproveConfig> = {}): SmartApproveConfig {
  return {
    enabled: true,
    mode: "interactive",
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
    analysisTimeoutMs: 30_000,
    rpcIdleTimeoutMs: 600_000,
    model: "@tiny",
    autoAllowBehaviors: [],
    strictPaths: [],
    ...overrides,
  };
}

interface Calls {
  delegate: number;
  analyze: number;
  allowChecks: number;
  notify: string[];
  session: string[];
  permanent: string[];
  confirmBodies: string[];
  selectBodies: string[];
}

interface Harness {
  deps: GateDeps;
  ctx: ExtensionCtx;
  calls: Calls;
  confirmResult: boolean;
  selectResult: string | number | undefined;
  selectChoices: string[][] | null;
  selectTitle: string | null;
}

interface HarnessOptions {
  hasUI?: boolean;
  isAllowed?: boolean;
  analyzeResult?: RiskAnalysis | null;
  analyzeThrows?: boolean;
  selectThrows?: boolean;
  confirmThrows?: boolean;
  hostTools?: readonly HostToolInfo[];
}

function makeHarness(
  configOverrides: Partial<SmartApproveConfig> = {},
  opts: HarnessOptions = {},
): Harness {
  const config = makeConfig(configOverrides);
  const calls: Calls = {
    delegate: 0,
    analyze: 0,
    allowChecks: 0,
    notify: [],
    session: [],
    permanent: [],
    confirmBodies: [],
    selectBodies: [],
  };
  const remembered = new Set<string>();
  const keyOf = (tool: string, key: string, cwd: string): string => `${tool}:${key}:${cwd}`;
  const harness: Harness = {
    deps: {
      config,
      allowList: {
        isAllowed: (tool: string, key: string, cwd: string) => {
          calls.allowChecks += 1;
          return opts.isAllowed === true || remembered.has(keyOf(tool, key, cwd));
        },
        rememberSession: (tool: string, key: string, cwd: string) => {
          remembered.add(keyOf(tool, key, cwd));
          calls.session.push(`${tool}:${key}:${cwd}`);
        },
        rememberPermanent: (tool: string, key: string, cwd: string) => {
          remembered.add(keyOf(tool, key, cwd));
          calls.permanent.push(`${tool}:${key}:${cwd}`);
        },
      },
      contextGatherer: {
        gather: () => ({ firstUser: null, recentAssistant: [] }),
        format: () => "",
      },
      modelInvoker: {
        analyze: async (): Promise<RiskAnalysis | null> => {
          calls.analyze += 1;
          if (opts.analyzeThrows) throw new Error("model unavailable");
          return opts.analyzeResult === undefined
            ? { risk: "low", recommend: "allow" }
            : opts.analyzeResult;
        },
      },
      policy: new AutoDecisionPolicy(config),
      logger: { log: () => undefined },
      lang: "en" as Lang,
      t: getI18n("en"),
      protectedPathMatcher: {
        isProtected: (filePath: string) => filePath === ".env" || filePath.endsWith("/.env"),
      },
      hostTools: opts.hostTools ? () => opts.hostTools! : undefined,
    },
    ctx: {
      hasUI: opts.hasUI ?? true,
      cwd: "/work/project",
      ui: {
        confirm: async (title: string, body: string) => {
          calls.confirmBodies.push(title + "\n\n" + body);
          if (opts.confirmThrows) throw new Error("dialog cancelled");
          return harness.confirmResult;
        },
        select: async (title: string, choices: string[]) => {
          harness.selectChoices = [choices];
          harness.selectTitle = title;
          calls.selectBodies.push(title);
          if (opts.selectThrows) throw new Error("dialog timed out");
          return harness.selectResult;
        },
        setStatus: () => undefined,
        notify: (msg: string) => {
          calls.notify.push(msg);
        },
      },
      invokeTool: async () => {
        calls.delegate += 1;
        return { content: [{ type: "text", text: "native-run" }] };
      },
    },
    calls,
    confirmResult: true,
    selectResult: undefined,
    selectChoices: null,
    selectTitle: null,
  };
  return harness;
}

function run(
  gate: new (deps: GateDeps) => ToolGate,
  h: Harness,
  params: unknown,
  signal?: AbortSignal,
): Promise<AgentToolResult> {
  return new gate(h.deps).execute(params, signal, undefined, h.ctx);
}

async function withEnvironment<T>(
  values: Record<string, string | undefined>,
  action: () => Promise<T>,
): Promise<T> {
  const previous = Object.fromEntries(Object.keys(values).map((key) => [key, process.env[key]]));
  for (const [key, value] of Object.entries(values)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    return await action();
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

function blockedLabel(r: AgentToolResult): string {
  const m = r.content[0].text.match(/^Blocked: (.+)\n/);
  assert.ok(m, `no Blocked label in: ${r.content[0].text}`);
  return m[1];
}

function reasonOf(r: AgentToolResult): unknown {
  if (r.details && typeof r.details === "object" && "reason" in r.details) {
    return r.details.reason;
  }
  return undefined;
}

function codeOf(r: AgentToolResult): unknown {
  if (r.details && typeof r.details === "object" && "code" in r.details) {
    return r.details.code;
  }
  return undefined;
}

function assertNeedsApproval(r: AgentToolResult, reason: string): void {
  assert.equal(codeOf(r), "NEEDS_APPROVAL");
  assert.equal(reasonOf(r), reason);
  const details = r.details;
  assert.ok(details !== null && typeof details === "object");
  assert.equal("blocked" in details ? details.blocked : undefined, true);
  assert.ok("behaviors" in details && Array.isArray(details.behaviors));
  assert.match(r.content[0].text, /external terminal/i);
}

// ── BashToolGate ─────────────────────────────────────────────────────

test("bash: safe command delegates with zero analysis", async () => {
  const h = makeHarness();
  const r = await run(BashToolGate, h, { command: "ls -la" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.analyze, 0);
});

test("bash: empty command returns (no command) without delegating", async () => {
  const h = makeHarness();
  const r = await run(BashToolGate, h, { command: "   " });
  assert.equal(r.content[0].text, "(no command)");
  assert.equal(h.calls.delegate, 0);
});

test("bash: tilde cwd expands before sensitive-directory analysis", async () => {
  const h = makeHarness();
  const r = await run(BashToolGate, h, { command: "ls", cwd: "~/.ssh" });
  assert.equal(r.isError, true);
  assert.equal(h.calls.delegate, 0);

  const viaCd = makeHarness();
  const cdResult = await run(BashToolGate, viaCd, { command: "cd ~/.ssh && ls" });
  assert.equal(cdResult.isError, true);
  assert.equal(viaCd.calls.delegate, 0);
});

test("bash: $HOME and ${HOME} cwd forms expand before analysis", async () => {
  for (const cwd of ["$HOME/.ssh", "${HOME}/.ssh"]) {
    const h = makeHarness();
    const r = await run(BashToolGate, h, { command: "ls", cwd });
    assert.equal(r.isError, true, `cwd ${cwd}`);
    assert.equal(h.calls.delegate, 0);
  }

  const viaCd = makeHarness();
  const quoted = await run(BashToolGate, viaCd, { command: 'cd "$HOME/.ssh" && ls' });
  assert.equal(quoted.isError, true);
  assert.equal(viaCd.calls.delegate, 0);
});

test("bash: only the first leading cd target determines the effective cwd", async () => {
  const h = makeHarness();
  const r = await run(BashToolGate, h, { command: "cd /etc && echo safe && touch marker" });
  assert.equal(r.isError, true);
  assert.equal(h.calls.delegate, 0);

  const inside = makeHarness();
  const allowed = await run(BashToolGate, inside, {
    command: "cd / && echo safe && touch marker",
  });
  assert.equal(allowed.content[0].text, "native-run");
  assert.equal(inside.calls.delegate, 1);

  const commented = makeHarness();
  const commentedResult = await run(BashToolGate, commented, {
    command: "# change directory\ncd /etc && echo safe",
  });
  assert.equal(commentedResult.isError, true);
  assert.equal(commented.calls.delegate, 0);
});

test("bash: literal cd segments entering sensitive directories are reviewable", async () => {
  for (const command of [
    "cd /etc; touch marker",
    "cd /tmp && cd /etc && touch marker",
    "cd -P /etc && touch marker",
    "cd -LP /etc && touch marker",
    "cd -- /etc && touch marker",
  ]) {
    const h = makeHarness();
    h.selectResult = h.deps.t.allowOnce;
    const r = await run(BashToolGate, h, { command });
    assert.equal(r.content[0].text, "native-run", command);
    assert.equal(h.calls.delegate, 1, command);
  }

  // Denied reviewable cd still blocks.
  const denied = makeHarness();
  const deniedResult = await run(BashToolGate, denied, {
    command: "cd /etc; touch marker",
  });
  assert.equal(deniedResult.isError, true);
  assert.equal(denied.calls.delegate, 0);

  // A literal, non-sensitive cd followed by `;` should not demand confirmation.
  const safe = makeHarness();
  const safeResult = await run(BashToolGate, safe, {
    command: "cd /; touch marker",
  });
  assert.equal(safeResult.content[0].text, "native-run");
  assert.equal(safe.calls.delegate, 1);
});

test("bash: escaped HOME is unresolved, while single-quoted HOME stays literal", async () => {
  const literalHomeDir = fs.mkdtempSync(path.join(os.homedir(), ".smart-approve-literal-home-"));
  const literalTarget = path.join(literalHomeDir, "$HOME");
  fs.mkdirSync(literalTarget);
  try {
    const literalHome = makeHarness();
    const literal = await run(BashToolGate, literalHome, {
      command: `cd '${literalTarget}' && echo safe`,
    });
    assert.equal(literal.content[0].text, "native-run");
    assert.equal(literalHome.calls.delegate, 1);
  } finally {
    fs.rmSync(literalHomeDir, { recursive: true, force: true });
  }

  const escapedHome = makeHarness({}, { hasUI: false, isAllowed: true });
  const denied = await run(BashToolGate, escapedHome, {
    command: "cd \\$HOME/.ssh && echo safe",
  });
  assert.equal(denied.isError, true);
  assertNeedsApproval(denied, "no-ui");
  assert.equal(escapedHome.calls.delegate, 0);
});

test("bash: symlinked cwd aliases are canonicalized before sensitivity analysis", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-cwd-link-"));
  const alias = path.join(dir, "etc-link");
  fs.symlinkSync("/etc", alias, "dir");
  try {
    const h = makeHarness();
    const r = await run(BashToolGate, h, { command: "ls", cwd: alias });
    assert.equal(r.isError, true);
    assert.equal(h.calls.delegate, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("bash: unresolved dynamic cwd is model-reviewed but never remembered", async () => {
  const command = 'cd "$WORKING_DIR" && echo safe';
  const interactive = makeHarness();
  interactive.selectResult = "Allow once";
  const confirmed = await run(BashToolGate, interactive, { command });
  // Success delegates and returns the native result, whose isError is optional.
  assert.notEqual(confirmed.isError, true, confirmed.content[0].text);
  assert.equal(interactive.calls.analyze, 1);
  assert.equal(interactive.calls.delegate, 1);
  // Unresolved cwd is not a stable memory key: one-time choices only.
  assert.deepEqual(interactive.selectChoices?.[0], ["Allow once", "Deny"]);
  assert.equal(interactive.calls.session.length, 0);
  assert.match(interactive.calls.selectBodies[0], /cannot be resolved without running the shell/);
  assert.match(interactive.calls.selectBodies[0], /Decision source: model analysis/);

  const deniedHarness = makeHarness();
  deniedHarness.confirmResult = false;
  const denied = await run(BashToolGate, deniedHarness, { command });
  assert.equal(denied.isError, true);
  assert.equal(deniedHarness.calls.delegate, 0);

  // Remembered approvals must not turn an unresolved cwd into a safe path.
  const headless = makeHarness({}, { hasUI: false, isAllowed: true });
  const blocked = await run(BashToolGate, headless, { command });
  assert.equal(blocked.isError, true);
  assertNeedsApproval(blocked, "no-ui");
  assert.equal(headless.calls.analyze, 0);
  assert.equal(headless.calls.delegate, 0);

  const dynamicParam = makeHarness({}, { hasUI: false });
  const deniedParam = await run(BashToolGate, dynamicParam, { command: "ls", cwd: "$WORKING_DIR" });
  assert.equal(deniedParam.isError, true);
  assertNeedsApproval(deniedParam, "no-ui");
  assert.equal(dynamicParam.calls.delegate, 0);
});

test("bash: auto mode lets the model resolve confirmation-required commands", async () => {
  const command = 'cd "$WORKING_DIR" && echo safe';

  // verdict=allow: auto-allows without a dialog (source=model).
  const allowed = makeHarness({ mode: "auto" });
  const allowedResult = await run(BashToolGate, allowed, { command });
  assert.equal(allowedResult.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);
  assert.equal(allowed.calls.confirmBodies.length, 0);
  assert.equal(allowed.selectChoices, null);
  assert.match(allowed.calls.notify[0], /Auto-allowed/);

  // verdict=block: still asks the human; the model analysis is evidence.
  const blocked = makeHarness(
    { mode: "auto" },
    { analyzeResult: { risk: "high", recommend: "allow" } },
  );
  blocked.selectResult = "Allow once";
  const reviewed = await run(BashToolGate, blocked, { command });
  assert.equal(reviewed.content[0].text, "native-run");
  assert.equal(blocked.calls.delegate, 1);
  assert.equal(blocked.calls.selectBodies.length, 1);
  assert.match(blocked.calls.selectBodies[0], /Risk: high/);
  assert.match(blocked.calls.selectBodies[0], /Decision source: model analysis/);

  const vetoed = makeHarness(
    { mode: "auto" },
    { analyzeResult: { risk: "high", recommend: "deny" } },
  );
  vetoed.confirmResult = false;
  const denied = await run(BashToolGate, vetoed, { command });
  assert.equal(denied.isError, true);
  assert.equal(vetoed.calls.selectBodies.length, 1);
  assert.equal(vetoed.calls.delegate, 0);

  // No usable verdict: even though unresolved cwd is deny-tier,
  // confirmation-required operations fall back to the human (plan A) —
  // the user keeps the decision entry point.
  const noVerdict = makeHarness({ mode: "auto" }, { analyzeResult: null });
  noVerdict.selectResult = "Allow once";
  const noVerdictResult = await run(BashToolGate, noVerdict, { command });
  assert.equal(noVerdictResult.content[0].text, "native-run");
  assert.equal(noVerdict.calls.selectBodies.length, 1);
  assert.match(noVerdict.calls.selectBodies[0], /no usable model verdict/);
  assert.equal(noVerdict.calls.delegate, 1);

  const noVerdictDenied = makeHarness({ mode: "auto" }, { analyzeResult: null });
  noVerdictDenied.confirmResult = false;
  const noVerdictDeniedResult = await run(BashToolGate, noVerdictDenied, { command });
  assert.equal(noVerdictDeniedResult.isError, true);
  assert.equal(noVerdictDenied.calls.selectBodies.length, 1);
  assert.equal(noVerdictDenied.calls.delegate, 0);

  // No verdict + behavioral deny tier on a confirmation-required command
  // (unterminated heredoc + force-push): still falls back to the user.
  const denyTier = makeHarness({ mode: "auto" }, { analyzeResult: null });
  const denyTierResult = await run(BashToolGate, denyTier, {
    command: "cat <<EOF\nnever closed\ngit push --force origin main",
  });
  assert.equal(denyTierResult.isError, true);
  assert.equal(denyTier.calls.selectBodies.length, 1);
  assert.equal(denyTier.calls.delegate, 0);
  assert.notEqual(reasonOf(denyTierResult), "deny-tier");

  // An allow verdict overrides the deny tier only through the model path.
  const denyTierAllowed = makeHarness({ mode: "auto" });
  const denyTierAllowedResult = await run(BashToolGate, denyTierAllowed, {
    command: 'cd "$WORKING_DIR" && git push --force origin main',
  });
  assert.equal(denyTierAllowedResult.content[0].text, "native-run");
  assert.equal(denyTierAllowed.calls.analyze, 1);
  assert.equal(denyTierAllowed.calls.delegate, 1);
  assert.equal(denyTierAllowed.calls.confirmBodies.length, 0);
  assert.equal(denyTierAllowed.selectChoices, null);
  assert.match(denyTierAllowed.calls.notify[0], /Auto-allowed/);
});

test("bash: worker UI with autoInHeadless=false blocks before model analysis", async () => {
  await withEnvironment({ OMP_SESSION_ROLE: "worker" }, async () => {
    const h = makeHarness({ mode: "auto", autoInHeadless: false });
    const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
    assert.equal(r.isError, true);
    assert.equal(codeOf(r), "NEEDS_APPROVAL");
    assert.equal(h.calls.analyze, 0);
    assert.equal(h.calls.delegate, 0);
    assert.equal(h.calls.selectBodies.length, 0);
  });
});

test("bash and eval use effective attended state for shutdown confirmation", async () => {
  await withEnvironment({ OMP_SESSION_ROLE: "worker" }, async () => {
    const bash = makeHarness({ mode: "auto", autoInHeadless: true });
    const bashResult = await run(BashToolGate, bash, { command: "shutdown -h now" });
    assert.equal(codeOf(bashResult), "NEEDS_APPROVAL");
    assert.equal(bash.calls.analyze, 0);
    assert.equal(bash.calls.delegate, 0);

    const evaluation = makeHarness({ mode: "auto", autoInHeadless: true });
    const evalResult = await run(EvalToolGate, evaluation, {
      language: "js",
      code: "await Bun.$`shutdown -h now`",
    });
    assert.equal(codeOf(evalResult), "NEEDS_APPROVAL");
    assert.equal(evaluation.calls.analyze, 0);
    assert.equal(evaluation.calls.delegate, 0);
  });
});

test("bash: every unattended marker blocks model vetoes without a dialog", async () => {
  for (const values of [
    { OMP_UNATTENDED: "1" },
    { OMP_SESSION_ROLE: "worker" },
    { ORCA_DISPATCH_ID: "ctx-test" },
    { ORCA_TASK_ID: "task-test" },
  ]) {
    await withEnvironment(values, async () => {
      const h = makeHarness(
        { mode: "auto", autoInHeadless: true, autoOnBlock: "prompt" },
        { analyzeResult: { risk: "low", recommend: "deny", summary: "model veto" } },
      );
      const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
      assert.equal(r.isError, true);
      assert.equal(h.calls.confirmBodies.length, 0);
      assert.equal(h.calls.selectBodies.length, 0);
      assert.equal(h.calls.delegate, 0);
      assert.deepEqual(r.details, {
        blocked: true,
        code: "NEEDS_APPROVAL",
        reason: "auto",
        behaviors: ["git force / mirror push"],
      });
      assert.match(r.content[0].text, /model veto/);
      assert.match(r.content[0].text, /external terminal/i);
      assert.match(r.content[0].text, /orchestration ask/i);
      assert.match(r.content[0].text, /five-part approval card/i);
    });
  }
});

test("bash: a worker with a UI blocks confirmation-required operations before analysis", async () => {
  await withEnvironment({ OMP_SESSION_ROLE: "worker" }, async () => {
    const h = makeHarness({ mode: "auto", autoOnBlock: "prompt" });
    const r = await run(BashToolGate, h, { command: 'cd "$WORKING_DIR" && echo safe' });
    assert.equal(r.isError, true);
    assert.equal(codeOf(r), "NEEDS_APPROVAL");
    assert.equal(reasonOf(r), "no-ui");
    assert.equal(h.calls.analyze, 0);
    assert.equal(h.calls.confirmBodies.length, 0);
    assert.equal(h.calls.selectBodies.length, 0);
    assert.match(r.content[0].text, /external terminal/i);
  });
});

test("bash: no-verdict deny tier stays structured and dialog-free without a UI", async () => {
  const h = makeHarness(
    { mode: "auto", autoInHeadless: true, autoOnBlock: "prompt" },
    { hasUI: false, analyzeResult: null },
  );
  const r = await run(BashToolGate, h, { command: "git push --force origin main" });
  assert.equal(r.isError, true);
  assert.equal(codeOf(r), "NEEDS_APPROVAL");
  assert.equal(reasonOf(r), "deny-tier");
  assert.equal(h.calls.confirmBodies.length, 0);
  assert.equal(h.calls.selectBodies.length, 0);
  assert.match(r.content[0].text, /external terminal/i);
});

test("bash: Allow once is the default first choice and writes no memory", async () => {
  const h = makeHarness();
  h.selectResult = 0;
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.content[0].text, "native-run");
  assert.deepEqual(h.selectChoices?.[0], [
    "Allow once",
    "Allow for this session",
    "Always allow",
    "Deny",
  ]);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

test("bash: select and confirm exceptions fail closed", async () => {
  const selected = makeHarness({}, { selectThrows: true });
  const selectedResult = await run(BashToolGate, selected, { command: "git push -f" });
  assert.equal(selectedResult.isError, true);
  assert.equal(selected.calls.delegate, 0);
  assert.equal(selected.calls.session.length, 0);

  const confirmed = makeHarness({ rememberDecisions: false }, { confirmThrows: true });
  const confirmedResult = await run(BashToolGate, confirmed, { command: "git push -f" });
  assert.equal(confirmedResult.isError, true);
  assert.equal(confirmed.calls.delegate, 0);
});

test("bash: inline and privileged execution only offer Allow once", async () => {
  for (const command of ["python3 -c 'print(1)'", "sudo -n true", "ssh host true"]) {
    const h = makeHarness();
    h.selectResult = "Allow once";
    const r = await run(BashToolGate, h, { command });
    assert.equal(r.content[0].text, "native-run", command);
    assert.deepEqual(h.selectChoices?.[0], ["Allow once", "Deny"], command);
    assert.equal(h.calls.allowChecks, 0, command);
    assert.equal(h.calls.session.length, 0, command);
    assert.equal(h.calls.permanent.length, 0, command);
  }
});

test("bash: autoOnBlock=prompt turns a model block into an uncached Allow once dialog", async () => {
  const h = makeHarness(
    { mode: "auto", autoOnBlock: "prompt" },
    { analyzeResult: { risk: "low", recommend: "deny", summary: "routine command vetoed" } },
  );
  h.selectResult = "Allow once";

  for (let attempt = 1; attempt <= 2; attempt++) {
    const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
    assert.equal(r.content[0].text, "native-run");
    assert.deepEqual(h.selectChoices?.[0], ["Allow once", "Deny"]);
    assert.equal(h.calls.session.length, 0);
    assert.equal(h.calls.permanent.length, 0);
    assert.equal(h.calls.allowChecks, 0);
    assert.equal(h.calls.selectBodies.length, attempt);
  }
});

test("bash: autoOnBlock=prompt turns no-verdict deny tier into an uncached dialog", async () => {
  const h = makeHarness(
    { mode: "auto", autoOnBlock: "prompt" },
    { analyzeResult: null },
  );
  h.selectResult = "Allow once";
  const r = await run(BashToolGate, h, { command: "git push --force origin main" });

  assert.equal(r.content[0].text, "native-run");
  assert.deepEqual(h.selectChoices?.[0], ["Allow once", "Deny"]);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

test("bash: deny tier blocks without a verdict even when a UI could ask", async () => {
  // Non-confirmation request (no unresolved cwd): deny tier + no model
  // verdict fail-closes without ever showing a dialog.
  const h = makeHarness({ mode: "auto" }, { analyzeResult: null });
  const r = await run(BashToolGate, h, { command: "git push --force origin main" });
  assert.equal(r.isError, true);
  assert.deepEqual(r.details, { blocked: true, reason: "deny-tier" });
  assert.equal(h.calls.confirmBodies.length, 0);
  assert.equal(h.selectChoices, null);
  assert.equal(h.calls.delegate, 0);
});

test("bash: self-write extraction covers truncate, directory copies, long in-place options, and unresolved targets", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-target-home-"));
  await withEnvironment({ HOME: home }, async () => {
    fs.mkdirSync(path.join(home, ".omp", "agent"), { recursive: true });
    try {
      for (const command of [
        'truncate -s 0 "$HOME/.omp/agent/smart-approve.json"',
        'cp /tmp/smart-approve.json "$HOME/.omp/agent"',
        'cp -t "$HOME/.omp/agent" /tmp/smart-approve.json /tmp/benign',
        'cp -t"$HOME/.omp/agent" /tmp/smart-approve.json /tmp/benign',
        'mv -t"$HOME/.omp/agent" /tmp/smart-approve.json /tmp/benign',
        'install -t"$HOME/.omp/agent" /tmp/smart-approve.json /tmp/benign',
        'mv /tmp/smart-approve.json --target-directory="$HOME/.omp/agent"',
        'install --target-directory "$HOME/.omp/agent" /tmp/smart-approve.json /tmp/benign',
        'sed --in-place "s/x/y/" "$HOME/.omp/agent/smart-approve.json"',
        'perl --in-place -pe "s/x/y/" "$HOME/.omp/agent/smart-approve.json"',
      ]) {
        const h = makeHarness();
        const r = await run(BashToolGate, h, { command });
        assert.equal(r.isError, true, command);
        assert.match(r.content[0].text, /^Blocked:/, command);
        assert.equal(h.calls.analyze, 0, command);
        assert.equal(h.calls.delegate, 0, command);
      }

      for (const command of ['truncate -s 0 "$TARGET"', 'cp /tmp/foo -t "$TARGET"']) {
        const unresolved = makeHarness({}, { hasUI: false });
        const unresolvedResult = await run(BashToolGate, unresolved, { command });
        assert.equal(codeOf(unresolvedResult), "NEEDS_APPROVAL", command);
        assert.equal(unresolved.calls.delegate, 0, command);
      }
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});

test("bash: approval state and Orca writes hard-block through direct paths and symlinks", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-self-home-"));
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-self-cwd-"));
  await withEnvironment({ HOME: home }, async () => {
    fs.mkdirSync(path.join(home, ".omp", "agent"), { recursive: true });
    const config = path.join(home, ".omp", "agent", "smart-approve.json");
    fs.writeFileSync(config, "{}");
    fs.symlinkSync(config, path.join(cwd, "config-alias"));
    const commands = [
      'printf x > "$HOME/.omp/agent/smart-approve.json"',
      'chmod 600 "$HOME/.omp/agent/smart-approve-allow.json"',
      'printf x > "$HOME/.orca/foo"',
      'printf x > "$HOME/tg-approval-deliver.py"',
      'printf x > "$HOME/run-approval-ledger-1.json"',
      'printf x > config-alias',
    ];
    try {
      for (const command of commands) {
        const h = makeHarness({}, { isAllowed: true });
        h.ctx.cwd = cwd;
        const r = await run(BashToolGate, h, { command });
        assert.equal(r.isError, true, command);
        assert.match(r.content[0].text, /^Blocked:/, command);
        assert.equal(h.calls.analyze, 0, command);
        assert.equal(h.calls.delegate, 0, command);
      }

      const reader = makeHarness();
      const readResult = await run(BashToolGate, reader, {
        command: 'cat "$HOME/.omp/agent/smart-approve.json"',
      });
      assert.equal(readResult.content[0].text, "native-run");
      assert.equal(reader.calls.analyze, 0);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });
});

test("bash: hard-block wins over everything", async () => {
  const h = makeHarness({}, { isAllowed: true });
  const r = await run(BashToolGate, h, { command: "rm -rf /" });
  assert.equal(r.isError, true);
  assert.deepEqual(r.details, { blocked: true, reason: blockedLabel(r) });
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.calls.analyze, 0);
});

test("bash: allowlist hit delegates without dialog", async () => {
  const h = makeHarness({}, { isAllowed: true });
  const r = await run(BashToolGate, h, { command: "git push -f origin main" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.selectChoices, null);
});

test("bash: headless interactive blocks dangerous commands", async () => {
  const h = makeHarness({}, { hasUI: false });
  const r = await run(BashToolGate, h, { command: "git push -f" });
  assert.equal(r.isError, true);
  assertNeedsApproval(r, "no-ui");
  assert.equal(h.calls.delegate, 0);
});

test("bash: interactive deny blocks", async () => {
  const h = makeHarness();
  h.confirmResult = false;
  const r = await run(BashToolGate, h, { command: "git push -f" });
  assert.equal(r.isError, true);
  assert.equal((r.details as { reason: string }).reason, "git force / mirror push");
  assert.equal(h.calls.delegate, 0);
});

test("bash: interactive select session-allow remembers session", async () => {
  const h = makeHarness();
  h.selectResult = "Allow for this session";
  const r = await run(BashToolGate, h, { command: "git push -f" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.session.length, 1);
  assert.match(h.calls.session[0], /^bash:git push -f:/);
});

test("bash: auto mode AI allow delegates and notifies", async () => {
  const h = makeHarness({ mode: "auto" });
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.notify.length, 1);
  assert.match(h.calls.notify[0], /Auto-allowed/);
});

test("bash: auto mode AI block returns auto-blocked", async () => {
  const h = makeHarness({ mode: "auto" }, { analyzeResult: { risk: "high", recommend: "allow" } });
  const r = await run(BashToolGate, h, { command: "git push -f" });
  assert.equal(r.isError, true);
  assert.deepEqual(r.details, { blocked: true, reason: "auto" });
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.calls.notify.length, 1);
  assert.match(h.calls.notify[0], /Auto-blocked/);
});

test("bash: auto mode without a verdict asks the user instead of auto-allowing", async () => {
  const h = makeHarness({ mode: "auto" }, { analyzeResult: null });
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.isError, true);
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 0);
  assert.match(h.calls.selectBodies[0], /no usable model verdict/);
  assert.match(h.calls.selectBodies[0], /Decision source: no usable model verdict/);
});

test("bash: auto mode without a verdict can still be approved by the user", async () => {
  const h = makeHarness({ mode: "auto" }, { analyzeResult: null });
  h.selectResult = "Allow for this session";
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.session.length, 1);
  assert.equal(h.calls.notify.length, 0);
});

test("bash: auto fallback block no longer overrides manual confirmation", async () => {
  const h = makeHarness({ mode: "auto", autoFallback: "block" }, { analyzeResult: null });
  h.selectResult = "Allow for this session";
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);
});

test("bash: auto mode + no UI + autoInHeadless=false blocks before analysis", async () => {
  const h = makeHarness({ mode: "auto" }, { hasUI: false });
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.isError, true);
  assertNeedsApproval(r, "no-ui");
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.delegate, 0);
});

test("bash: auto mode + no UI + autoInHeadless=true uses a valid verdict", async () => {
  const allowed = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
  const allowedResult = await run(BashToolGate, allowed, { command: "git push -f origin feature" });
  assert.equal(allowedResult.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);

  const blocked = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: { risk: "high", recommend: "allow" } },
  );
  const blockedResult = await run(BashToolGate, blocked, { command: "git push -f origin feature" });
  assert.equal(blockedResult.isError, true);
  assertNeedsApproval(blockedResult, "auto");
  assert.equal(blocked.calls.analyze, 1);
});

test("bash: auto mode + no UI + no verdict blocks even with autoInHeadless", async () => {
  const h = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.isError, true);
  assertNeedsApproval(r, "no-verdict");
  assert.match(r.content[0].text, /no usable model verdict/i);
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 0);
});

test("bash: analysis failure is a no-verdict, never an auto-allow", async () => {
  const h = makeHarness({ mode: "auto" }, { analyzeThrows: true });
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.isError, true);
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 0);
  assert.match(h.calls.selectBodies[0], /no usable model verdict/);
});

test("bash: auto mode with llmAnalysis disabled asks the user", async () => {
  const h = makeHarness({ mode: "auto", llmAnalysis: false });
  h.selectResult = "Allow for this session";
  const r = await run(BashToolGate, h, { command: "git push -f origin feature" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.delegate, 1);
  assert.match(h.calls.selectBodies[0], /model analysis is disabled/);
});

test("bash: deny-tier labels do not replace a valid model verdict", async () => {
  const h = makeHarness({ mode: "auto" });
  const r = await run(BashToolGate, h, { command: "git push --force origin main" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);
});

test("bash: branch deletes need review, including plain -d", async () => {
  for (const command of [
    "git branch -d merged-feature",
    "git branch --delet merged-feature",
    // Command-local upstream config can make -d discard unmerged commits.
    "git -c branch.feature.remote=. -c branch.feature.merge=refs/heads/feature branch -d feature",
  ]) {
    const h = makeHarness();
    h.selectResult = "Allow for this session";
    const r = await run(BashToolGate, h, { command });
    assert.equal(r.content[0].text, "native-run", command);
    assert.equal(h.calls.analyze, 1, command);
    assert.match(h.selectTitle ?? "", /git branch -d\/-D \(delete local branch\)/, command);
  }
});

test("bash: forced branch deletes keep review", async () => {
  for (const command of [
    "git branch -D merged-feature",
    "git branch -df merged-feature",
    "git branch -f -d merged-feature",
    // Git accepts unique long-option abbreviations; they still force a delete.
    "git branch --delete --forc merged-feature",
    "git branch --delet --forc merged-feature",
  ]) {
    const h = makeHarness();
    h.selectResult = "Allow for this session";
    const r = await run(BashToolGate, h, { command });
    assert.equal(r.content[0].text, "native-run", command);
    assert.equal(h.calls.analyze, 1, command);
    assert.match(h.selectTitle ?? "", /git branch -d\/-D \(delete local branch\)/, command);
  }
});

test("bash: remote-tracking branch delete keeps review under an accurate label", async () => {
  for (const command of ["git branch -r -d origin/feature", "git branch --remot -d origin/feature"]) {
    const h = makeHarness();
    h.selectResult = "Allow for this session";
    const r = await run(BashToolGate, h, { command });
    assert.equal(r.content[0].text, "native-run", command);
    assert.equal(h.calls.analyze, 1, command);
    assert.match(h.selectTitle ?? "", /delete remote-tracking branch/, command);
    assert.doesNotMatch(h.selectTitle ?? "", /force delete/, command);
  }
});

test("bash: rmdir root keeps the baseline hard block while ordinary targets pass", async () => {
  const root = makeHarness();
  const blocked = await run(BashToolGate, root, { command: "rmdir /" });
  assert.equal(blocked.isError, true);
  assert.equal(blockedLabel(blocked), "Recursive force delete (rm -rf)");
  assert.equal(root.calls.delegate, 0);

  const ordinary = makeHarness();
  const r = await run(BashToolGate, ordinary, { command: "rmdir /var/empty" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(ordinary.calls.analyze, 0);
  assert.equal(ordinary.calls.delegate, 1);
});

test("bash: abort after analysis returns aborted, no dialog", async () => {
  const h = makeHarness();
  const r = await run(BashToolGate, h, { command: "git push -f" }, AbortSignal.abort());
  assert.equal(r.content[0].text, "(aborted)");
  assert.deepEqual(r.details, { aborted: true });
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.selectChoices, null);
});

test("bash: abort while the dialog is open neither executes nor remembers", async () => {
  for (const choice of ["Allow for this session", "Always allow"]) {
    const h = makeHarness();
    const controller = new AbortController();
    // The host cancels the call while the prompt is pending; the dialog still
    // resolves with an allow because cancellation and clicking race.
    h.ctx.ui.select = async () => {
      controller.abort();
      return choice;
    };
    const r = await run(BashToolGate, h, { command: "git push -f" }, controller.signal);
    assert.equal(r.content[0].text, "(aborted)", choice);
    assert.deepEqual(r.details, { aborted: true }, choice);
    assert.equal(h.calls.analyze, 1, choice);
    assert.equal(h.calls.delegate, 0, choice);
    assert.equal(h.calls.session.length, 0, choice);
    assert.equal(h.calls.permanent.length, 0, choice);
  }
});

test("bash: abort resolves a pending select immediately and denies memory", async () => {
  const h = makeHarness();
  const controller = new AbortController();
  const called = Promise.withResolvers<void>();
  const pendingChoice = Promise.withResolvers<string | number | undefined>();
  let seenSignal: AbortSignal | undefined;
  h.ctx.ui.select = async (_title, _choices, options?: { signal?: AbortSignal }) => {
    seenSignal = options?.signal;
    called.resolve();
    return pendingChoice.promise;
  };

  const pending = run(BashToolGate, h, { command: "git push -f" }, controller.signal);
  await called.promise;
  controller.abort();
  const r = await pending;
  pendingChoice.resolve("Always allow");

  assert.equal(seenSignal, controller.signal);
  assert.equal(r.content[0].text, "(aborted)");
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

test("bash: abort resolves a pending confirm immediately and denies execution", async () => {
  const h = makeHarness({ rememberDecisions: false });
  const controller = new AbortController();
  const called = Promise.withResolvers<void>();
  const pendingConfirmation = Promise.withResolvers<boolean>();
  let seenSignal: AbortSignal | undefined;
  h.ctx.ui.confirm = async (_title, _body, options?: { signal?: AbortSignal }) => {
    seenSignal = options?.signal;
    called.resolve();
    return pendingConfirmation.promise;
  };

  const pending = run(BashToolGate, h, { command: "git push -f" }, controller.signal);
  await called.promise;
  controller.abort();
  const r = await pending;
  pendingConfirmation.resolve(true);

  assert.equal(seenSignal, controller.signal);
  assert.equal(r.content[0].text, "(aborted)");
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

// ── EvalToolGate ─────────────────────────────────────────────────────

test("eval: safe code delegates directly", async () => {
  const h = makeHarness();
  const r = await run(EvalToolGate, h, { language: "js", code: "const x = 1 + 1" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.analyze, 0);
});

const TASK_GROUP_CANCEL_SOURCE = `
const TG_GROUP = "tgm9x2k4abc";
const TG_PROTOCOL = "omp-task-group/eval-result-v1";
async function tgCancelPool(pool) {
  const result = await tool.write({ path: "proc://" + TG_GROUP + "/kill" });
  const proc = result && result.details && result.details.proc;
  const outcomes = proc && Array.isArray(proc.cancelled) ? proc.cancelled : [];
  const target = outcomes.find((item) => tgPoolIsRecord(item) && item.id === TG_GROUP);
  return { outcomes, target };
}
`;

test("eval: exact Task Group pool-cancel write delegates without review", async () => {
  const h = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
  const r = await run(EvalToolGate, h, { language: "js", code: TASK_GROUP_CANCEL_SOURCE });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.delegate, 1);
});

test("eval: Task Group-looking extra properties require review", async () => {
  const code = `
const TG_GROUP = "tgabc";
const TG_PROTOCOL = "omp-task-group/eval-result-v1";
await tool.write({ path: "proc://" + TG_GROUP + "/kill", content: "extra" });
`;
  // Dynamic write target: human review with model evidence, then delegate.
  const allowed = makeHarness();
  allowed.selectResult = "Allow once";
  const allowedResult = await run(EvalToolGate, allowed, { language: "js", code });
  assert.equal(allowedResult.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);

  // Headless: a dynamically targeted write needs a human, so it blocks
  // before any model call regardless of the verdict.
  const noVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blocked = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(blocked.isError, true);
  assert.equal(reasonOf(blocked), "no-ui");
  assert.equal(noVerdict.calls.analyze, 0);
  assert.equal(noVerdict.calls.delegate, 0);
});

test("eval: object write to a protected path requires human review", async () => {
  const code = 'await tool.write({ path: ".env" })';
  const allowed = makeHarness();
  allowed.selectResult = allowed.deps.t.allowOnce;
  const allowedResult = await run(EvalToolGate, allowed, { language: "js", code });
  assert.equal(allowedResult.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);

  const noVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blocked = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(blocked.isError, true);
  assert.equal(reasonOf(blocked), "no-ui");
  assert.equal(noVerdict.calls.analyze, 0);
  assert.equal(noVerdict.calls.delegate, 0);
});

test("eval: auto mode delegates object tool.write virtual targets without a confirmation dialog", async () => {
  const h = makeHarness({ mode: "auto" });
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: 'await tool.write({ "path": "agent://Main", "content": "message" })',
  });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.selectChoices, null);
});

test("eval: auto mode sends object tool.write host-tool invocations to AI review", async () => {
  const code =
    "await tool.write({path:'xd://mcp__ssh_manager_ssh_execute'," +
    "content:JSON.stringify({server:'raspberrypicm4',command:'uname -a'})})";
  const allowed = makeHarness({ mode: "auto" });
  const ok = await run(EvalToolGate, allowed, { language: "js", code });
  assert.equal(ok.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);
  assert.equal(allowed.selectChoices, null);

  const blocked = makeHarness(
    { mode: "auto" },
    { analyzeResult: { risk: "high", recommend: "allow" } },
  );
  const denied = await run(EvalToolGate, blocked, { language: "js", code });
  assert.equal(denied.isError, true);
  assert.equal(reasonOf(denied), "auto");
  assert.equal(blocked.calls.analyze, 1);
  assert.equal(blocked.calls.delegate, 0);
});

test("eval: direct MCP calls are reviewed by the model in auto mode", async () => {
  const code =
    "await tool.mcp__ssh_manager_ssh_execute(" +
    "{server:'raspberrypicm4',command:'uname -a'})";
  const allowed = makeHarness({ mode: "auto" });
  const ok = await run(EvalToolGate, allowed, { language: "js", code });
  assert.equal(ok.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);
  assert.equal(allowed.selectChoices, null);

  const blocked = makeHarness(
    { mode: "auto" },
    { analyzeResult: { risk: "high", recommend: "allow" } },
  );
  const denied = await run(EvalToolGate, blocked, { language: "js", code });
  assert.equal(denied.isError, true);
  assert.equal(reasonOf(denied), "auto");
  assert.equal(blocked.calls.analyze, 1);
  assert.equal(blocked.calls.delegate, 0);
});

test("eval: direct MCP calls cannot be auto-allowed without a model verdict", async () => {
  const h = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const r = await run(EvalToolGate, h, {
    language: "py",
    code: "await tool.mcp__ssh_manager_ssh_execute({'server':'x','command':'id'})",
  });
  assert.equal(r.isError, true);
  // Statically identified MCP call: deny-tier fail-closed with no verdict.
  assert.equal(reasonOf(r), "deny-tier");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 0);
});

test("eval: MCP namespace calls use the live host tool inventory", async () => {
  const h = makeHarness(
    { mode: "auto" },
    {
      hostTools: [{
        name: "mcp__github_create_issue",
        mcpServerName: "github",
        mcpToolName: "create_issue",
      }],
    },
  );
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: "await github.create_issue({ title: 'x' })",
  });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);
});

test("eval: dynamic host-tool dispatch requires human review", async () => {
  const code = "await tool[name]({})";
  const allowed = makeHarness();
  allowed.selectResult = "Allow once";
  const allowedResult = await run(EvalToolGate, allowed, { language: "js", code });
  assert.equal(allowedResult.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);

  const noVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blocked = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(blocked.isError, true);
  assert.equal(reasonOf(blocked), "no-ui");
  assert.equal(noVerdict.calls.analyze, 0);
  assert.equal(noVerdict.calls.delegate, 0);
});

test("eval: dynamic host-tool dispatch ignores remembered decisions and offers no memory", async () => {
  // `name` is retained across cells, so the same source text can dispatch a
  // different host tool.  A remembered approval must not cover that.
  const h = makeHarness({}, { isAllowed: true });
  h.selectResult = "Allow once";
  const r = await run(EvalToolGate, h, { language: "js", code: "await tool[name]({})" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);
  // Not keyed for memory: only one-time choices, never a remembered grant.
  assert.deepEqual(h.selectChoices?.[0], ["Allow once", "Deny"]);
  assert.equal(h.calls.confirmBodies.length, 0);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

test("eval: xd host-tool writes cannot be auto-allowed without a model verdict", async () => {
  const h = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: "await tool.write({path:'xd://mcp__x',content:'{}'})",
  });
  assert.equal(r.isError, true);
  assert.equal(reasonOf(r), "deny-tier");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 0);
});

test("eval: template-interpolated content cannot hide a system write", async () => {
  const h = makeHarness({ mode: "auto" });
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: "await tool.write({path:'notes.md',content:`${write('/etc/passwd','x')}`})",
  });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /^Blocked:/);
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.delegate, 0);
});

test("eval: template-interpolated content cannot hide a protected write", async () => {
  const code = "const hidden = `${write('.env', secret)}`;\n" +
    "await tool.write({path:'notes.md',content:hidden})";

  const auto = makeHarness({ mode: "auto" });
  // Protected write + allow verdict: auto mode delegates without a dialog.
  const automatic = await run(EvalToolGate, auto, { language: "js", code });
  assert.equal(automatic.content[0].text, "native-run");
  assert.equal(auto.calls.delegate, 1);
  assert.equal(auto.calls.analyze, 1);
  assert.equal(auto.selectChoices, null);
  assert.match(auto.calls.notify[0], /Auto-allowed/);

  const interactive = makeHarness();
  interactive.selectResult = "Allow once";
  const reviewed = await run(EvalToolGate, interactive, { language: "js", code });
  assert.equal(reviewed.content[0].text, "native-run");
  assert.equal(interactive.calls.analyze, 1);
  assert.equal(interactive.selectChoices?.[0].length, 2);
  assert.match(interactive.calls.selectBodies[0], /Writes a protected file/);

  const noUI = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blocked = await run(EvalToolGate, noUI, {
    language: "js",
    code: "await tool.write({path:'notes.md',content:`${write(target, secret)}`})",
  });
  assert.equal(blocked.isError, true);
  assert.equal(reasonOf(blocked), "no-ui");
  assert.equal(noUI.calls.analyze, 0);
  assert.equal(noUI.calls.delegate, 0);
});

test("eval: object tool.write file targets still apply protected-path checks", async () => {
  const code = 'await tool.write({ "path": ".env", "content": "secret" })';
  const h = makeHarness();
  h.selectResult = h.deps.t.allowOnce;
  const r = await run(EvalToolGate, h, { language: "js", code });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);

  const noVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blocked = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(blocked.isError, true);
  assert.equal(reasonOf(blocked), "no-ui");
  assert.match(blocked.content[0].text, /protected file/i);
  assert.equal(noVerdict.calls.analyze, 0);
  assert.equal(noVerdict.calls.delegate, 0);
});

test("eval: direct protected write helper follows the auto-mode model verdict", async () => {
  const code = 'await write(".env", "secret")';

  // verdict=allow: auto-allows without a dialog.
  const allowed = makeHarness({ mode: "auto" });
  const allowedResult = await run(EvalToolGate, allowed, { language: "js", code });
  assert.equal(allowedResult.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);
  assert.equal(allowed.selectChoices, null);
  assert.match(allowed.calls.notify[0], /Auto-allowed/);

  // verdict=block: the human still decides; the model cannot auto-deny a
  // protected write, and the dialog carries the model analysis.
  const blocked = makeHarness(
    { mode: "auto" },
    { analyzeResult: { risk: "high", recommend: "deny" } },
  );
  blocked.selectResult = blocked.deps.t.allowOnce;
  const reviewed = await run(EvalToolGate, blocked, { language: "js", code });
  assert.equal(reviewed.content[0].text, "native-run");
  assert.equal(blocked.calls.delegate, 1);
  assert.equal(blocked.selectChoices?.length, 1);
  assert.match(blocked.calls.selectBodies[0], /Decision source: model analysis/);

  const vetoed = makeHarness(
    { mode: "auto" },
    { analyzeResult: { risk: "high", recommend: "deny" } },
  );
  const denied = await run(EvalToolGate, vetoed, { language: "js", code });
  assert.equal(denied.isError, true);
  assert.equal(vetoed.selectChoices?.length, 1);
  assert.equal(vetoed.calls.delegate, 0);

  // No usable verdict: the user is asked, as before.
  const noVerdict = makeHarness({ mode: "auto" }, { analyzeResult: null });
  noVerdict.selectResult = noVerdict.deps.t.allowOnce;
  const noVerdictResult = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(noVerdictResult.content[0].text, "native-run");
  assert.equal(noVerdict.selectChoices?.length, 1);
  assert.match(noVerdict.calls.selectBodies[0], /no usable model verdict/);
  assert.equal(noVerdict.calls.delegate, 1);
});

test("eval protected writes do not honor a remembered approval", async () => {
  // A remembered entry must not short-circuit the review (local redesign:
  // allow-list is gated on !requiresConfirmation); the model verdict decides.
  const h = makeHarness({ mode: "auto" }, { isAllowed: true });
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: 'await write(".env", "secret")',
  });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.selectChoices, null);
  assert.match(h.calls.notify[0], /Auto-allowed/);
});

test("eval: repeated model allows on a protected write never touch the allow-list", async () => {
  // Confirmation-required writes are not remembered: each call re-analyzes,
  // auto-allows on the allow verdict, and writes nothing to the allow-list.
  const h = makeHarness({ mode: "auto" });
  const params = { language: "js", code: 'await write(".env", "secret")' };
  const first = await run(EvalToolGate, h, params);
  const second = await run(EvalToolGate, h, params);
  assert.equal(first.content[0].text, "native-run");
  assert.equal(second.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 2);
  assert.equal(h.calls.delegate, 2);
  assert.equal(h.selectChoices, null);
  assert.equal(h.calls.confirmBodies.length, 0);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

test("eval computed file-write targets require human review", async () => {
  const code = "await Bun.write(target, content)";
  const h = makeHarness();
  h.selectResult = "Allow once";
  const r = await run(EvalToolGate, h, { language: "js", code });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);

  const noVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blocked = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(blocked.isError, true);
  assert.equal(reasonOf(blocked), "no-ui");
  assert.equal(noVerdict.calls.analyze, 0);
  assert.equal(noVerdict.calls.delegate, 0);
});

test("eval: computed write targets follow the auto-mode verdict matrix", async () => {
  const code = "await Bun.write(target, content)";

  // verdict=allow: auto-allows without a dialog.
  const allowed = makeHarness({ mode: "auto" });
  const allowedResult = await run(EvalToolGate, allowed, { language: "js", code });
  assert.equal(allowedResult.content[0].text, "native-run");
  assert.equal(allowed.calls.analyze, 1);
  assert.equal(allowed.calls.delegate, 1);
  assert.equal(allowed.calls.confirmBodies.length, 0);
  assert.equal(allowed.selectChoices, null);
  assert.match(allowed.calls.notify[0], /Auto-allowed/);

  // verdict=block: still asks the human — the model gets no automatic veto.
  const blocked = makeHarness(
    { mode: "auto" },
    { analyzeResult: { risk: "high", recommend: "deny" } },
  );
  blocked.selectResult = "Allow once";
  const reviewed = await run(EvalToolGate, blocked, { language: "js", code });
  assert.equal(reviewed.content[0].text, "native-run");
  assert.equal(blocked.calls.delegate, 1);
  assert.ok(
    blocked.calls.confirmBodies.length + blocked.calls.selectBodies.length >= 1,
    "expected a confirmation dialog for a block verdict",
  );

  // No usable verdict: plan A — falls back to the user instead of blocking.
  const noVerdict = makeHarness({ mode: "auto" }, { analyzeResult: null });
  noVerdict.selectResult = "Allow once";
  const noVerdictResult = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(noVerdictResult.content[0].text, "native-run");
  assert.equal(noVerdict.calls.delegate, 1);
  assert.ok(
    noVerdict.calls.confirmBodies.length + noVerdict.calls.selectBodies.length >= 1,
    "expected a confirmation dialog when there is no verdict",
  );
});

test("eval: dynamic write targets ignore remembered decisions and offer no memory", async () => {
  // `target` is retained across cells, so the same source text can write to a
  // different path.  A remembered approval of the code shape must not cover it.
  const h = makeHarness({}, { isAllowed: true });
  h.selectResult = "Allow once";
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: "await Bun.write(target, content)",
  });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 1);
  assert.deepEqual(h.selectChoices?.[0], ["Allow once", "Deny"]);
  assert.equal(h.calls.confirmBodies.length, 0);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

test("eval: abort while the confirm dialog is open neither executes nor remembers", async () => {
  const h = makeHarness({}, { isAllowed: true });
  const controller = new AbortController();
  h.ctx.ui.select = async () => {
    controller.abort();
    return "Allow once";
  };
  const r = await run(
    EvalToolGate,
    h,
    { language: "js", code: "await Bun.write(target, content)" },
    controller.signal,
  );
  assert.equal(r.content[0].text, "(aborted)");
  assert.deepEqual(r.details, { aborted: true });
  assert.equal(h.calls.analyze, 1);
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.calls.session.length, 0);
  assert.equal(h.calls.permanent.length, 0);
});

test("eval: approval state writes hard-block before model review", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-eval-self-"));
  await withEnvironment({ HOME: home }, async () => {
    try {
      for (const target of [
        path.join(home, ".omp", "agent", "smart-approve.json"),
        path.join(home, ".orca", "foo"),
        path.join(home, "tg-approval-lookup.py"),
      ]) {
        const h = makeHarness();
        const r = await run(EvalToolGate, h, {
          language: "js",
          code: `await Bun.write(${JSON.stringify(target)}, "changed")`,
        });
        assert.equal(r.isError, true, target);
        assert.match(r.content[0].text, /^Blocked:/, target);
        assert.equal(h.calls.analyze, 0, target);
        assert.equal(h.calls.delegate, 0, target);
      }
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});

test("eval hard-blocks sensitive system-file writes without subprocess intent", async () => {
  const h = makeHarness();
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: 'await write("/etc/sudoers.d/agent", "secret")',
  });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /^Blocked:/);
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.delegate, 0);
});
test("eval hard-blocks system-sensitive positional tool.write targets", async () => {
  const h = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: 'await tool.write("/etc/passwd", "secret")',
  });
  assert.equal(r.isError, true);
  assert.notEqual(reasonOf(r), "no-ui");
  assert.match(r.content[0].text, /^Blocked:/);
  assert.equal(h.calls.analyze, 0);
  assert.equal(h.calls.delegate, 0);
});

test("eval hard-blocks symlink aliases of system-sensitive files", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-eval-link-"));
  try {
    const alias = path.join(dir, "passwd");
    fs.symlinkSync("/etc/passwd", alias);
    const h = makeHarness();
    const r = await run(EvalToolGate, h, {
      language: "js",
      code: `await write(${JSON.stringify(alias)}, "secret")`,
    });
    assert.equal(r.isError, true);
    assert.match(r.content[0].text, /^Blocked:/);
    assert.equal(h.calls.delegate, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("eval hard-blocks relative writes after changing into a sensitive directory", async () => {
  const h = makeHarness();
  const r = await run(EvalToolGate, h, {
    language: "js",
    code: 'process.chdir("/etc"); await write("passwd", "secret")',
  });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /^Blocked:/);
  assert.equal(h.calls.delegate, 0);
});

test("eval: relative writes after a dynamic directory change go through the model", async () => {
  const code = "process.chdir(target); await write('output.txt', content)";
  const interactive = makeHarness();
  interactive.selectResult = "Allow once";
  const allowed = await run(EvalToolGate, interactive, { language: "js", code });
  assert.equal(allowed.content[0].text, "native-run");
  assert.equal(interactive.calls.analyze, 1);
  assert.equal(interactive.calls.delegate, 1);
  // Runtime-dependent cwd: only one-time choices are offered.
  assert.deepEqual(interactive.selectChoices?.[0], ["Allow once", "Deny"]);
  assert.equal(interactive.calls.session.length, 0);

  const noVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blocked = await run(EvalToolGate, noVerdict, { language: "js", code });
  assert.equal(blocked.isError, true);
  assert.equal(reasonOf(blocked), "no-ui");
  assert.equal(noVerdict.calls.analyze, 0);
  assert.equal(noVerdict.calls.delegate, 0);
});
test("eval gates Python shell magics and writefile targets", async () => {
  // ssh spawn is reviewable now: approved via the remember dialog.
  const shell = makeHarness();
  shell.selectResult = shell.deps.t.allowOnce;
  const allowedShell = await run(EvalToolGate, shell, {
    language: "py",
    code: "!ssh host",
  });
  assert.equal(allowedShell.content[0].text, "native-run");
  assert.equal(shell.calls.delegate, 1);

  // Denied reviewable spawn still blocks.
  const deniedShell = makeHarness();
  const deniedResult = await run(EvalToolGate, deniedShell, {
    language: "py",
    code: "!ssh host",
  });
  assert.equal(deniedResult.isError, true);
  assert.equal(deniedShell.calls.delegate, 0);

  const protectedWrite = makeHarness();
  protectedWrite.selectResult = protectedWrite.deps.t.allowOnce;
  const allowedWrite = await run(EvalToolGate, protectedWrite, {
    language: "py",
    code: "%%writefile .env\nsecret",
  });
  assert.equal(allowedWrite.content[0].text, "native-run");
  assert.equal(protectedWrite.calls.analyze, 1);
  assert.equal(protectedWrite.calls.delegate, 1);

  const noVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blockedWrite = await run(EvalToolGate, noVerdict, {
    language: "py",
    code: "%%writefile .env\nsecret",
  });
  assert.equal(blockedWrite.isError, true);
  assert.equal(reasonOf(blockedWrite), "no-ui");
  assert.equal(noVerdict.calls.analyze, 0);
  assert.equal(noVerdict.calls.delegate, 0);

  const systemWrite = makeHarness();
  const blockedSystemWrite = await run(EvalToolGate, systemWrite, {
    language: "py",
    code: "%%writefile /etc/passwd\nsecret",
  });
  assert.equal(blockedSystemWrite.isError, true);
  assert.match(blockedSystemWrite.content[0].text, /^Blocked:/);
  assert.equal(systemWrite.calls.delegate, 0);

  // Sensitive cwd is reviewable: denied dialog → error.
  const sensitiveCwd = makeHarness();
  const blockedCwd = await run(EvalToolGate, sensitiveCwd, {
    language: "py",
    code: "%cd /etc",
  });
  assert.equal(blockedCwd.isError, true);
  assert.equal(sensitiveCwd.calls.delegate, 0);
});

test("eval external Python source and unresolved proc cwd require human review", async () => {
  const externalSource = makeHarness();
  externalSource.selectResult = "Allow once";
  const allowedSource = await run(EvalToolGate, externalSource, {
    language: "py",
    code: "%run script.py",
  });
  assert.equal(allowedSource.content[0].text, "native-run");
  assert.equal(externalSource.calls.analyze, 1);
  assert.equal(externalSource.calls.delegate, 1);

  const sourceNoVerdict = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blockedSource = await run(EvalToolGate, sourceNoVerdict, {
    language: "py",
    code: "%run script.py",
  });
  assert.equal(blockedSource.isError, true);
  assert.equal(reasonOf(blockedSource), "no-ui");
  assert.equal(sourceNoVerdict.calls.analyze, 0);
  assert.equal(sourceNoVerdict.calls.delegate, 0);

  const unknownCwdWrite = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blockedWrite = await run(EvalToolGate, unknownCwdWrite, {
    language: "py",
    code: "open('credentials', 'w')",
    cwd: UNRESOLVED_CWD,
  });
  assert.equal(blockedWrite.isError, true);
  assert.equal(reasonOf(blockedWrite), "no-ui");
  assert.equal(unknownCwdWrite.calls.analyze, 0);
  assert.equal(unknownCwdWrite.calls.delegate, 0);

  const unknownCwdSpawn = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, analyzeResult: null },
  );
  const blockedSpawn = await run(EvalToolGate, unknownCwdSpawn, {
    language: "js",
    code: "Bun.spawn(['ls'])",
    cwd: UNRESOLVED_CWD,
  });
  assert.equal(blockedSpawn.isError, true);
  assert.equal(reasonOf(blockedSpawn), "no-ui");
  assert.equal(unknownCwdSpawn.calls.analyze, 0);
  assert.equal(unknownCwdSpawn.calls.delegate, 0);
});


test("eval: subprocess + dangerous payload hard-blocks", async () => {
  const h = makeHarness();
  const r = await run(EvalToolGate, h, { language: "js", code: 'await Bun.$`rm -rf /`' });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /^Blocked:/);
  assert.equal(h.calls.delegate, 0);
  assert.equal(h.calls.analyze, 0);
});

test("eval: subprocess code asks via two-choice dialog", async () => {
  const h = makeHarness();
  h.selectResult = "Allow once";
  const r = await run(EvalToolGate, h, {
    language: "py",
    code: "import subprocess\nsubprocess.run(['ls'])",
  });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.ok(h.selectChoices, "select was not used");
  assert.equal(h.selectChoices[0].length, 2);
});

test("eval: auto mode AI-allow delegates subprocess code", async () => {
  const h = makeHarness({ mode: "auto" });
  const r = await run(EvalToolGate, h, { language: "js", code: "Bun.spawn(['ls'])" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(h.calls.delegate, 1);
  assert.equal(h.calls.analyze, 1);
});

// ── REVIEW B1: wrapped hard blocks precede the allowlist ──────────────

test("bash: wrapped hard blocks reject before allowlist, headless wrapped shutdown rejects", async () => {
  const allowed = makeHarness({}, { isAllowed: true });
  const wrapped = await run(BashToolGate, allowed, { command: "sudo rm -rf /tmp/x" });
  assert.equal(wrapped.isError, true);
  assert.equal((wrapped.details as { blocked: boolean }).blocked, true);
  assert.equal(allowed.calls.delegate, 0);
  assert.equal(allowed.calls.analyze, 0);

  const headless = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false, isAllowed: true },
  );
  const shutdown = await run(BashToolGate, headless, { command: "sudo shutdown -h now" });
  assert.equal(shutdown.isError, true);
  assert.equal((shutdown.details as { reason: string }).reason, "no-ui");
  assert.equal(headless.calls.analyze, 0, "no model call for headless wrapped shutdown");
  assert.equal(headless.calls.delegate, 0);

  // Plain wrapped command stays reviewable: model is consulted in auto.
  const plain = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
  const plainResult = await run(BashToolGate, plain, { command: "sudo ls" });
  assert.equal(plain.calls.analyze, 1);
  assert.equal(plainResult.content[0].text, "native-run");
  assert.equal(plain.calls.delegate, 1);
});

test("bash: autoAllowBehaviors cannot lift hard blocks or headless confirmation", async () => {
  configureAutoAllow(["disk-format", "shutdown-reboot", "git-force-push-protected"]);
  try {
    const hard = makeHarness({ mode: "auto" });
    const format = await run(BashToolGate, hard, { command: "mkfs --help" });
    assert.equal(format.isError, true);
    assert.equal((format.details as { blocked: boolean }).blocked, true);
    assert.equal(hard.calls.delegate, 0);
    assert.equal(hard.calls.analyze, 0);

    const headless = makeHarness({ mode: "auto", autoInHeadless: true }, { hasUI: false });
    const shutdown = await run(BashToolGate, headless, { command: "shutdown --help" });
    assert.equal(shutdown.isError, true);
    assert.equal((shutdown.details as { reason: string }).reason, "no-ui");
    assert.equal(headless.calls.analyze, 0);
    assert.equal(headless.calls.delegate, 0);
  } finally {
    configureAutoAllow([]);
  }
});

// ── REVIEW B2: eval keeps inner verdicts and privileged note ──────────

test("eval: headless shutdown returns no-ui with zero model and delegate calls", async () => {
  for (const params of [
    { language: "js", code: "Bun.$`shutdown -h now`;" },
    { language: "py", code: "!shutdown -h now" },
  ]) {
    const h = makeHarness(
      { mode: "interactive", autoInHeadless: true },
      { hasUI: false },
    );
    const r = await run(EvalToolGate, h, params);
    assert.equal(r.isError, true, params.code);
    assert.equal((r.details as { reason: string }).reason, "no-ui", params.code);
    assert.equal(h.calls.analyze, 0, params.code);
    assert.equal(h.calls.delegate, 0, params.code);
  }
});

test("eval: system permission changes hard-block without model calls", async () => {
  for (const params of [
    { language: "js", code: "Bun.$`chmod 777 /etc/foo`;" },
    { language: "py", code: "!chmod 777 /etc/foo" },
  ]) {
    const h = makeHarness();
    const r = await run(EvalToolGate, h, params);
    assert.equal(r.isError, true, params.code);
    assert.match(r.content[0].text, /^Blocked:/, params.code);
    assert.equal(h.calls.analyze, 0, params.code);
    assert.equal(h.calls.delegate, 0, params.code);
  }
});

test("eval: privileged spawns carry the caution note to the model", async () => {
  const h = makeHarness();
  h.selectResult = h.deps.t.allowOnce;
  const labelsSeen: string[][] = [];
  const original = h.deps.modelInvoker.analyze;
  h.deps.modelInvoker = {
    analyze: async (...args: Parameters<typeof original>) => {
      labelsSeen.push(args[2]);
      h.calls.analyze += 1;
      return { risk: "low", recommend: "allow" };
    },
  };
  const r = await run(EvalToolGate, h, { language: "py", code: "!ssh host" });
  assert.equal(r.content[0].text, "native-run");
  assert.equal(labelsSeen.length, 1);
  assert.ok(
    labelsSeen[0].includes(h.deps.t.promptPrivilegedNote),
    `caution note missing from ${JSON.stringify(labelsSeen[0])}`,
  );
});

// ── REVIEW B8: headless effective mode under the migrated config ──────

test("gate: one migrated config drives UI dialog, headless model, headless confirm reject", async () => {
  // The migrated shape: interactive + autoInHeadless (autoFallback regex).
  const migrated = { mode: "interactive" as const, autoInHeadless: true, autoFallback: "regex" as const };

  // With UI: reviewable command still goes through the dialog, not auto.
  const ui = makeHarness(migrated, { hasUI: true });
  ui.selectResult = ui.deps.t.allowOnce;
  const uiResult = await run(BashToolGate, ui, { command: "curl --version" });
  assert.equal(ui.calls.analyze, 1, "UI path analyzes then prompts");
  assert.ok(ui.selectChoices !== null, "UI path presents a dialog");
  assert.equal(uiResult.content[0].text, "native-run");

  // Headless + same config: reviewable command reaches the model (auto).
  const headless = makeHarness(migrated, { hasUI: false });
  const headlessResult = await run(BashToolGate, headless, { command: "curl --version" });
  assert.equal(headless.calls.analyze, 1, "headless reviewable reaches the model");
  assert.equal(headlessResult.content[0].text, "native-run");
  assert.equal(headless.calls.delegate, 1);

  // Headless + same config: forced-confirmation commands still reject.
  const forced = makeHarness(migrated, { hasUI: false });
  const forcedResult = await run(BashToolGate, forced, { command: "shutdown -h now" });
  assert.equal(forcedResult.isError, true);
  assert.equal((forcedResult.details as { reason: string }).reason, "no-ui");
  assert.equal(forced.calls.analyze, 0);
  assert.equal(forced.calls.delegate, 0);
});

// ── REVIEW R3: leading cd applies once (gate level) ──────────────────

test("a leading cd in the bash command is applied once, not twice", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-cd-"));
  try {
    fs.symlinkSync("/etc", path.join(root, "l"));
    const h = makeHarness();
    h.ctx.cwd = root;
    // Correct: cd l → /etc, chmod f → /etc/f → system → hard block.
    // Double-applied cd (cd l applied before AND inside analysis) would
    // resolve f under /etc/../ = still system? — no: pre-fix code fed the
    // post-cd cwd and the analyzer re-walked `cd l` again from /etc,
    // landing f in a different directory and misclassifying the tier.
    const r = await run(BashToolGate, h, { command: "cd l && chmod 777 f" });
    assert.equal(r.isError, true, "system target must block");
    assert.equal(h.calls.delegate, 0);

    // Positive side: cd into a user dir stays reviewable → delegates.
    fs.mkdirSync(path.join(root, "sub"));
    const h2 = makeHarness({}, { analyzeResult: { risk: "low", recommend: "allow" } });
    h2.ctx.cwd = root;
    h2.selectResult = "Allow for this session";
    const r2 = await run(BashToolGate, h2, { command: "cd sub && chmod 777 f" });
    assert.equal(r2.isError ?? false, false, "user-tier target must pass");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("bash: unterminated heredoc requires confirmation and headless denies (Q2)", async () => {
  const command = "cat <<EOF\nnever closed\n";
  // Empty memory + UI: the command must not be silently authorized.
  const interactive = makeHarness();
  const confirmed = await run(BashToolGate, interactive, { command });
  assert.equal(confirmed.isError, true);
  assert.equal(interactive.calls.delegate, 0);

  // Headless: no-ui block even when the (empty) analysis looks harmless.
  const headless = makeHarness({}, { hasUI: false });
  const blocked = await run(BashToolGate, headless, { command });
  assert.equal(blocked.isError, true);
  assertNeedsApproval(blocked, "no-ui");
  assert.equal(headless.calls.delegate, 0);

  // Auto + UI + allow verdict: the model resolves it without a dialog.
  const auto = makeHarness({ mode: "auto" });
  const autoResult = await run(BashToolGate, auto, { command });
  assert.equal(autoResult.content[0].text, "native-run");
  assert.equal(auto.calls.delegate, 1);
  assert.equal(auto.calls.confirmBodies.length, 0);
  assert.equal(auto.selectChoices, null);


  // Auto + UI + no usable verdict (requiresConfirmation without denyTier):
  // plan A — the human is asked, nothing is silently blocked or run.
  const autoNoVerdict = makeHarness({ mode: "auto" }, { analyzeResult: null });
  autoNoVerdict.selectResult = "Allow once";
  const noVerdictResult = await run(BashToolGate, autoNoVerdict, { command });
  assert.equal(noVerdictResult.content[0].text, "native-run");
  assert.equal(autoNoVerdict.calls.analyze, 1);
  assert.equal(autoNoVerdict.calls.delegate, 1);
  assert.equal(autoNoVerdict.calls.selectBodies.length, 1);
  assert.match(autoNoVerdict.calls.selectBodies[0], /no usable model verdict/);

  const autoNoVerdictDenied = makeHarness({ mode: "auto" }, { analyzeResult: null });
  const deniedResult = await run(BashToolGate, autoNoVerdictDenied, { command });
  assert.equal(deniedResult.isError, true);
  assert.equal(autoNoVerdictDenied.calls.selectBodies.length, 1);
  assert.equal(autoNoVerdictDenied.calls.delegate, 0);

  // Auto + headless: confirmation-required commands block before analysis
  // even with autoInHeadless enabled — the model is never consulted.
  const autoHeadless = makeHarness(
    { mode: "auto", autoInHeadless: true },
    { hasUI: false },
  );
  const autoBlocked = await run(BashToolGate, autoHeadless, { command });
  assert.equal(autoBlocked.isError, true);
  assertNeedsApproval(autoBlocked, "no-ui");
  assert.equal(autoHeadless.calls.analyze, 0);
  assert.equal(autoHeadless.calls.delegate, 0);

  // A closed heredoc with a harmless body is decided normally.
  const closed = makeHarness({}, { hasUI: false });
  const ok = await run(BashToolGate, closed, { command: "cat <<EOF\nx\nEOF\n" });
  assert.notEqual((ok.details as { reason?: string } | undefined)?.reason, "no-ui");
});
