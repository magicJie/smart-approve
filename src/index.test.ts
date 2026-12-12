import assert from "node:assert/strict";
import { test, after } from "node:test";
const workerEnvironment = Object.fromEntries(["OMP_UNATTENDED", "OMP_SESSION_ROLE", "ORCA_DISPATCH_ID", "ORCA_TASK_ID"].map((key) => [key, process.env[key]]));
for (const key of Object.keys(workerEnvironment)) delete process.env[key];
after(() => {
  for (const [key, value] of Object.entries(workerEnvironment)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import smartApprove from "./index.ts";
import { detectLang, getI18n } from "./i18n.ts";
import type { AgentToolResult, ExtensionAPI, ExtensionCtx, HostToolInfo, ToolDefinition } from "./types.ts";
import type { DecisionRecord } from "./decision.ts";

interface TestCallEvent {
  toolName: string;
  input: Record<string, unknown>;
}

interface TestHookResult {
  block?: boolean;
  reason?: string;
  input?: Record<string, unknown>;
}

type TestHandler = (event: unknown, ctx: unknown) => Promise<unknown>;

interface HostHarness {
  api: ExtensionAPI;
  registered: ToolDefinition[];
  handlers: Map<string, TestHandler[]>;
  commands: Map<string, { handler: (args: unknown, ctx: ExtensionCtx) => void | Promise<void> }>;
  delegated: Record<string, unknown>[];
  notices: string[];
  entries: Array<{ customType: string; data: unknown }>;
  initialize: (ctx: ExtensionCtx) => Promise<void>;
}

type OmpCallResult =
  | { kind: "ready"; input: Record<string, unknown> }
  | { kind: "blocked"; reason: string };

function isTestCallEvent(value: unknown): value is TestCallEvent {
  return value !== null &&
    typeof value === "object" &&
    "toolName" in value &&
    typeof value.toolName === "string" &&
    "input" in value &&
    value.input !== null &&
    typeof value.input === "object" &&
    !Array.isArray(value.input);
}

function isTestHookResult(value: unknown): value is TestHookResult {
  if (value === null || typeof value !== "object") return false;
  if ("block" in value && value.block !== undefined && typeof value.block !== "boolean") return false;
  if ("reason" in value && value.reason !== undefined && typeof value.reason !== "string") return false;
  if (
    "input" in value &&
    value.input !== undefined &&
    (value.input === null || typeof value.input !== "object" || Array.isArray(value.input))
  ) {
    return false;
  }
  return true;
}

function isBlocked(value: unknown): value is { block: true; reason: string } {
  return value !== null &&
    typeof value === "object" &&
    "block" in value &&
    value.block === true &&
    "reason" in value &&
    typeof value.reason === "string";
}

function makeContext(
  delegated: Record<string, unknown>[],
  notices: string[],
  hasUI = false,
  sessionId: string | null = "test-session",
  cwd = "/work/project",
): ExtensionCtx {
  const resolvedSessionId = sessionId ?? undefined;
  const context = {
    hasUI,
    cwd,
    signal: undefined,
    sessionManager: resolvedSessionId === undefined
      ? undefined
      : { getSessionId: () => resolvedSessionId },
    ui: {
      confirm: async () => false,
      select: async (_title: string, choices: string[]) => choices[0],
      setStatus: () => undefined,
      notify: (message: string) => notices.push(message),
    },
    invokeTool: async (params: Record<string, unknown>) => {
      delegated.push(params);
      const serviceName = params.name;
      return {
        content: [{ type: "text", text: "native result" }],
        details: typeof serviceName === "string"
          ? { service: { name: serviceName, state: "running" } }
          : { native: true },
      } as AgentToolResult;
    },
  };
  // This object is a structural stand-in for the runtime-created extension context.
  return context as unknown as ExtensionCtx;
}

function makeHost(tools: HostToolInfo[], beforeHandlers: TestHandler[] = []): HostHarness {
  const registered: ToolDefinition[] = [];
  const handlers = new Map<string, TestHandler[]>([
    ["tool_call", [...beforeHandlers]],
    ["tool_result", []],
    ["session_start", []],
    ["session_shutdown", []],
  ]);
  const commands = new Map<string, { handler: (args: unknown, ctx: ExtensionCtx) => void | Promise<void> }>();
  const delegated: Record<string, unknown>[] = [];
  const notices: string[] = [];
  const entries: Array<{ customType: string; data: unknown }> = [];
  let runtimeInitialized = false;
  const field = () => {
    const builder: { optional: () => unknown; describe: (text: string) => unknown } = {
      optional: () => builder,
      describe: (_text) => builder,
    };
    return builder;
  };
  const api = {
    on: (event: string, handler: TestHandler) => {
      const bucket = handlers.get(event) ?? [];
      bucket.push(handler);
      handlers.set(event, bucket);
    },
    registerCommand: (name: string, definition: { handler: (args: unknown, ctx: ExtensionCtx) => void | Promise<void> }) => {
      commands.set(name, definition);
    },
    exec: async () => ({ code: 0, stdout: "", stderr: "" }),
    registerTool: (tool: ToolDefinition) => registered.push(tool),
    appendEntry: (customType: string, data: unknown) => entries.push({ customType, data }),
    getAllTools: () => {
      if (!runtimeInitialized) throw new Error("Extension runtime not initialized");
      return tools;
    },
    zod: {
      object: (value: unknown) => value,
      string: field,
      number: field,
      boolean: field,
      enum: (values: readonly string[]) => ({ values }),
    },
  } as unknown as ExtensionAPI;
  return {
    api,
    registered,
    handlers,
    commands,
    delegated,
    notices,
    entries,
    initialize: async (ctx) => {
      runtimeInitialized = true;
      for (const handler of handlers.get("session_start") ?? []) await handler({}, ctx);
    },
  };
}

function builtin(name: string, parameters: unknown): HostToolInfo {
  return {
    name,
    description: `Native ${name} instructions`,
    parameters,
    sourceInfo: { source: "builtin" },
  };
}

async function withTemporaryHome(run: (home: string) => Promise<void>): Promise<void> {
  const previous = process.env.HOME;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-host-test-"));
  process.env.HOME = home;
  fs.mkdirSync(path.join(home, ".omp", "agent"), { recursive: true });
  try {
    await run(home);
  } finally {
    if (previous === undefined) delete process.env.HOME;
    else process.env.HOME = previous;
    fs.rmSync(home, { recursive: true, force: true });
  }
}

async function runOmpToolCallHandlers(
  handlers: TestHandler[],
  toolName: string,
  input: Record<string, unknown>,
  ctx: ExtensionCtx,
): Promise<OmpCallResult> {
  let effectiveInput = input;
  for (const handler of handlers) {
    const result = await handler({ toolName, input }, ctx);
    if (isTestHookResult(result) && result.block) {
      return { kind: "blocked", reason: result.reason ?? "blocked" };
    }
    if (isTestHookResult(result) && result.input !== undefined) effectiveInput = result.input;
  }
  return { kind: "ready", input: effectiveInput };
}

async function runPiToolCallHandlers(
  handlers: TestHandler[],
  event: TestCallEvent,
  ctx: ExtensionCtx,
): Promise<unknown> {
  for (const handler of handlers) {
    const result = await handler(event, ctx);
    if (isBlocked(result)) return result;
  }
  return undefined;
}

test("OMP native wrappers preserve schemas, rewritten Eval input, proc guards, and results", async () => {
  await withTemporaryHome(async (home) => {
    const bashSchema = { native: "bash", fields: ["command", "timeout", "cwd", "pty", "async", "name", "ready"] };
    const evalSchema = { native: "eval", languages: ["py", "js"] };
    const host = makeHost([
      builtin("bash", bashSchema),
      builtin("eval", evalSchema),
      builtin("write", { native: "write" }),
      builtin("edit", { native: "edit" }),
    ]);
    let rewrittenCode = 'await Bun.$`rm -rf /`';
    host.handlers.get("tool_call")!.unshift(async (event) => {
      if (!isTestCallEvent(event) || event.toolName !== "eval") return;
      return { input: { ...event.input, code: rewrittenCode, title: "rewritten" } };
    });

    smartApprove(host.api);
    assert.equal(host.registered.length, 0);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    assert.deepEqual(host.registered.map((tool) => tool.name), ["bash", "eval"]);
    assert.strictEqual(host.registered[0].parameters, bashSchema);
    assert.strictEqual(host.registered[1].parameters, evalSchema);
    assert.match(host.registered[0].description, /Native bash instructions/);
    assert.match(host.registered[1].description, /Native eval instructions/);
    assert.match(host.registered[1].description, /omp-task-group-pool-proc-cancel:v1/);
    assert.doesNotMatch(host.registered[0].description, /omp-task-group-pool-proc-cancel:v1/);
    assert.equal(host.registered.some((tool) => tool.name === "hub"), false);
    const bashTool = host.registered.find((tool) => tool.name === "bash")!;
    const serviceParams = {
      command: "bash",
      name: "smart-approve-shell",
      pty: true,
      ready: { log: "ready" },
    };
    const serviceResult = await bashTool.execute("service", serviceParams, undefined, undefined, ctx);
    assert.equal(serviceResult.content[0].text, "native result");
    assert.deepEqual(host.delegated[0], serviceParams);

    const safeBashParams = { command: "bun run dev", async: true, timeout: 0, pty: false };
    const safeBashResult = await bashTool.execute("background", safeBashParams, undefined, undefined, ctx);
    assert.equal(safeBashResult.content[0].text, "native result");
    assert.deepEqual(host.delegated[1], safeBashParams);
    ctx.hasUI = false;

    fs.mkdirSync(path.join(home, ".aws"), { recursive: true });
    fs.symlinkSync(path.join(home, ".aws"), path.join(home, "aws-link"), "dir");
    fs.symlinkSync("/etc", path.join(home, "etc-link"), "dir");

    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    const dangerousInput = await callHandler(
      { toolName: "write", input: { path: "proc://smart-approve-shell", content: "rm -rf /" } },
      ctx,
    );
    assert.equal(isBlocked(dangerousInput), true);
    const ordinaryInput = await callHandler(
      { toolName: "write", input: { path: "proc://smart-approve-shell", content: "echo ok" } },
      ctx,
    );
    assert.equal(ordinaryInput, undefined);

    // Public proc routing is by project + name; another session targeting the
    // same service must not become an untracked bypass.
    const otherSessionCtx = makeContext(host.delegated, host.notices, false, "other-session");
    const crossSessionDangerous = await callHandler(
      { toolName: "write", input: { path: "proc://smart-approve-shell", content: "rm -rf /" } },
      otherSessionCtx,
    );
    assert.equal(isBlocked(crossSessionDangerous), true);

    const protectedWrite = await callHandler(
      { toolName: "write", input: { path: ".env", content: "secret" } },
      ctx,
    );
    assert.equal(isBlocked(protectedWrite), true);
    const systemWrite = await callHandler(
      { toolName: "write", input: { path: "/etc/passwd", content: "malicious" } },
      ctx,
    );
    assert.equal(isBlocked(systemWrite), true);
    const shadowWrite = await callHandler(
      { toolName: "write", input: { path: "/etc/shadow", content: "malicious" } },
      ctx,
    );
    assert.equal(isBlocked(shadowWrite), true);
    const sudoersDirectoryWrite = await callHandler(
      { toolName: "write", input: { path: "/etc/sudoers.d/agent", content: "malicious" } },
      ctx,
    );
    assert.equal(isBlocked(sudoersDirectoryWrite), true);
    const systemSymlinkParentWrite = await callHandler(
      { toolName: "write", input: { path: path.join(home, "etc-link", "passwd.new"), content: "malicious" } },
      ctx,
    );
    assert.equal(isBlocked(systemSymlinkParentWrite), true);
    const protectedSymlinkParentWrite = await callHandler(
      { toolName: "write", input: { path: path.join(home, "aws-link", "credentials"), content: "secret" } },
      ctx,
    );
    assert.equal(isBlocked(protectedSymlinkParentWrite), true);
    const rawDeviceWrite = await callHandler(
      { toolName: "edit", input: { path: "/dev/nvme0n1", content: "malicious" } },
      ctx,
    );
    assert.equal(isBlocked(rawDeviceWrite), true);

    fs.symlinkSync("/etc/passwd", path.join(home, "passwd-alias"));
    const sensitiveAlias = await callHandler(
      { toolName: "write", input: { path: path.join(home, "passwd-alias"), content: "malicious" } },
      ctx,
    );
    assert.equal(isBlocked(sensitiveAlias), true);
    const protectedPatch = await callHandler(
      {
        toolName: "apply_patch",
        input: { input: "*** Begin Patch\n*** Update File: .env\n@@\n+secret\n*** End Patch" },
      },
      ctx,
    );
    assert.equal(isBlocked(protectedPatch), true);
    const protectedAstEdit = await callHandler(
      { toolName: "ast_edit", input: { paths: [".env"], ops: [{ pat: "old", out: "new" }] } },
      ctx,
    );
    assert.equal(isBlocked(protectedAstEdit), true);

    const protectedRename = await callHandler(
      {
        toolName: "edit",
        input: {
          path: "notes.md",
          edits: [{ op: "update", rename: ".env", diff: "*** Begin Patch\n*** End Patch" }],
        },
      },
      ctx,
    );
    assert.equal(isBlocked(protectedRename), true);

    const hubCall = await callHandler({ toolName: "hub", input: { op: "start" } }, ctx);
    assert.equal(hubCall, undefined);

    const evalTool = host.registered.find((tool) => tool.name === "eval")!;
    const original = { language: "js", code: "1 + 1", timeout: 20, reset: false };
    const rewritten = await runOmpToolCallHandlers(
      host.handlers.get("tool_call")!,
      "eval",
      original,
      ctx,
    );
    if (rewritten.kind === "blocked") throw new Error(rewritten.reason);
    const blockedEval = await evalTool.execute("eval-danger", rewritten.input, undefined, undefined, ctx);
    assert.equal(blockedEval.isError, true);
    assert.equal(host.delegated.length, 2);

    rewrittenCode = "const answer = 42";
    const safeRewrite = await runOmpToolCallHandlers(
      host.handlers.get("tool_call")!,
      "eval",
      original,
      ctx,
    );
    if (safeRewrite.kind === "blocked") throw new Error(safeRewrite.reason);
    const evalResult = await evalTool.execute("eval-safe", safeRewrite.input, undefined, undefined, ctx);
    assert.equal(evalResult.content[0].text, "native result");
    assert.deepEqual(host.delegated[2], {
      language: "js",
      code: "const answer = 42",
      timeout: 20,
      reset: false,
      title: "rewritten",
    });
    assert.equal(host.delegated.length, 3);

    const statusCommand = host.commands.get("smart-approve")!;
    await statusCommand.handler("status", ctx);
    assert.match(host.notices.at(-1) ?? "", /coverage: bash=true eval=true proc-input=tracked protected-paths=direct-tools\n/);
    assert.match(host.notices.at(-1) ?? "", /eval-scope: current cell only/);
    assert.doesNotMatch(host.notices.at(-1) ?? "", /hub=/i);

    // Session shutdown drops that session's tracked services; a later write
    // must no longer be classified against the dead registration.
    for (const handler of host.handlers.get("session_shutdown") ?? []) await handler({}, ctx);
    const afterShutdown = await callHandler(
      { toolName: "write", input: { path: "proc://smart-approve-shell", content: "rm -rf /" } },
      ctx,
    );
    assert.equal(afterShutdown, undefined);
  });
});

test("tool_call block reasons prefix unattended approval requirements", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoInHeadless: false, llmAnalysis: false }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("write", { native: "write" }),
      builtin("edit", { native: "edit" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, false);
    await host.initialize(ctx);
    const handlers = host.handlers.get("tool_call")!;

    const bash = await runPiToolCallHandlers(
      handlers,
      { toolName: "bash", input: { command: "git push -f origin feature" } },
      ctx,
    );
    if (!isBlocked(bash)) assert.fail("expected bash block");
    assert.match(bash.reason, /^\[NEEDS_APPROVAL\] /);

    const protectedWrite = await runPiToolCallHandlers(
      handlers,
      { toolName: "write", input: { path: ".env", content: "secret" } },
      ctx,
    );
    if (!isBlocked(protectedWrite)) assert.fail("expected protected-write block");
    assert.match(protectedWrite.reason, /^\[NEEDS_APPROVAL] /);
    const record = host.entries.at(-1)?.data as DecisionRecord;
    assert.equal(record.decision, "needs_approval");
    assert.equal(record.subject, ".env");
    assert.ok(!JSON.stringify(record).includes("secret"));
  });
});

test("Pi uses one pre-execution gate without shadowing native Bash", async () => {
  await withTemporaryHome(async () => {
    let rewriteCommand = "rm -rf /";
    const mutator: TestHandler = async (event) => {
      if (isTestCallEvent(event) && event.toolName === "bash") event.input.command = rewriteCommand;
    };
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("write", { native: "write" }),
      builtin("edit", { native: "edit" }),
    ], [mutator]);
    smartApprove(host.api);
    assert.equal(host.registered.length, 0);
    const ctx = makeContext(host.delegated, host.notices);
    await host.initialize(ctx);
    const handlers = host.handlers.get("tool_call")!;
    const blocked = await runPiToolCallHandlers(handlers, { toolName: "bash", input: { command: "ls" } }, ctx);
    assert.equal(isBlocked(blocked), true);

    rewriteCommand = "echo safe";
    const allowed = await runPiToolCallHandlers(handlers, { toolName: "bash", input: { command: "rm -rf /" } }, ctx);
    assert.equal(allowed, undefined);
    assert.equal(host.delegated.length, 0);
  });
});

test("OMP reports shell-only proc input when Eval coverage is disabled", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ coverage: { eval: false }, protectedPaths: [] }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices);
    await host.initialize(ctx);
    assert.deepEqual(host.registered.map((tool) => tool.name), ["bash"]);
    await host.commands.get("smart-approve")!.handler("status", ctx);
    assert.match(host.notices.at(-1) ?? "", /coverage: bash=true eval=false proc-input=shell-only protected-paths=direct-tools\n/);
  });
});

test("OMP does not report tracked proc input without a stable session id", async () => {
  await withTemporaryHome(async () => {
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, false, null);
    await host.initialize(ctx);
    await host.commands.get("smart-approve")!.handler("status", ctx);
    assert.match(host.notices.at(-1) ?? "", /coverage: bash=true eval=true proc-input=false protected-paths=direct-tools\n/);
  });
});

test("OMP reports shell-only proc input when native wrappers are incomplete", async () => {
  await withTemporaryHome(async () => {
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices);
    await host.initialize(ctx);
    await host.commands.get("smart-approve")!.handler("status", ctx);
    assert.match(host.notices.at(-1) ?? "", /coverage: bash=true eval=false proc-input=shell-only protected-paths=direct-tools\n/);
  });
});

test("write, edit, and apply_patch hard-block approval state, Orca, and symlink aliases", async () => {
  await withTemporaryHome(async (home) => {
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    const config = path.join(home, ".omp", "agent", "smart-approve.json");
    fs.writeFileSync(config, "{}");
    const alias = path.join(home, "config-alias");
    fs.symlinkSync(config, alias);
    const events: TestCallEvent[] = [
      { toolName: "write", input: { path: config, content: "changed" } },
      { toolName: "write", input: { path: path.join(home, ".omp", "agent", "smart-approve-allow.json"), content: "changed" } },
      { toolName: "edit", input: { path: path.join(home, "tg-approval-deliver.py"), edits: [] } },
      { toolName: "write", input: { path: path.join(home, "state-approval-ledger.json"), content: "changed" } },
      { toolName: "write", input: { path: path.join(home, ".orca", "foo"), content: "changed" } },
      { toolName: "write", input: { path: alias, content: "changed" } },
      {
        toolName: "apply_patch",
        input: { input: `*** Begin Patch\n*** Update File: ${path.join(home, ".orca", "patch")}\n@@\n+changed\n*** End Patch` },
      },
    ];
    for (const event of events) {
      const result = await callHandler(event, ctx);
      if (!isBlocked(result)) assert.fail(`expected hard block for ${JSON.stringify(event)}`);
      assert.match(result.reason, /hard block|硬禁止/);
    }
  });
});

test("protected path reviews require Allow once every time", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ llmAnalysis: false, rememberDecisions: true }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    let selectCalls = 0;
    const select = ctx.ui.select!;
    ctx.ui.select = async (title: string, choices: string[]) => {
      selectCalls += 1;
      return select(title, choices);
    };
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;

    const first = await callHandler(
      { toolName: "write", input: { path: ".env", content: "secret" } },
      ctx,
    );
    assert.equal(first, undefined);
    assert.equal(selectCalls, 1);

    // Protected writes are non-cacheable: the default Allow once choice
    // never creates a session or permanent grant.
    const second = await callHandler(
      { toolName: "write", input: { path: ".env", content: "another secret" } },
      ctx,
    );
    assert.equal(second, undefined);
    assert.equal(selectCalls, 2);
  });
});

test("auto mode protected-path review asks with UI and blocks without UI", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoOnBlock: "prompt", autoInHeadless: false, llmAnalysis: false }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const uiCtx = makeContext(host.delegated, host.notices, true);
    await host.initialize(uiCtx);
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;

    // No model verdict + UI: the user decides (select returns the first choice).
    const reviewed = await callHandler(
      { toolName: "write", input: { path: ".env", content: "secret" } },
      uiCtx,
    );
    assert.equal(reviewed, undefined);

    // Use a different cwd so the UI session's remembered decision does not
    // mask the headless no-UI policy in this shared allow-list instance.
    const headlessCtx = makeContext(
      host.delegated,
      host.notices,
      false,
      "headless-session",
      "/work/other",
    );
    const blocked = await callHandler(
      { toolName: "write", input: { path: ".env", content: "secret" } },
      headlessCtx,
    );
    if (!isBlocked(blocked)) assert.fail("expected headless protected-path write to be blocked");
    assert.match(blocked.reason, /no UI|需要审查/);
  });
});

test("auto mode protected-path review blocks headless without a model verdict", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoInHeadless: true, llmAnalysis: false }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, false);
    await host.initialize(ctx);
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;

    const blocked = await callHandler(
      { toolName: "write", input: { path: ".env", content: "secret" } },
      ctx,
    );
    if (!isBlocked(blocked)) assert.fail("expected headless protected-path write to be blocked");
    // Protected-path writes always need a human; headless blocks before any
    // model verdict is considered (local redesign requiresConfirmation).
    assert.match(blocked.reason, /no UI|需要审查/);
  });
});

test("explicit autoFallback config shows a migration warning", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ autoFallback: "regex" }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices);
    await host.initialize(ctx);
    const warning = getI18n(detectLang()).autoFallbackDeprecated;
    assert.ok(host.notices.includes(warning), host.notices.join("\n"));
  });
});

test("default config does not show the autoFallback migration warning", async () => {
  await withTemporaryHome(async () => {
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices);
    await host.initialize(ctx);
    assert.ok(!host.notices.some((notice) => notice.includes("autoFallback")), host.notices.join("\n"));
  });
});

test("OMP tracks proc cwd changes so later relative protected writes are gated", async () => {
  await withTemporaryHome(async () => {
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-proc-cwd-"));
    const awsDir = path.join(workspace, ".aws");
    fs.mkdirSync(awsDir);
    const ctx = makeContext(host.delegated, host.notices, true, "test-session", workspace);
    await host.initialize(ctx);

    const bashTool = host.registered.find((tool) => tool.name === "bash")!;
    const toolCall = host.handlers.get("tool_call")!.at(-1)!;
    const toolResult = host.handlers.get("tool_result")!.at(-1)!;

    await bashTool.execute(
      "shell",
      { command: "bash", name: "shell-cwd", pty: true },
      undefined,
      undefined,
      ctx,
    );
    const shellChange = "ln -s /etc link && cd link";
    ctx.hasUI = false;
    // The missing `link` target is confirmation-worthy at gate time; simulate
    // an approved execution that creates the symlink and changes cwd.
    fs.symlinkSync("/etc", path.join(workspace, "link"), "dir");
    await toolResult(
      {
        toolName: "write",
        input: { path: "proc://shell-cwd", content: shellChange },
        isError: false,
      },
      ctx,
    );
    const shellBlocked = await toolCall(
      { toolName: "write", input: { path: "proc://shell-cwd", content: "echo secret > .env" } },
      ctx,
    );
    assert.equal(isBlocked(shellBlocked), true);

    ctx.hasUI = true;
    await bashTool.execute(
      "dynamic-shell",
      { command: "bash", name: "dynamic-shell", pty: true },
      undefined,
      undefined,
      ctx,
    );
    ctx.hasUI = false;
    await toolResult(
      {
        toolName: "write",
        input: { path: "proc://dynamic-shell", content: 'cd "$WORKING_DIR"' },
        isError: false,
      },
      ctx,
    );
    const unresolvedCwdBlocked = await toolCall(
      { toolName: "write", input: { path: "proc://dynamic-shell", content: "echo ok" } },
      ctx,
    );
    assert.equal(isBlocked(unresolvedCwdBlocked), true);

    ctx.hasUI = true;
    await bashTool.execute(
      "chain-shell",
      { command: "bash", name: "chain-shell", pty: true },
      undefined,
      undefined,
      ctx,
    );
    const canonicalWorkspace = fs.realpathSync(workspace);
    ctx.hasUI = false;
    const upToRoot = path.relative(canonicalWorkspace, "/") || ".";
    const chainBlocked = await toolCall(
      {
        toolName: "write",
        input: {
          path: "proc://chain-shell",
          content: `true && cd ${upToRoot} && cd etc && touch marker`,
        },
      },
      ctx,
    );
    if (!isBlocked(chainBlocked)) assert.fail("expected chained cd to reach a sensitive directory");

    const missingThenAbsolute = await toolCall(
      {
        toolName: "write",
        input: {
          path: "proc://chain-shell",
          content: "cd missing; cd /etc; touch marker",
        },
      },
      ctx,
    );
    if (!isBlocked(missingThenAbsolute)) {
      assert.fail("expected absolute cd after a missing target to be checked");
    }

    ctx.hasUI = true;
    await bashTool.execute(
      "python",
      { command: "python3", name: "python-cwd", pty: true },
      undefined,
      undefined,
      ctx,
    );
    const chdirCode = `import os\nos.chdir(${JSON.stringify(awsDir)})`;
    ctx.hasUI = false;
    assert.equal(
      await toolCall(
        { toolName: "write", input: { path: "proc://python-cwd", content: chdirCode } },
        ctx,
      ),
      undefined,
    );
    await toolResult(
      {
        toolName: "write",
        input: { path: "proc://python-cwd", content: chdirCode },
        isError: false,
      },
      ctx,
    );
    const pythonBlocked = await toolCall(
      {
        toolName: "write",
        input: { path: "proc://python-cwd", content: "open('credentials', 'w')" },
      },
      ctx,
    );
    assert.equal(isBlocked(pythonBlocked), true);

    for (const handler of host.handlers.get("session_shutdown") ?? []) await handler({}, ctx);
    fs.rmSync(workspace, { recursive: true, force: true });
  });
});

test("direct file tools require one-time attended strictPaths confirmation in auto block mode", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoOnBlock: "block", strictPaths: ["/data/sre-bsj"] }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    let dialogCalls = 0;
    let userChoice: "allow" | "deny" = "allow";
    ctx.ui.select = async (_title: string, choices: string[]) => {
      dialogCalls++;
      return userChoice === "allow" ? choices[0] : choices.at(-1);
    };
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    const cases = [
      { toolName: "write", input: { path: "/data/sre-bsj/.smoke", content: "x" } },
      { toolName: "edit", input: { path: "/data/sre-bsj/.smoke", edits: [{ op: "update", diff: "x" }] } },
      { toolName: "apply_patch", input: { input: "*** Begin Patch\n*** Update File: /data/sre-bsj/.smoke\n@@\n+x\n*** End Patch" } },
      { toolName: "ast_edit", input: { paths: ["/data/sre-bsj/.smoke"], ops: [{ pat: "old", out: "new" }] } },
    ];
    const headlessCtx = makeContext(host.delegated, host.notices, false, "headless-strict");
    headlessCtx.ui.select = ctx.ui.select;
    for (const item of cases) {
      userChoice = "allow";
      assert.equal(await callHandler(item, ctx), undefined, item.toolName);
      assert.equal(await callHandler(item, ctx), undefined, `${item.toolName} must not remember Allow once`);
      userChoice = "deny";
      const denied = await callHandler(item, ctx);
      if (!isBlocked(denied)) assert.fail(`expected denied ${item.toolName} strict write to be blocked`);
      assert.match(denied.reason, /^\[DENY]/, item.toolName);

      const headless = await callHandler(item, headlessCtx);
      if (!isBlocked(headless)) assert.fail(`expected headless ${item.toolName} strict write to be blocked`);
      assert.match(headless.reason, /^\[NEEDS_APPROVAL]/, item.toolName);
    }
    assert.equal(dialogCalls, cases.length * 3);

    const previousUnattended = process.env.OMP_UNATTENDED;
    process.env.OMP_UNATTENDED = "1";
    try {
      userChoice = "allow";
      for (const item of cases) {
        const worker = await callHandler(item, ctx);
        if (!isBlocked(worker)) assert.fail(`expected unattended ${item.toolName} strict write to be blocked`);
        assert.match(worker.reason, /^\[NEEDS_APPROVAL]/, item.toolName);
      }
    } finally {
      if (previousUnattended === undefined) delete process.env.OMP_UNATTENDED;
      else process.env.OMP_UNATTENDED = previousUnattended;
    }
    assert.equal(dialogCalls, cases.length * 3, "headless and worker attempts must not prompt");
  });
});

test("OMP write hashline targets are unwrapped before every path policy", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({
        mode: "auto",
        autoOnBlock: "block",
        strictPaths: ["/data/sre-bsj"],
        protectedPaths: [".env"],
      }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    let dialogCalls = 0;
    ctx.ui.select = async (_title: string, choices: string[]) => {
      dialogCalls++;
      return choices[0];
    };
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    for (const target of ["[/data/sre-bsj/.smoke#A1b2]", "[.env]"]) {
      assert.equal(await callHandler(
        { toolName: "write", input: { path: target, content: "x" } },
        ctx,
      ), undefined, target);
    }
    assert.equal(dialogCalls, 2, "strict and protected hashline paths require confirmation");

    const hardBlocked = await callHandler(
      { toolName: "write", input: { path: "[/etc/passwd#A1b2]", content: "x" } },
      ctx,
    );
    if (!isBlocked(hardBlocked)) assert.fail("expected hashline system write to be hard-blocked");
    assert.match(hardBlocked.reason, /^\[HARD_BLOCK]/);
    assert.equal(dialogCalls, 2);

    ctx.hasUI = false;
    const headless = await callHandler(
      { toolName: "write", input: { path: "[/data/sre-bsj/.smoke#A1b2]", content: "x" } },
      ctx,
    );
    if (!isBlocked(headless)) assert.fail("expected headless hashline strict write to be blocked");
    assert.match(headless.reason, /^\[NEEDS_APPROVAL]/);
    assert.equal(dialogCalls, 2);

    assert.equal(await callHandler(
      { toolName: "write", input: { path: "notes.md", content: "x" } },
      ctx,
    ), undefined);
  });
});

test("literal special-character strictPaths block Bash Eval and file tools without UI", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoOnBlock: "block", strictPaths: ["app/[id]", "literal * ?"] }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, false);
    await host.initialize(ctx);
    const bashTool = host.registered.find((tool) => tool.name === "bash")!;
    const evalTool = host.registered.find((tool) => tool.name === "eval")!;
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;

    let sequence = 0;
    for (const target of ["/work/project/app/[id]/note.md", "/work/project/literal * ?/note.md"]) {
      const bashResult = await bashTool.execute(
        `bash-${sequence++}`,
        { command: `touch ${JSON.stringify(target)}` },
        undefined,
        undefined,
        ctx,
      );
      assert.equal((bashResult.details as Record<string, unknown>).code, "NEEDS_APPROVAL", `Bash ${target}`);
      const evalResult = await evalTool.execute(
        `eval-${sequence++}`,
        { language: "js", code: `await write(${JSON.stringify(target)}, 'x')` },
        undefined,
        undefined,
        ctx,
      );
      assert.equal((evalResult.details as Record<string, unknown>).code, "NEEDS_APPROVAL", `Eval ${target}`);
      const blocked = await callHandler(
        { toolName: "write", input: { path: target, content: "x" } },
        ctx,
      );
      if (!isBlocked(blocked)) assert.fail(`expected headless file-tool strict write to be blocked: ${target}`);
      assert.match(blocked.reason, /^\[NEEDS_APPROVAL]/, target);
    }
    assert.equal(host.delegated.length, 0, "no strict-path write may reach a native tool");
  });
});

test("relative and tilde strictPaths protect the same targets in Bash Eval and file tools", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoOnBlock: "block", strictPaths: ["sandbox", "~/sandbox"] }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    const bashTool = host.registered.find((tool) => tool.name === "bash")!;
    const evalTool = host.registered.find((tool) => tool.name === "eval")!;
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    let dialogCalls = 0;
    ctx.ui.select = async (_title: string, choices: string[]) => {
      dialogCalls++;
      return choices[0];
    };

    let sequence = 0;
    for (const target of ["/work/project/sandbox/.smoke", path.join(home, "sandbox", ".smoke")]) {
      const bashResult = await bashTool.execute(
        `bash-${sequence++}`,
        { command: `touch ${target}` },
        undefined,
        undefined,
        ctx,
      );
      assert.equal(bashResult.content[0].text, "native result", `Bash ${target}`);
      const evalResult = await evalTool.execute(
        `eval-${sequence++}`,
        { language: "js", code: `await write(${JSON.stringify(target)}, 'x')` },
        undefined,
        undefined,
        ctx,
      );
      assert.equal(evalResult.content[0].text, "native result", `Eval ${target}`);
      assert.equal(await callHandler(
        { toolName: "write", input: { path: target, content: "x" } },
        ctx,
      ), undefined, `file tool ${target}`);
    }
    assert.equal(dialogCalls, 6, "every tool confirms both relative and tilde roots");

    assert.equal(await callHandler(
      { toolName: "write", input: { path: "/work/project/other/.smoke", content: "x" } },
      ctx,
    ), undefined);
    assert.equal(dialogCalls, 6, "an unrelated path stays uninterrupted");
  });
});

test("direct file tools apply a root strictPath to descendants", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoOnBlock: "block", strictPaths: ["/"] }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    let dialogCalls = 0;
    ctx.ui.select = async (_title: string, choices: string[]) => {
      dialogCalls++;
      return choices[0];
    };
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    const event = { toolName: "write", input: { path: "/tmp/root-strict-smoke", content: "x" } };
    assert.equal(await callHandler(event, ctx), undefined);
    assert.equal(dialogCalls, 1);

    ctx.hasUI = false;
    try {
      const blocked = await callHandler(event, ctx);
      if (!isBlocked(blocked)) assert.fail("expected headless root strict write to be blocked");
      assert.match(blocked.reason, /^\[NEEDS_APPROVAL]/);
      assert.equal(dialogCalls, 1);
    } finally {
      ctx.hasUI = true;
    }
  });
});

test("shell and Eval proc stdin reuse the complete strictPaths confirmation matrix", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ mode: "auto", autoOnBlock: "block", strictPaths: ["/data/sre-bsj"] }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    const bashTool = host.registered.find((tool) => tool.name === "bash")!;
    await bashTool.execute(
      "strict-shell",
      { command: "bash --version", name: "strict-shell", pty: true },
      undefined,
      undefined,
      ctx,
    );
    await bashTool.execute(
      "strict-python",
      { command: "python3 --version", name: "strict-python", pty: true },
      undefined,
      undefined,
      ctx,
    );
    let dialogCalls = 0;
    let userChoice: "allow" | "deny" = "allow";
    ctx.ui.select = async (_title: string, choices: string[]) => {
      dialogCalls++;
      return userChoice === "allow" ? choices[0] : choices.at(-1);
    };
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    const cases = [
      {
        name: "shell",
        event: { toolName: "write", input: { path: "proc://strict-shell", content: "touch /data/sre-bsj/.smoke" } },
      },
      {
        name: "Eval",
        event: { toolName: "write", input: { path: "proc://strict-python", content: "open('/data/sre-bsj/.smoke', 'w')" } },
      },
      {
        name: "Eval subprocess",
        event: { toolName: "write", input: { path: "proc://strict-python", content: "subprocess.run(['touch', '/data/sre-bsj/.smoke'])" } },
      },
      {
        name: "Eval shell magic",
        event: { toolName: "write", input: { path: "proc://strict-python", content: "!touch /data/sre-bsj/.smoke" } },
      },
      {
        name: "Eval magic after unresolved cwd",
        event: { toolName: "write", input: { path: "proc://strict-python", content: "!cd $D\n!touch /data/sre-bsj/.smoke" } },
      },
    ];
    for (const item of cases) {
      userChoice = "allow";
      assert.equal(await callHandler(item.event, ctx), undefined, item.name);
      assert.equal(await callHandler(item.event, ctx), undefined, `${item.name} must not remember Allow once`);
      userChoice = "deny";
      const denied = await callHandler(item.event, ctx);
      if (!isBlocked(denied)) assert.fail(`expected denied ${item.name} proc strict write to be blocked`);
      assert.match(denied.reason, /^\[DENY]/, item.name);

      ctx.hasUI = false;
      try {
        const blocked = await callHandler(item.event, ctx);
        if (!isBlocked(blocked)) assert.fail(`expected headless ${item.name} proc strict write to be blocked`);
        assert.match(blocked.reason, /^\[NEEDS_APPROVAL]/, item.name);
      } finally {
        ctx.hasUI = true;
      }

      const previousUnattended = process.env.OMP_UNATTENDED;
      process.env.OMP_UNATTENDED = "1";
      try {
        userChoice = "allow";
        const worker = await callHandler(item.event, ctx);
        if (!isBlocked(worker)) assert.fail(`expected unattended ${item.name} proc strict write to be blocked`);
        assert.match(worker.reason, /^\[NEEDS_APPROVAL]/, item.name);
      } finally {
        if (previousUnattended === undefined) delete process.env.OMP_UNATTENDED;
        else process.env.OMP_UNATTENDED = previousUnattended;
      }
    }
    assert.equal(dialogCalls, cases.length * 3, "only attended allow/deny attempts may prompt");
  });
});

test("direct file tools keep L1 hard blocks when strictPaths also match", async () => {
  await withTemporaryHome(async (home) => {
    fs.writeFileSync(
      path.join(home, ".omp", "agent", "smart-approve.json"),
      JSON.stringify({ strictPaths: ["/data/sre-bsj", "/etc", "/dev"] }),
    );
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const ctx = makeContext(host.delegated, host.notices, true);
    await host.initialize(ctx);
    const callHandler = host.handlers.get("tool_call")!.at(-1)!;
    let dialogCalls = 0;
    ctx.ui.select = async (_title: string, choices: string[]) => {
      dialogCalls++;
      return choices[0];
    };
    const secret = "FILE_BODY_MUST_NOT_BE_RECORDED";
    const cases = [
      { toolName: "write", input: { path: "/etc/passwd", content: secret } },
      { toolName: "edit", input: { path: "/etc/passwd", edits: [{ op: "update", diff: secret }] } },
      { toolName: "apply_patch", input: { input: `*** Begin Patch\n*** Update File: /etc/passwd\n@@\n+${secret}\n*** End Patch` } },
      { toolName: "ast_edit", input: { paths: ["/etc/passwd"], ops: [{ pat: "old", out: secret }] } },
    ];
    for (const item of cases) {
      const blocked = await callHandler(item, ctx);
      if (!isBlocked(blocked)) assert.fail(`expected ${item.toolName} L1 hard block`);
      assert.match(blocked.reason, /^\[HARD_BLOCK]/);
      const entry = host.entries.at(-1);
      assert.equal(entry?.customType, "smart-approve");
      const record = entry?.data as DecisionRecord;
      assert.equal(record.decision, "hard_block");
      assert.equal(record.tool, item.toolName);
      assert.equal(record.subject, "/etc/passwd");
      assert.ok(!JSON.stringify(record).includes(secret));
      assert.equal(host.notices.at(-1), `[smart-approve] ${record.reason} · /etc/passwd`);
    }
    for (const target of ["/etc/gshadow", "/dev/loop0"]) {
      const blocked = await callHandler(
        { toolName: "write", input: { path: target, content: secret } },
        ctx,
      );
      if (!isBlocked(blocked)) assert.fail(`expected ${target} L1 hard block`);
      assert.match(blocked.reason, /^\[HARD_BLOCK]/, target);
    }
    assert.equal(dialogCalls, 0);
    const count = host.entries.length;
    assert.equal(await callHandler(
      { toolName: "write", input: { path: "notes.md", content: secret } },
      ctx,
    ), undefined);
    assert.equal(host.entries.length, count);
  });
});

test("OMP retains detached service classification after owner-session shutdown", async () => {
  await withTemporaryHome(async () => {
    const host = makeHost([
      builtin("bash", { native: "bash" }),
      builtin("eval", { native: "eval" }),
      builtin("write", { native: "write" }),
    ]);
    smartApprove(host.api);
    const owner = makeContext(host.delegated, host.notices, true, "owner-session");
    await host.initialize(owner);

    const bashTool = host.registered.find((tool) => tool.name === "bash")!;
    const serviceParams = { command: "bash", name: "detached-shell", pty: true };
    const serviceResult = await bashTool.execute("service", serviceParams, undefined, undefined, owner);
    assert.equal(serviceResult.content[0].text, "native result");
    owner.hasUI = false;

    const toolCall = host.handlers.get("tool_call")!.at(-1)!;
    const toolResult = host.handlers.get("tool_result")!.at(-1)!;
    const dangerousWrite = (ctx: ExtensionCtx) => toolCall(
      { toolName: "write", input: { path: "proc://detached-shell", content: "rm -rf /" } },
      ctx,
    );

    assert.equal(isBlocked(await dangerousWrite(owner)), true);
    await toolResult(
      {
        toolName: "write",
        input: { path: "proc://detached-shell/mode", content: "detached" },
        isError: false,
      },
      owner,
    );

    for (const handler of host.handlers.get("session_shutdown") ?? []) await handler({}, owner);
    const other = makeContext(host.delegated, host.notices, false, "other-session");
    assert.equal(isBlocked(await dangerousWrite(other)), true);

    // Returning it to session lifetime lets the writing session clean it up.
    await toolResult(
      {
        toolName: "write",
        input: { path: "proc://detached-shell/mode", content: "session" },
        isError: false,
      },
      other,
    );
    for (const handler of host.handlers.get("session_shutdown") ?? []) await handler({}, other);
    assert.equal(await dangerousWrite(other), undefined);
  });
});
