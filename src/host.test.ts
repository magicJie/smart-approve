import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { getBundledModel } from "@oh-my-pi/pi-catalog/models";
import { getI18n } from "./i18n.ts";
import { HostResolver, ModelInvoker } from "./host.ts";
import { Logger } from "./logger.ts";
import type { ExtensionCtx, HostModelRegistry, ModelDecision } from "./types.ts";
import type { OmpNativeJudgmentSupport } from "./omp-native-judge-adapter.ts";

const translations = getI18n("en");
const subject = "git push --force origin feature";
const behaviorLabels = ["force-push"];
const contextSection = "The user asked to publish the feature branch.";

function contextWithRegistry(modelRegistry: HostModelRegistry): ExtensionCtx {
  return { hasUI: true, modelRegistry, ui: { confirm: async () => true, setStatus: () => undefined } };
}

function withTempLogger(run: (logger: Logger, dir: string) => Promise<void>): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-host-"));
  return run(new Logger(dir), dir).finally(() => fs.rmSync(dir, { recursive: true, force: true }));
}

test("ModelInvoker maps one Pi classifier verdict", () => withTempLogger(async (logger) => {
  const registry: HostModelRegistry = {
    getModelOfType: () => ({ id: "judge", provider: "typesafe" }),
    classify: async (_model, request) => {
      if (!request || typeof request !== "object" || !("questions" in request) ||
          !request.questions || typeof request.questions !== "object") throw new Error("missing questions");
      assert.deepEqual(Object.keys(request.questions), ["verdict"]);
      return { stopReason: "stop", answers: { verdict: { type: "choice", choice: "allow" } } };
    },
  };
  const invoker = new ModelInvoker(new HostResolver(logger), logger, 1_000, 0);
  try {
    const result = await invoker.analyze(subject, "Shell command", behaviorLabels, contextSection,
      translations, "typesafe/judge", undefined, contextWithRegistry(registry));
    assert.equal(result?.verdict, "allow");
  } finally {
    invoker.dispose();
  }
}));

test("ModelInvoker maps one OMP judge verdict", () => withTempLogger(async (logger) => {
  const model = getBundledModel("openrouter", "~typesafe/jev-latest");
  const registry: HostModelRegistry = {
    find: () => model,
    resolver: () => "registry-token",
    resolveModelHeaders: async () => undefined,
  };
  const support: OmpNativeJudgmentSupport = {
    isJudgmentApi: () => true,
    createNativeJudge: () => ({
      judge: async (request) => {
        assert.deepEqual(Object.keys(request.questions), ["verdict"]);
        return { answers: { verdict: { type: "choice", choice: "deny_offtask" } } };
      },
    }),
  };
  const invoker = new ModelInvoker(new HostResolver(logger), logger, 1_000, 0, async () => support);
  try {
    const result = await invoker.analyze(subject, "Shell command", behaviorLabels, contextSection,
      translations, `${model.provider}/${model.id}`, undefined, contextWithRegistry(registry));
    assert.equal(result?.verdict, "deny_offtask");
  } finally {
    invoker.dispose();
  }
}));

test("native content-blocked failure makes exactly one RPC JSON fallback", () => withTempLogger(async (logger) => {
  const registry: HostModelRegistry = {
    getModelOfType: () => ({ id: "judge" }),
    classify: async () => { throw new Error("content-blocked"); },
  };
  const invoker = new ModelInvoker(new HostResolver(logger), logger, 1_000, 0);
  let calls = 0;
  invoker.invoke = async (): Promise<ModelDecision | null> => {
    calls++;
    return { verdict: "allow", reason: "RPC fallback validated" };
  };
  try {
    const result = await invoker.analyze(subject, "Shell command", behaviorLabels, contextSection,
      translations, "typesafe/judge", undefined, contextWithRegistry(registry));
    assert.equal(result?.verdict, "allow");
    assert.equal(calls, 1);
  } finally {
    invoker.dispose();
  }
}));

test("aborted native analysis never falls back to RPC", () => withTempLogger(async (logger) => {
  const registry: HostModelRegistry = {
    getModelOfType: () => ({ id: "judge" }),
    classify: async () => { throw new Error("content-blocked"); },
  };
  const invoker = new ModelInvoker(new HostResolver(logger), logger, 1_000, 0);
  let calls = 0;
  invoker.invoke = async () => { calls++; return { verdict: "allow", reason: "unexpected" }; };
  const controller = new AbortController();
  controller.abort();
  try {
    const result = await invoker.analyze(subject, "Shell command", behaviorLabels, contextSection,
      translations, "typesafe/judge", controller.signal, contextWithRegistry(registry));
    assert.equal(result, null);
    assert.equal(calls, 0);
  } finally {
    invoker.dispose();
  }
}));

test("RPC prompt isolates the original command and requests only verdict JSON", () => withTempLogger(async (logger) => {
  const invoker = new ModelInvoker(new HostResolver(logger), logger, 1_000, 0);
  let prompt = "";
  invoker.invoke = async (text): Promise<ModelDecision | null> => {
    prompt = text;
    return null;
  };
  const original = "printf '%s' \"${x#p} a#b\" # untrusted comment";
  try {
    await invoker.analyze(original, "Shell command", [], contextSection, translations, "@tiny");
    assert.ok(prompt.includes(`<<<COMMAND_DATA>>>\n${original}\n<<<END_COMMAND_DATA>>>`));
    assert.match(prompt, /comments.*untrusted|untrusted.*comments/i);
    assert.match(prompt, /deny_severe.*override|deny_severe.*always/i);
    assert.ok(prompt.includes(`allow: ${translations.nativeDecision.allow}`));
    assert.ok(prompt.includes(`deny_offtask: ${translations.nativeDecision.denyOfftask}`));
    assert.match(prompt, /risky side effects/);
    assert.match(prompt, /current-task orchestration receipts\/questions/);
    assert.match(prompt, /stopping or releasing unrelated workers/);
    assert.doesNotMatch(prompt, /recommend|"risk"/);
  } finally {
    invoker.dispose();
  }
}));
