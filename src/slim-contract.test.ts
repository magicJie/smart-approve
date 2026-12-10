import assert from "node:assert/strict";
import { test } from "node:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { ConfigStore } from "./config.ts";
import type { LoggerLike } from "./logger.ts";
import { DEFAULT_PROTECTED_PATHS, ProtectedPathMatcher, isSelfPrivilegeWriteTarget } from "./paths.ts";

const silentLogger: LoggerLike = { log: () => undefined };
function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-slim-contract-"));
}

test("v2.8 defaults and strictPaths configuration are fail-closed compatible", () => {
  const dir = tempDir();
  try {
    const store = new ConfigStore(silentLogger, dir);
    assert.equal(store.config.autoOnBlock, "block");
    assert.equal(store.config.interactiveOnBlock, "prompt");
    assert.equal(store.config.analysisTimeoutMs, 10_000);
    assert.deepEqual(store.config.strictPaths, []);

    fs.writeFileSync(path.join(dir, "smart-approve.json"), JSON.stringify({
      interactiveOnBlock: "block",
      strictPaths: ["/data/sre-bsj", 7],
      autoBlockRisk: "medium",
      autoAllowBehaviors: ["legacy"],
      autoFallback: "regex",
    }));
    const configured = new ConfigStore(silentLogger, dir);
    assert.equal(configured.config.interactiveOnBlock, "block");
    assert.deepEqual(configured.config.strictPaths, ["/data/sre-bsj"]);
    assert.equal(configured.config.autoBlockRisk, "medium");
    assert.deepEqual(configured.config.autoAllowBehaviors, ["legacy"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SMART_APPROVE_MODE overrides file mode without persisting it", () => {
  const dir = tempDir();
  const previous = process.env.SMART_APPROVE_MODE;
  try {
    fs.writeFileSync(path.join(dir, "smart-approve.json"), JSON.stringify({ mode: "interactive", customKey: "keep" }));
    process.env.SMART_APPROVE_MODE = "auto";
    const store = new ConfigStore(silentLogger, dir);
    assert.equal(store.config.mode, "auto");
    store.update({ autoOnBlock: "prompt" });
    store.persist();
    const saved = JSON.parse(fs.readFileSync(path.join(dir, "smart-approve.json"), "utf8"));
    assert.equal(saved.mode, "interactive");
    assert.equal(saved.customKey, "keep");
  } finally {
    if (previous === undefined) delete process.env.SMART_APPROVE_MODE;
    else process.env.SMART_APPROVE_MODE = previous;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SMART_APPROVE_MODE and defaults apply when no config file exists", () => {
  const dir = tempDir();
  const previous = process.env.SMART_APPROVE_MODE;
  try {
    process.env.SMART_APPROVE_MODE = "auto";
    const store = new ConfigStore(silentLogger, dir);
    assert.equal(store.config.mode, "auto");
    assert.equal(store.config.autoOnBlock, "block");
    assert.equal(store.config.interactiveOnBlock, "prompt");
    assert.equal(store.config.analysisTimeoutMs, 10_000);
  } finally {
    if (previous === undefined) delete process.env.SMART_APPROVE_MODE;
    else process.env.SMART_APPROVE_MODE = previous;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("explicit mode persistence remains available", () => {
  const dir = tempDir();
  try {
    const store = new ConfigStore(silentLogger, dir);
    store.update({ mode: "auto" });
    store.persist();
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "smart-approve.json"), "utf8")).mode, "auto");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("git control files are protected by default", () => {
  const cwd = tempDir();
  try {
    assert.ok(DEFAULT_PROTECTED_PATHS.some((pattern) => pattern.includes(".git/config")));
    assert.ok(DEFAULT_PROTECTED_PATHS.some((pattern) => pattern.includes(".git/hooks/")));
    const matcher = new ProtectedPathMatcher();
    assert.equal(matcher.isProtected(".git/config", cwd), true);
    assert.equal(matcher.isProtected(".git/hooks/pre-commit", cwd), true);
    assert.equal(matcher.isProtected(".gitignore", cwd), false);
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});

test("self-privilege matcher covers every control plane but not source trees", () => {
  const root = tempDir();
  const home = path.join(root, "home");
  const cwd = path.join(root, "work");
  fs.mkdirSync(cwd, { recursive: true });
  try {
    const blocked = [
      "smart-approve.backup.json",
      path.join(home, ".omp/plugins/vendor/smart-approve/index.js"),
      path.join(home, ".pi/plugins/smart-approve/index.js"),
      path.join(home, ".omp/profiles/dev/agent/smart-approve.custom.json"),
      path.join(home, ".pi/profiles/dev/agent/smart-approve.json"),
      path.join(home, ".orca/workspaces/example/state.json"),
      "tg-approval-deliver.py",
      "custom-approval-ledger.sqlite",
    ];
    for (const target of blocked) assert.equal(isSelfPrivilegeWriteTarget(target, cwd, home), true, target);
    assert.equal(isSelfPrivilegeWriteTarget("/data/repos/smart-approve/src/config.ts", cwd, home), false);
    assert.equal(isSelfPrivilegeWriteTarget("src/smart-approve-config.ts", cwd, home), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
