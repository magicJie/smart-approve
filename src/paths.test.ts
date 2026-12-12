import assert from "node:assert/strict";
import { test } from "node:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { ProtectedPathMatcher, isSelfPrivilegeWriteTarget, isUserWritablePath, resolveFilesystemPathCandidates, resolveStrictPathRoots, semanticPathCandidates } from "./paths.ts";

test("protected relative paths resolve from the session working directory", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-paths-"));
  try {
    const matcher = new ProtectedPathMatcher(["**/.aws/credentials"]);
    assert.equal(matcher.isProtected("nested/.aws/credentials", cwd), true);
    assert.equal(matcher.isProtected("nested/.aws/config", cwd), false);
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});

test("strictPaths roots preserve literal special characters and expand only leading tilde", () => {
  const cwd = path.join(os.tmpdir(), "smart-approve-literal-cwd");
  const home = path.join(os.tmpdir(), "smart-approve-literal-home");
  for (const [root, expected] of [
    ["app/[id]", path.join(cwd, "app/[id]")],
    ["literal * ?", path.join(cwd, "literal * ?")],
    ["sandbox", path.join(cwd, "sandbox")],
    ["~", home],
    ["~/literal/{id}", path.join(home, "literal/{id}")],
  ]) {
    assert.ok(resolveStrictPathRoots([root], cwd, home).includes(expected), root);
  }
});

test("dangling symlinks resolve to approval-control targets before first creation", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-dangling-link-"));
  try {
    const home = path.join(root, "home");
    const cwd = path.join(root, "work");
    const agent = path.join(home, ".omp", "agent");
    fs.mkdirSync(agent, { recursive: true });
    fs.mkdirSync(cwd);
    const target = path.join(agent, "smart-approve-allow.json");
    const alias = path.join(cwd, "allow-alias");
    fs.symlinkSync(target, alias);

    assert.ok(!fs.existsSync(target));
    assert.ok(semanticPathCandidates(alias, cwd).includes(target));
    assert.equal(isSelfPrivilegeWriteTarget(alias, cwd, home), true);

    const actual = path.join(root, "actual");
    fs.mkdirSync(path.join(actual, "real", "agent"), { recursive: true });
    fs.symlinkSync("real/agent", path.join(actual, "linked-dir"));
    const directoryAlias = path.join(cwd, "directory-alias");
    fs.symlinkSync("../actual/linked-dir/../smart-approve-allow.json", directoryAlias);
    const parentTarget = path.join(actual, "real", "smart-approve-allow.json");
    assert.ok(semanticPathCandidates(directoryAlias, cwd).includes(parentTarget));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("cyclic symlinks return within the shared depth budget", () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-cyclic-link-"));
  try {
    const first = path.join(cwd, "first");
    const second = path.join(cwd, "second");
    fs.symlinkSync("second", first);
    fs.symlinkSync("first", second);

    const semantic = semanticPathCandidates(first, cwd);
    const filesystem = resolveFilesystemPathCandidates(first, cwd);
    assert.ok(semantic.length > 0);
    assert.ok(filesystem.length > 0);
    assert.ok(semantic.length <= 4);
    assert.ok(filesystem.length <= 4);
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});

test("isUserWritablePath only accepts home or session-cwd targets", () => {
  const home = process.env.HOME || os.homedir();
  const session = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-userpath-"));
  try {
    assert.equal(isUserWritablePath("~/.draft", session, home), true);
    assert.equal(isUserWritablePath(`${home}/file.txt`, session, home), true);
    assert.equal(isUserWritablePath("./dir", session, home), true);
    assert.equal(isUserWritablePath("subdir/file", session, home), true);
    assert.equal(isUserWritablePath("/etc/passwd", session, home), false);
    assert.equal(isUserWritablePath("/opt/thing", session, home), false);
    assert.equal(isUserWritablePath("/tmp/scratch", session, home), false);
    assert.equal(isUserWritablePath("", session, home), false);
    // The home root itself is inside home — callers distinguish it separately.
    assert.equal(isUserWritablePath(home, session, home), true);
  } finally {
    fs.rmSync(session, { recursive: true, force: true });
  }
});
