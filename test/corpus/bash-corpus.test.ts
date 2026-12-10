import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { analyzeBashOperation, extractSimpleFileTargets } from "../../src/behaviors.ts";

function runBash(script: string, files: Record<string, string> = {}) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "sa-slim-corpus-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      const target = path.join(cwd, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, content);
    }
    return spawnSync("bash", ["--norc"], { input: script, cwd, encoding: "utf8" });
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
}

test("quoted heredoc bodies stay data and later file targets survive", () => {
  const script = "cat <<'EOF'\nrm -rf /tmp/body-data\nEOF\ncat note\n";
  const truth = runBash(script, { note: "MARK_note\n" });
  assert.ok(truth.stdout.endsWith("MARK_note\n"));
  const targets = extractSimpleFileTargets(script, "/tmp");
  assert.deepEqual(targets.targets, [{ value: "note", cwd: "/tmp" }]);
  assert.equal(targets.undeterminable, false);
  assert.equal(analyzeBashOperation(script, "/tmp", "/tmp").hardBlocked, false);
});

test("executed heredoc payloads still pass through L1", () => {
  assert.equal(analyzeBashOperation("sh <<'EOF'\nrm -rf /\nEOF\n", "/tmp", "/tmp").hardBlocked, true);
});

test("unquoted heredoc substitutions are undeterminable without becoming targets", () => {
  const targets = extractSimpleFileTargets("cat <<EOF\n$(cat note)\nEOF\ncat later\n", "/tmp");
  assert.equal(targets.undeterminable, true);
  assert.deepEqual(targets.targets, [{ value: "later", cwd: "/tmp" }]);
});

test("dynamic cd never registers relative targets against a stale cwd", () => {
  const targets = extractSimpleFileTargets('cd "$SUB"; cat note; cat /absolute/path', "/tmp");
  assert.equal(targets.undeterminable, true);
  assert.deepEqual(targets.targets, [{ value: "/absolute/path", cwd: "/tmp" }]);
});

test("attached output and input redirection operands remain domain-visible", () => {
  const targets = extractSimpleFileTargets("sort -oout.tsv in.tsv; cat < input.tsv", "/tmp");
  assert.equal(targets.undeterminable, false);
  assert.deepEqual(targets.targets.map((target) => target.value).sort(), ["in.tsv", "input.tsv", "out.tsv"]);
});
