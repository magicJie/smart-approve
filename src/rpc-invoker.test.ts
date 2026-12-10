import assert from "node:assert/strict";
import { test } from "node:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { RpcModelInvoker } from "./rpc-invoker.ts";
import { Logger } from "./logger.ts";

function fakeRpc(dir: string): string {
  const bin = path.join(dir, "fake-rpc");
  fs.writeFileSync(bin, `#!${process.execPath}
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const send = (frame) => process.stdout.write(JSON.stringify(frame) + "\\n");
rl.on("line", (line) => {
  const frame = JSON.parse(line);
  if (frame.type === "prompt") {
    const delay = frame.message === "slow" ? 90 : 0;
    setTimeout(() => send({ type: "agent_end", isTerminal: true, messages: [{ role: "assistant", content: frame.message }] }), delay);
  }
});
send({ type: "ready", protocolVersion: 1 });
`, { mode: 0o700 });
  return bin;
}

test("RPC timeout starts at enqueue and a timed-out queued prompt never runs", async () => {
  // Integration boundary: a real child process and platform timers are the behavior under test.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-rpc-deadline-"));
  const invoker = new RpcModelInvoker(fakeRpc(dir), new Logger(dir), 0);
  try {
    const first = invoker.prompt("@tiny", "slow", { timeoutMs: 0 });
    const started = Date.now();
    const second = await invoker.prompt("@tiny", "queued", { timeoutMs: 20 });
    const elapsed = Date.now() - started;
    assert.equal(second, null);
    assert.ok(elapsed < 80, `queued prompt waited ${elapsed}ms instead of its enqueue deadline`);
    assert.equal(await first, "slow");
  } finally {
    invoker.dispose();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
