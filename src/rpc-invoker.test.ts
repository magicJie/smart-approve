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
const fs = require("node:fs");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const send = (frame) => process.stdout.write(JSON.stringify(frame) + "\\n");
let ignoreTerm = false;
process.on("SIGTERM", () => { if (!ignoreTerm) process.exit(0); });
rl.on("line", (line) => {
  const frame = JSON.parse(line);
  if (frame.type === "prompt") {
    if (frame.message === "stuck") {
      ignoreTerm = true;
      fs.writeFileSync(${JSON.stringify(path.join(dir, "stuck.pid"))}, String(process.pid));
      setTimeout(() => {
        send({ type: "agent_end", isTerminal: true, messages: [{ role: "assistant", content: "stale" }] });
      }, 1600);
      return;
    }
    const delay = frame.message === "slow" ? 90 : 0;
    setTimeout(() => send({ type: "agent_end", isTerminal: true, messages: [{ role: "assistant", content: frame.message }] }), delay);
  }
});
send({ type: "ready", protocolVersion: 1 });
`, { mode: 0o700 });
  return bin;
}

test("RPC timeout kills a stuck child and isolates late frames from the next request", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "smart-approve-rpc-stuck-"));
  const invoker = new RpcModelInvoker(fakeRpc(dir), new Logger(dir), 0);
  let stuckPid: number | undefined;
  try {
    const started = Date.now();
    assert.equal(await invoker.prompt("@tiny", "stuck", { timeoutMs: 20 }), null);
    assert.equal(await invoker.prompt("@tiny", "slow", { timeoutMs: 3_000 }), "slow");
    stuckPid = Number(fs.readFileSync(path.join(dir, "stuck.pid"), "utf8"));
    assert.ok(Date.now() - started >= 1_500, "abort grace elapsed before forced cleanup");
    assert.equal(invoker.isAlive, true, "replacement child is alive");
    await new Promise((resolve) => setTimeout(resolve, 650));
    assert.throws(() => process.kill(stuckPid!, 0), (error: NodeJS.ErrnoException) => error.code === "ESRCH");
  } finally {
    invoker.dispose();
    if (stuckPid !== undefined) {
      try { process.kill(stuckPid, "SIGKILL"); } catch { /* already reaped */ }
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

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
