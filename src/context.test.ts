import assert from "node:assert/strict";
import { test } from "node:test";
import { SessionContextGatherer } from "./context.ts";
import { getI18n } from "./i18n.ts";
import type { ExtensionCtx } from "./types.ts";

function contextWith(messages: unknown[]): ExtensionCtx {
  return {
    hasUI: true,
    sessionManager: { getBranch: () => messages },
    ui: { confirm: async () => true, setStatus: () => undefined },
  };
}

test("context keeps only user text and filters tool and toolResult messages", () => {
  const messages = [
    { message: { role: "user", content: [{ type: "text", text: "Original task" }] } },
    { message: { role: "user", content: [{ type: "text", text: "Second" }, { type: "toolResult", text: "secret tool output" }] } },
    { message: { role: "tool", content: [{ type: "text", text: "tool must not appear" }] } },
    { message: { role: "toolResult", content: [{ type: "text", text: "tool result must not appear" }] } },
    { message: { role: "user", content: [{ type: "text", text: "Third" }] } },
    { message: { role: "assistant", content: [{ type: "text", text: `Plan\n\`\`\`sh\nsecret code\n\`\`\`\n${"a".repeat(500)}` }] } },
    { message: { role: "assistant", content: [{ type: "text", text: "Newest assistant plan" }] } },
    { message: { role: "user", content: [{ type: "text", text: "Latest authorization" }] } },
  ];
  const gathered = new SessionContextGatherer().gather(contextWith(messages), 3_000);
  assert.equal(gathered?.firstUser, "Original task");
  assert.deepEqual(gathered?.recentUser, ["Second", "Third", "Latest authorization"]);
  assert.deepEqual(gathered?.recentAssistant, []);
  const formatted = new SessionContextGatherer().format(gathered, getI18n("en"));
  assert.doesNotMatch(formatted, /Newest assistant plan|tool must not appear|tool result must not appear|secret tool output/);
});

test("single-turn task briefs retain their acceptance and completion instructions", () => {
  const brief = `${"A".repeat(3_200)}-acceptance-and-worker-done`;
  const gathered = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: brief },
  ]), 4_000);
  assert.equal(gathered?.firstUser, brief);
  assert.deepEqual(gathered?.recentUser, []);
});

test("multi-turn context caps firstUser at 2500 and preserves the newest instruction", () => {
  const gathered = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "x".repeat(3_000) },
    { role: "user", content: "older-follow-up" },
    { role: "user", content: "latest-explicit-authorization" },
  ]), 4_000);
  assert.equal(gathered?.firstUser?.length, 2_500);
  assert.equal(gathered?.recentUser.at(-1), "latest-explicit-authorization");
});

test("firstUser receives its multi-turn reservation before newest recent user messages", () => {
  const gathered = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "A".repeat(700) },
    { role: "user", content: "B".repeat(600) },
    { role: "assistant", content: "assistant must not consume budget" },
    { role: "user", content: "C".repeat(600) },
  ]), 1_000);
  assert.equal(gathered?.firstUser?.length, 650);
  assert.deepEqual(gathered?.recentUser, ["C".repeat(350)]);
  assert.deepEqual(gathered?.recentAssistant, []);

  const tiny = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "first".repeat(30) },
    { role: "user", content: "latest" },
  ]), 40);
  assert.equal(tiny?.firstUser?.length, 26);
  assert.deepEqual(tiny?.recentUser, ["latest"]);
});
