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

test("latest user instruction survives after the first-user allocation", () => {
  const gathered = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "x".repeat(1_000) },
    { role: "user", content: "latest-explicit-authorization" },
  ]), 1_100);
  assert.equal(gathered?.firstUser?.length, 1_000);
  assert.equal(gathered?.recentUser.at(-1), "latest-explicit-authorization");
});

test("firstUser receives budget before newest recent user messages and assistant text is excluded", () => {
  const gathered = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "A".repeat(700) },
    { role: "user", content: "B".repeat(600) },
    { role: "assistant", content: "assistant must not consume budget" },
    { role: "user", content: "C".repeat(600) },
  ]), 1_000);
  assert.equal(gathered?.firstUser?.length, 700);
  assert.deepEqual(gathered?.recentUser, ["C".repeat(300)]);
  assert.deepEqual(gathered?.recentAssistant, []);

  const tiny = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "first".repeat(30) },
    { role: "user", content: "latest" },
  ]), 40);
  assert.equal(tiny?.firstUser?.length, 40);
  assert.deepEqual(tiny?.recentUser, []);
});
