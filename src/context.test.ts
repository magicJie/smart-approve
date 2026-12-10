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

test("context keeps only user text plus one bounded non-authoritative assistant excerpt", () => {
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
  assert.deepEqual(gathered?.recentAssistant, ["Newest assistant plan"]);
  const formatted = new SessionContextGatherer().format(gathered, getI18n("en"));
  assert.match(formatted, /non-authoritative/i);
  assert.doesNotMatch(formatted, /tool must not appear|tool result must not appear|secret tool output/);
});

test("latest user instruction survives a small context budget", () => {
  const gathered = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "x".repeat(1_000) },
    { role: "user", content: "latest-explicit-authorization" },
  ]), 40);
  assert.equal(gathered?.recentUser.at(-1), "latest-explicit-authorization");
});

test("assistant excerpts remove code blocks and cap at 400 characters", () => {
  const gathered = new SessionContextGatherer().gather(contextWith([
    { role: "user", content: "task" },
    { role: "assistant", content: `before\`\`\`js\nprivate code\n\`\`\`after${"z".repeat(500)}` },
  ]), 2_000);
  assert.equal(gathered?.recentAssistant.length, 1);
  assert.ok((gathered?.recentAssistant[0].length ?? 0) <= 400);
  assert.doesNotMatch(gathered?.recentAssistant[0] ?? "", /private code/);
});
