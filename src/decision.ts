/** Unified, best-effort decision audit for session history and the rotating log. */
import type { ExtensionAPI, ExtensionCtx } from "./types";
import type { LoggerLike } from "./logger";

export type DecisionKind =
  | "allowlist"
  | "allow"
  | "rewrite"
  | "deny"
  | "hard_block"
  | "needs_approval"
  | "user_allowed"
  | "user_denied";

export interface DecisionRecord {
  v: 1;
  ts: string;
  tool: string;
  decision: DecisionKind;
  reason?: string;
  verdict?: string;
  severe?: true;
  hint?: string;
  behaviors?: string[];
  remember?: string;
  subject: string;
  cwd: string;
  sessionId?: string;
}

export type DecisionInput = Omit<DecisionRecord, "v" | "ts" | "subject" | "sessionId"> & {
  subject: string;
};

const GENERIC_BEHAVIORS: Record<string, true> = {
  "需要模型审查": true,
  "Model review required": true,
};

/** Collapse whitespace and truncate by Unicode code point, never UTF-16 unit. */
export function compactSubject(value: string, maxChars: number): string {
  const chars = Array.from(value.replace(/\s+/gu, " ").trim());
  if (chars.length <= maxChars) return chars.join("");
  return maxChars <= 1
    ? chars.slice(0, maxChars).join("")
    : `${chars.slice(0, maxChars - 1).join("")}…`;
}

export function formatDecisionToast(category: string, subject: string): string {
  return `[smart-approve] ${category} · ${compactSubject(subject, 100)}`;
}

function usefulBehaviors(labels: string[] | undefined): string[] | undefined {
  const filtered = labels?.map((label) => label.trim())
    .filter((label) => label && !GENERIC_BEHAVIORS[label]);
  return filtered?.length ? filtered : undefined;
}

export class DecisionRecorder {
  constructor(
    private readonly pi: Pick<ExtensionAPI, "appendEntry"> | undefined,
    private readonly logger: LoggerLike,
  ) {}

  /** Write one decision to both sinks; either sink may fail independently. */
  recordDecision(ctx: ExtensionCtx, input: DecisionInput): void {
    let sessionId: string | undefined;
    try {
      sessionId = ctx.sessionManager?.getSessionId?.();
    } catch {
      // A host session-id failure must not suppress either audit sink.
    }

    let rec: DecisionRecord;
    try {
      const behaviors = usefulBehaviors(input.behaviors);
      rec = {
        v: 1,
        ts: new Date().toISOString(),
        tool: input.tool,
        decision: input.decision,
        ...(input.reason ? { reason: compactSubject(input.reason, 200) } : {}),
        ...(input.verdict ? { verdict: input.verdict } : {}),
        ...(input.severe ? { severe: true as const } : {}),
        ...(input.hint ? { hint: compactSubject(input.hint, 200) } : {}),
        ...(behaviors ? { behaviors } : {}),
        ...(input.remember ? { remember: input.remember } : {}),
        subject: compactSubject(input.subject, 200),
        cwd: input.cwd,
        ...(sessionId ? { sessionId } : {}),
      };
    } catch {
      return;
    }

    try {
      this.pi?.appendEntry?.("smart-approve", rec);
    } catch {
      // Session history is best-effort and must never change authorization.
    }
    try {
      this.logger.log(`decision ${JSON.stringify(rec)}`);
    } catch {
      // The rotating log is also best-effort and must never change authorization.
    }
  }
}
