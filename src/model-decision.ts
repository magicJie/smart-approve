import type { DecisionVerdict, ModelDecision } from "./types";

const VERDICTS: readonly DecisionVerdict[] = ["allow", "rewrite", "deny_offtask", "deny_severe"];

/** Shared fail-closed validator for native and RPC model decisions. */
export function validateModelDecision(
  value: unknown,
  source: "native" | "rpc",
): ModelDecision | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const candidate = value as Record<string, unknown>;
  if (typeof candidate.verdict !== "string" || !VERDICTS.includes(candidate.verdict as DecisionVerdict)) return null;
  if (typeof candidate.reason !== "string" || !candidate.reason.trim()) return null;
  if (source === "rpc" && candidate.verdict === "rewrite" &&
      (typeof candidate.rewrite_hint !== "string" || !candidate.rewrite_hint.trim())) return null;
  const decision: ModelDecision = {
    verdict: candidate.verdict as DecisionVerdict,
    reason: candidate.reason.trim(),
  };
  if (typeof candidate.rewrite_hint === "string" && candidate.rewrite_hint.trim()) {
    decision.rewrite_hint = candidate.rewrite_hint.trim();
  }
  return decision;
}

/** Deterministic narrowing guidance; never supplies an evasion or bypass. */
export function deterministicRewriteHint(subject: string): string {
  if (/\b(?:curl|wget|fetch)\b[\s\S]*(?:\||<\()/i.test(subject)) {
    return "Separate inspection from execution; do not pipe downloaded or generated content into an interpreter.";
  }
  if (/\b(?:rm|mv|chmod|chown|dd|mkfs)\b/i.test(subject)) {
    return "Narrow the operation to the specific authorized path and remove broad, recursive, or irreversible effects.";
  }
  if (/[;&|]|\$\(|`/.test(subject)) {
    return "Split the operation into the minimum necessary step with one explicit, authorized target.";
  }
  return "Narrow the operation to the exact authorized target and remove unrelated side effects.";
}
