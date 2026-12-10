import type { DecisionVerdict, ModelDecision } from "./types";
import type { I18n } from "./i18n";
import { deterministicRewriteHint, validateModelDecision } from "./model-decision";

export interface NativeDecisionInput {
  subject: string;
  subjectLabel: string;
  behaviorLabels: string[];
  contextSection: string;
}

export type NativeDecisionState = Record<string, string | string[]>;

export interface NativeDecisionChoiceQuestion {
  type: "choice";
  instructions: string;
  criteria: Record<string, string>;
}

export type NativeDecisionQuestions = Record<string, NativeDecisionChoiceQuestion>;

/** One neutral classification question; no risk/recommendation batch. */
export class NativeDecisionProtocol {
  state(input: NativeDecisionInput): NativeDecisionState {
    return {
      contextSection: input.contextSection,
      detectedBehaviors: input.behaviorLabels,
      subjectLabel: input.subjectLabel,
      commandOrCode: input.subject,
    };
  }

  questions(t: I18n): NativeDecisionQuestions {
    const decision = t.nativeDecision;
    return {
      verdict: {
        type: "choice",
        instructions: `${decision.classifyOnly} ${decision.verdictInstructions}`,
        criteria: {
          allow: decision.allow,
          rewrite: decision.rewrite,
          deny_offtask: decision.denyOfftask,
          deny_severe: decision.denySevere,
        },
      },
    };
  }

  parse(result: unknown, subject: string): ModelDecision | null {
    if (!result || typeof result !== "object" || Array.isArray(result) || !("answers" in result)) return null;
    const answers = result.answers;
    if (!answers || typeof answers !== "object" || Array.isArray(answers) || !("verdict" in answers)) return null;
    const answer = answers.verdict;
    if (!answer || typeof answer !== "object" || Array.isArray(answer) ||
        !("type" in answer) || !("choice" in answer) ||
        answer.type !== "choice" || typeof answer.choice !== "string") return null;
    const verdict = answer.choice as DecisionVerdict;
    const decision = validateModelDecision({
      verdict,
      reason: `Native classifier selected ${verdict}`,
      ...(verdict === "rewrite" ? { rewrite_hint: deterministicRewriteHint(subject) } : {}),
    }, "native");
    return decision;
  }
}
