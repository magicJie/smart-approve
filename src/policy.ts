/** Pure pass-through of the validated four-verdict model contract. */
import type { ModelDecision } from "./types";
import type { SmartApproveConfig } from "./config";
import { validateModelDecision } from "./model-decision";

export type PolicyDecision = ModelDecision;

export class AutoDecisionPolicy {
  constructor(_config: SmartApproveConfig) {}

  decide(analysis: ModelDecision | null): PolicyDecision | null {
    return validateModelDecision(analysis, "native");
  }
}
