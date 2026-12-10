/**
 * Smart Approve — runtime mode manager.
 *
 * Owns dynamic switching between interactive / auto approval mode from
 * the TUI slash command.  Changes apply immediately in memory and are
 * selectively persisted by ConfigStore so they survive restarts without
 * clobbering other user-edited config fields.
 */

import type { ConfigStore } from "./config";
import type { ApprovalMode } from "./config";
import type { LoggerLike } from "./logger";

export type ProcInputCoverage = "false" | "shell-only" | "tracked";

/** Protection surfaces currently enabled for this host. */
export interface CoverageSummary {
  bash: boolean;
  eval: boolean;
  procInput: ProcInputCoverage;
  protectedPaths: boolean;
}

export class ModeManager {
  constructor(
    private readonly configStore: ConfigStore,
    private readonly logger: LoggerLike,
    private readonly coverage: CoverageSummary,
  ) {}

  /** Flip interactive <-> auto. Changes stay session-local unless persisted explicitly. */
  toggle(persist = false): ApprovalMode {
    const next: ApprovalMode = this.configStore.config.mode === "auto" ? "interactive" : "auto";
    return this.set(next, persist);
  }

  /** Switch to a specific mode; persist only on explicit request. */
  set(mode: ApprovalMode, persist = false): ApprovalMode {
    this.configStore.update({ mode });
    if (persist) this.configStore.persist();
    this.logger.log(`mode-manager: switched to ${mode}`);
    return mode;
  }

  /** Human-readable status block for `/smart-approve status`. */
  status(): string {
    const c = this.configStore.config;
    return [
      `mode: ${c.mode}`,
      `autoOnBlock: ${c.autoOnBlock}`,
      `interactiveOnBlock: ${c.interactiveOnBlock}`,
      `autoBlockRisk: ${c.autoBlockRisk} (legacy ignored key)`,
      `autoFallback: ${c.autoFallback} (legacy ignored key)`,
      `autoInHeadless: ${c.autoInHeadless}`,
      `llmAnalysis: ${c.llmAnalysis}`,
      `coverage: bash=${this.coverage.bash} eval=${this.coverage.eval} proc-input=${this.coverage.procInput} protected-paths=${this.coverage.protectedPaths ? "direct-tools" : "false"}`,
      "eval-scope: current cell only; helpers or MCP calls created in earlier cells are not visible to static review",
    ].join("\n");
  }
}
