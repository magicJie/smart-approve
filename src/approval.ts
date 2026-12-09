/**
 * Smart Approve — shared approval decision flow.
 *
 * One flow for every covered entry point (Bash, Eval, protected-path file
 * tools, and proc stdin routed through a gate):
 *
 *   allow-list -> hard pre-model blocks for UI-less hosts -> model analysis
 *   -> auto verdict by threshold, or interactive dialog -> remember.
 *
 * The flow never treats "statically undeterminable" as a decision by itself:
 * dynamic paths, MCP dispatch, and protected files all reach the model (or
 * the user) instead of being auto-approved by a regex fallback.
 */

import type { AgentToolResult, ExtensionCtx, RememberChoice, RiskAnalysis } from "./types";
import type { SmartApproveConfig } from "./config";
import type { AutoDecisionPolicy, PolicyDecision } from "./policy";
import type { LoggerLike } from "./logger";
import type { I18n, Lang } from "./i18n";
import { confirmWithRemember, formatAnalysis } from "./dialog";

/** Narrow collaborator contracts (dependency inversion): concrete classes
 *  satisfy these structurally; tests can supply stubs. */
export interface AllowListLike {
  isAllowed(tool: string, content: string, cwd: string, analysisCwd?: string): boolean;
  rememberSession(tool: string, content: string, cwd: string): void;
  rememberPermanent(tool: string, content: string, cwd: string): void;
}

export interface ContextGathererLike {
  gather(ctx: ExtensionCtx, maxChars: number): unknown;
  format(sessionCtx: unknown, t: I18n): string;
}

export interface ModelInvokerLike {
  analyze(
    subject: string,
    subjectLabel: string,
    behaviorLabels: string[],
    contextSection: string,
    t: I18n,
    model: string,
    signal?: AbortSignal,
    ctx?: ExtensionCtx,
  ): Promise<RiskAnalysis | null>;
}

export interface ApprovalDeps {
  config: SmartApproveConfig;
  allowList: AllowListLike;
  contextGatherer: ContextGathererLike;
  modelInvoker: ModelInvokerLike;
  policy: AutoDecisionPolicy;
  logger: LoggerLike;
  lang: Lang;
  t: I18n;
}

/** One reviewable operation.  `displaySubject` is what the user may see;
 *  `promptSubject` is the exact evidence handed to the model. */
export interface ApprovalRequest {
  toolName: string;
  /** Localized primary label, used in titles and decision reasons. */
  label: string;
  /** Localized subject label ("Command", "Code", "File"). */
  subjectLabel: string;
  /** Subject used by the model prompt. */
  promptSubject: string;
  promptSubjectLabel: string;
  /** Subject rendered in the confirmation dialog and block text. */
  displaySubject: string;
  behaviorLabels: string[];
  /** Allow-list key.  null means this operation cannot be safely keyed for
   *  remembered decisions (e.g. its working directory is runtime-defined),
   *  so no memory option is offered. */
  memoryKey: string | null;
  cwd: string;
  /** Cwd in effect before the subject's own `cd` segments; used for
   *  domain-scoped allow-list matching (R3).  Defaults to `cwd`. */
  analysisCwd?: string;
  /** False disables both allow-list reads and writes.  Escalated model
   *  blocks, confirmation-required operations, inline execution, Eval, and
   *  privileged execution use one-time approval only. */
  cacheable?: boolean;
  /** Confirmation-required operation: remembered decisions never apply and
   *  headless blocks before analysis.  In auto mode with a UI an allow
   *  verdict auto-allows; a block verdict or no usable verdict still asks
   *  the user (the no-verdict deny-tier block does not apply here), so the
   *  model never holds an automatic veto and the human never loses the
   *  decision entry point. */
  requiresConfirmation?: boolean;
  /** Local redesign: regex-confident deny tier.  Auto mode with no usable
   *  model verdict fails closed instead of asking or allowing — except for
   *  confirmation-required operations, which still fall back to the user. */
  denyTier?: boolean;
  rememberScope: "session" | "both";
  /** Overrides the default "Dangerous command" dialog title. */
  title?: string;
  /** Persists a remembered decision for multi-target reviews.  When omitted,
   *  the flow writes the single memoryKey through the allow-list. */
  remember?: (choice: Exclude<RememberChoice, "none">) => void;
}

export type ApprovalSource =
  | "allowlist"
  | "model"
  | "user"
  | "no-ui"
  | "no-verdict"
  | "deny-tier"
  | "aborted";

export type ApprovalOutcome =
  | { allowed: true; source: "allowlist" | "model" | "user" }
  | { allowed: false; source: ApprovalSource; result: AgentToolResult };

/** Human dialogs are valid only in a foreground attended session. */
export function isUnattendedSession(): boolean {
  return process.env.OMP_UNATTENDED === "1" ||
    process.env.OMP_SESSION_ROLE?.trim().toLowerCase() === "worker" ||
    Boolean(process.env.ORCA_DISPATCH_ID?.trim()) ||
    Boolean(process.env.ORCA_TASK_ID?.trim());
}

export function canAskUser(ctx: Pick<ExtensionCtx, "hasUI">): boolean {
  return ctx.hasUI === true && !isUnattendedSession();
}

/** Per-context in-flight analysis count so parallel calls do not clear each
 *  other's status indicator. */
const activeAnalyses = new WeakMap<object, number>();

function beginAnalysisStatus(ctx: ExtensionCtx, text: string): void {
  const active = (activeAnalyses.get(ctx) ?? 0) + 1;
  activeAnalyses.set(ctx, active);
  ctx.ui.setStatus("smart-approve", text);
}

function endAnalysisStatus(ctx: ExtensionCtx): void {
  const active = Math.max(0, (activeAnalyses.get(ctx) ?? 1) - 1);
  if (active === 0) {
    activeAnalyses.delete(ctx);
    ctx.ui.setStatus("smart-approve", undefined);
  } else {
    activeAnalyses.set(ctx, active);
  }
}

/**
 * Shared decision flow.  Stateless per call; collaborators are injected so
 * parallel calls cannot share per-request analysis state.
 */
export class ApprovalFlow {
  constructor(private readonly deps: ApprovalDeps) {}

  async decide(
    request: ApprovalRequest,
    ctx: ExtensionCtx,
    signal?: AbortSignal,
  ): Promise<ApprovalOutcome> {
    const { config, allowList, logger, t } = this.deps;

    if (signal?.aborted) return this.aborted();

    const canAsk = canAskUser(ctx);
    // B8: an unattended session with autoInHeadless uses the auto path even
    // when the global mode is interactive (DESIGN §7.1 worker goal).
    const autoMode = config.mode === "auto" || (!canAsk && config.autoInHeadless);
    const promptOnBlock = autoMode && config.autoOnBlock === "prompt" && canAsk;

    const rememberedDecision = (): boolean => {
      // Remembered decisions are human decisions; hard blocks are checked by
      // the caller before this flow runs and therefore always win.
      if (
        request.cacheable === false ||
        request.requiresConfirmation ||
        !config.rememberDecisions ||
        request.memoryKey === null
      ) return false;
      if (!allowList.isAllowed(
        request.toolName,
        request.memoryKey,
        request.cwd,
        request.analysisCwd ?? request.cwd,
      )) return false;
      logger.log(`${request.toolName}: remembered decision allows review`);
      return true;
    };

    // In prompt-on-block mode, defer the allow-list read until the model has
    // not vetoed.  A block/deny-tier escalation must perform no cache I/O.
    if (!promptOnBlock && rememberedDecision()) return { allowed: true, source: "allowlist" };

    // No attended human means every confirmation path fails closed with a
    // structured orchestration handoff, never a dialog or external-paste tip.
    if (request.requiresConfirmation && !canAsk) {
      logger.log(`${request.toolName}: protected operation blocked (unattended) — ${request.label}`);
      return this.needsApproval(request, "no-ui", "no-ui", t.blockedNoUI(request.label), t.decisionSourceNoUI);
    }
    if (!canAsk && !autoMode) {
      logger.log(`${request.toolName}: blocked (unattended, interactive mode) — ${request.label}`);
      return this.needsApproval(request, "no-ui", "no-ui", t.blockedNoUI(request.label), t.decisionSourceNoUI);
    }
    if (!canAsk && autoMode && !config.autoInHeadless) {
      logger.log(`${request.toolName}: blocked (no UI, autoInHeadless=false) — ${request.label}`);
      return this.needsApproval(
        request, "no-ui", "no-ui", t.blockedNoUI(request.label), t.decisionSourceAutoHeadless,
      );
    }

    const analysis = await this.analyze(request, ctx, signal);
    if (signal?.aborted) return this.aborted();

    const decision = this.deps.policy.decide(analysis);
    if (decision) {
      logger.log(
        `${request.toolName}: model verdict=${decision.verdict} reason=${decision.reason} — ${request.label}`,
      );
    } else {
      logger.log(
        `${request.toolName}: no usable model verdict (${config.llmAnalysis ? "analysis failed" : "analysis disabled"}) — ${request.label}`,
      );
    }

    if (autoMode) {
      if (decision) {
        // An allow verdict auto-allows.  A block verdict reaches the human
        // for confirmation-required operations, or when autoOnBlock=prompt
        // explicitly selects the attended fallback.  Such escalations are
        // deliberately uncacheable: a model veto cannot become a standing grant.
        if (decision.verdict === "allow") {
          return this.applyAutoDecision(request, decision, analysis, ctx);
        }
        if (request.requiresConfirmation || promptOnBlock) {
          logger.log(
            `${request.toolName}: model verdict=block escalated to user — ${request.label}`,
          );
          return this.askUser(request, analysis, decision, ctx, signal, false);
        }
        if (!canAsk) {
          return this.needsApproval(
            request,
            "model",
            "auto",
            t.autoBlockedByModel(request.label, modelDetail(analysis)),
            t.decisionSourceModel(modelDetail(analysis)),
            analysis,
          );
        }
        return this.applyAutoDecision(request, decision, analysis, ctx);
      } else {
        if (request.denyTier && !request.requiresConfirmation) {
          if (promptOnBlock) {
            logger.log(`${request.toolName}: no-verdict deny-tier escalated to user — ${request.label}`);
            return this.askUser(request, analysis, decision, ctx, signal, false);
          }
          if (!canAsk) {
            return this.needsApproval(
              request,
              "deny-tier",
              "deny-tier",
              t.autoBlockedDenyTier(request.label),
              t.decisionSourceNoVerdictNoUI,
              analysis,
            );
          }
          // Regex-confident deny tier with no usable model verdict: fail
          // closed (local redesign deny-tier fallback, §八).  Exempt
          // confirmation-required operations: they fall back to the human
          // like any other no-verdict case — blocking them here would leave
          // the user with less say when the model is silent than when it
          // explicitly vetoes (monotonicity inversion), and the deny tier
          // covers common shapes like unresolved cwd or dynamic write
          // targets that would stall without a prompt on model outages.
          logger.log(`${request.toolName}: auto decision=block reason=deny-tier (${request.label})`);
          ctx.ui.notify?.(t.autoBlockedDenyTier(request.label), "warning");
          return {
            allowed: false,
            source: "deny-tier",
            result: this.error(
              `${t.autoBlockedDenyTier(request.label)}\n${request.subjectLabel}: ${request.displaySubject}`,
              { blocked: true, reason: "deny-tier" },
            ),
          };
        }
        if (!canAsk) {
          logger.log(`${request.toolName}: blocked (no verdict, unattended) — ${request.label}`);
          return this.needsApproval(
            request,
            "no-verdict",
            "no-verdict",
            t.blockedNoVerdictNoUI(request.label),
            t.decisionSourceNoVerdictNoUI,
            analysis,
          );
        }
        logger.log(`${request.toolName}: no verdict, asking user — ${request.label}`);
      }
    }

    if (promptOnBlock && rememberedDecision()) return { allowed: true, source: "allowlist" };
    return this.askUser(request, analysis, decision, ctx, signal);
  }

  /** Run the configured model.  Failures are logged and become "no verdict";
   *  they never auto-allow. */
  private async analyze(
    request: ApprovalRequest,
    ctx: ExtensionCtx,
    signal?: AbortSignal,
  ): Promise<RiskAnalysis | null> {
    const { config, contextGatherer, modelInvoker, logger, t } = this.deps;
    if (!config.llmAnalysis) return null;

    beginAnalysisStatus(ctx, t.analyzing);
    try {
      const sessionCtx = contextGatherer.gather(ctx, config.contextMaxChars);
      const contextSection = contextGatherer.format(sessionCtx, t);
      logger.log(
        `${request.toolName}: analyzeRisk subject="${request.promptSubject.slice(0, 80)}" behaviors=[${request.behaviorLabels.join(",")}]`,
      );
      return await modelInvoker.analyze(
        request.promptSubject,
        request.promptSubjectLabel,
        request.behaviorLabels,
        contextSection,
        t,
        config.model,
        signal,
        ctx,
      );
    } catch (e) {
      logger.log(
        `${request.toolName}: LLM analysis failed: ${e instanceof Error ? e.message : String(e)}`,
      );
      return null;
    } finally {
      endAnalysisStatus(ctx);
    }
  }

  private applyAutoDecision(
    request: ApprovalRequest,
    decision: PolicyDecision,
    analysis: RiskAnalysis | null,
    ctx: ExtensionCtx,
  ): ApprovalOutcome {
    const { logger, t } = this.deps;
    const detail = modelDetail(analysis);
    logger.log(
      `${request.toolName}: auto decision=${decision.verdict} reason=${decision.reason} (${request.label})`,
    );
    if (decision.verdict === "allow") {
      logger.log(
        `${request.toolName}: auto-allow-reviewable behaviors=[${request.behaviorLabels.join(",")}]`,
      );
      ctx.ui.notify?.(t.autoAllowedByModel(request.label, detail), "info");
      return { allowed: true, source: "model" };
    }
    ctx.ui.notify?.(t.autoBlockedByModel(request.label, detail), "warning");
    return {
      allowed: false,
      source: "model",
      result: this.error(
        `${t.autoBlockedByModel(request.label, detail)}\n${request.subjectLabel}: ${request.displaySubject}`,
        { blocked: true, reason: "auto" },
      ),
    };
  }

  private async askUser(
    request: ApprovalRequest,
    analysis: RiskAnalysis | null,
    decision: PolicyDecision | null,
    ctx: ExtensionCtx,
    signal?: AbortSignal,
    cacheable = request.cacheable !== false,
  ): Promise<ApprovalOutcome> {
    const { config, allowList, logger, t } = this.deps;
    const analysisText = formatAnalysis(analysis, t);
    const sourceLine = analysisText
      ? t.decisionSourceModel(modelDetail(analysis))
      : config.llmAnalysis
        ? t.decisionSourceNoVerdict
        : t.decisionSourceAnalysisDisabled;
    const body = [
      analysisText ?? (config.llmAnalysis ? t.analysisUnavailable : t.analysisDisabled),
      "",
      sourceLine,
      "",
      `${t.promptRule}: ${request.behaviorLabels.join("; ") || request.label}`,
      `${request.subjectLabel}: ${request.displaySubject}`,
      "",
      t.allowPrompt,
    ].join("\n");

    const useSelect = config.rememberDecisions &&
      (!cacheable || request.memoryKey !== null || request.remember !== undefined);
    const remember = cacheable && useSelect;
    const outcome = await confirmWithRemember(
      ctx,
      request.title ?? t.confirmTitle(request.label),
      body,
      t,
      useSelect,
      request.rememberScope,
      cacheable,
      signal,
    );
    // The host can abort the tool call while the dialog is open.  Cancellation
    // wins over both an allow and a fail-closed denial, and never records memory.
    if (signal?.aborted) {
      logger.log(`${request.toolName}: aborted after approval dialog, not executing — ${request.label}`);
      return this.aborted();
    }

    if (!outcome.ok) {
      logger.log(`${request.toolName}: user denied — ${request.label}`);
      return {
        allowed: false,
        source: "user",
        result: this.error(t.userDenied(request.label), {
          denied: true,
          reason: request.label,
          source: "user",
        }),
      };
    }

    if (outcome.remember === "session") {
      if (request.remember) request.remember("session");
      else if (request.memoryKey !== null) {
        allowList.rememberSession(request.toolName, request.memoryKey, request.cwd);
      }
    } else if (outcome.remember === "permanent") {
      if (request.remember) request.remember("permanent");
      else if (request.memoryKey !== null) {
        allowList.rememberPermanent(request.toolName, request.memoryKey, request.cwd);
      }
    }

    logger.log(
      `${request.toolName}: user allowed (remember=${outcome.remember}, model=${decision ? "verdict" : "no-verdict"})`,
    );
    return { allowed: true, source: "user" };
  }

  private needsApproval(
    request: ApprovalRequest,
    source: ApprovalSource,
    reason: string,
    reasonText: string,
    sourceText: string,
    analysis: RiskAnalysis | null = null,
  ): ApprovalOutcome {
    const analysisText = formatAnalysis(analysis, this.deps.t) ??
      this.deps.t.decisionSourceModel(modelDetail(analysis));
    return {
      allowed: false,
      source,
      result: this.error(
        [
          reasonText,
          sourceText,
          `${this.deps.t.promptRule}: ${request.behaviorLabels.join("; ") || request.label}`,
          analysisText,
          `${request.subjectLabel}: ${request.displaySubject}`,
          this.deps.t.needsApprovalGuidance,
        ].join("\n"),
        {
          blocked: true,
          code: "NEEDS_APPROVAL",
          reason,
          behaviors: request.behaviorLabels,
        },
      ),
    };
  }

  private aborted(): ApprovalOutcome {
    return {
      allowed: false,
      source: "aborted",
      result: { content: [{ type: "text", text: "(aborted)" }], details: { aborted: true } },
    };
  }

  private error(text: string, details: Record<string, unknown>): AgentToolResult {
    return { content: [{ type: "text", text }], details, isError: true };
  }
}

/** A compact, user-visible fingerprint of the model verdict. */
export function modelDetail(analysis: RiskAnalysis | null): string {
  const risk = analysis?.risk?.trim();
  const recommend = analysis?.recommend?.trim();
  return `risk=${risk || "unknown"}, recommend=${recommend || "unknown"}`;
}
