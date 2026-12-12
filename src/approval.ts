/** Orthogonal L3 gate, one-time prompting, and bounded rewrite handling. */
import type { AgentToolResult, ExtensionAPI, ExtensionCtx, ModelDecision, RememberChoice } from "./types";
import type { SmartApproveConfig } from "./config";
import type { AutoDecisionPolicy } from "./policy";
import type { LoggerLike } from "./logger";
import type { I18n, Lang, ModelBlockReason } from "./i18n";
import { confirmWithRemember, formatAnalysis, isNativeAnalysis } from "./dialog";
import { normalize } from "./behaviors";
import { rewriteTracker, type RewriteTracker } from "./rewrite-tracker";
import {
  DecisionRecorder,
  formatDecisionToast,
  type DecisionInput,
  type DecisionKind,
} from "./decision";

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
  ): Promise<ModelDecision | null>;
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
  pi?: Pick<ExtensionAPI, "appendEntry">;
  rewriteTracker?: RewriteTracker;
}
export interface ApprovalRequest {
  toolName: string;
  label: string;
  subjectLabel: string;
  promptSubject: string;
  promptSubjectLabel: string;
  displaySubject: string;
  behaviorLabels: string[];
  memoryKey: string | null;
  cwd: string;
  analysisCwd?: string;
  cacheable?: boolean;
  requiresConfirmation?: boolean;
  rememberScope: "session" | "both";
  title?: string;
  remember?: (choice: Exclude<RememberChoice, "none">) => void;
}
export type ApprovalSource = "allowlist" | "model" | "user" | "no-ui" | "no-verdict" | "aborted" | "rewrite" | "deny";
export type ApprovalOutcome =
  | { allowed: true; source: "allowlist" | "model" | "user" }
  | { allowed: false; source: ApprovalSource; result: AgentToolResult };

export type GateAction =
  | { kind: "review" }
  | { kind: "allow" }
  | { kind: "rewrite"; hint: string }
  | { kind: "deny"; reason: ModelBlockReason; severe: boolean }
  | { kind: "needs_approval"; reason: string }
  | { kind: "prompt"; reason: string; severe: boolean; cacheable: boolean };

export function resolveGateAction(input: {
  config: SmartApproveConfig;
  canAsk: boolean;
  modelRan: boolean;
  decision: ModelDecision | null;
  rewriteRepeated?: boolean;
  requiresConfirmation?: boolean;
}): GateAction {
  const { config, canAsk, decision } = input;
  if (input.requiresConfirmation) {
    return canAsk
      ? { kind: "prompt", reason: "protected", severe: false, cacheable: false }
      : { kind: "needs_approval", reason: "protected_no_ui" };
  }
  if (!canAsk && !config.autoInHeadless) return { kind: "needs_approval", reason: "no_ui" };
  if (canAsk && config.mode === "interactive") {
    return config.interactiveOnBlock === "prompt"
      ? { kind: "prompt", reason: "interactive", severe: false, cacheable: true }
      : { kind: "needs_approval", reason: "interactive_block" };
  }
  if (!input.modelRan) return { kind: "review" };
  if (decision?.verdict === "allow") return { kind: "allow" };
  const prompt = canAsk && config.autoOnBlock === "prompt";
  if (decision?.verdict === "rewrite" && !input.rewriteRepeated) {
    return { kind: "rewrite", hint: decision.rewrite_hint ?? "Narrow the operation to the exact authorized target." };
  }
  if (decision?.verdict === "deny_offtask" || decision?.verdict === "deny_severe" || input.rewriteRepeated) {
    const reason: ModelBlockReason = input.rewriteRepeated
      ? "rewrite_limit"
      : decision?.verdict === "deny_severe" ? "deny_severe" : "deny_offtask";
    const severe = decision?.verdict === "deny_severe";
    return prompt
      ? { kind: "prompt", reason, severe, cacheable: false }
      : { kind: "deny", reason, severe };
  }
  return prompt
    ? { kind: "prompt", reason: "no_verdict", severe: false, cacheable: false }
    : { kind: "needs_approval", reason: "no_verdict" };
}

export function isUnattendedSession(): boolean {
  return process.env.OMP_UNATTENDED === "1" ||
    process.env.OMP_SESSION_ROLE?.trim().toLowerCase() === "worker" ||
    Boolean(process.env.ORCA_DISPATCH_ID?.trim()) ||
    Boolean(process.env.ORCA_TASK_ID?.trim());
}
export function canAskUser(ctx: Pick<ExtensionCtx, "hasUI">): boolean {
  return ctx.hasUI === true && !isUnattendedSession();
}

const activeAnalyses = new WeakMap<object, number>();
const contextSessionIds = new WeakMap<object, string>();
let fallbackSessionSeq = 0;
function sessionKey(ctx: ExtensionCtx): string {
  const hostId = ctx.sessionManager?.getSessionId?.();
  if (hostId) return hostId;
  let id = contextSessionIds.get(ctx);
  if (!id) {
    id = `context-${++fallbackSessionSeq}`;
    contextSessionIds.set(ctx, id);
  }
  return id;
}
export function clearApprovalSession(ctx: ExtensionCtx): void {
  rewriteTracker.clearSession(sessionKey(ctx));
  contextSessionIds.delete(ctx);
}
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

type ApprovalDecision = Omit<DecisionInput, "tool" | "decision" | "subject" | "cwd" | "behaviors">;

export class ApprovalFlow {
  private readonly decisions: DecisionRecorder;

  constructor(private readonly deps: ApprovalDeps) {
    this.decisions = new DecisionRecorder(deps.pi, deps.logger);
  }

  private record(
    ctx: ExtensionCtx,
    request: ApprovalRequest,
    decision: DecisionKind,
    detail: ApprovalDecision = {},
  ): void {
    this.decisions.recordDecision(ctx, {
      ...detail,
      tool: request.toolName,
      decision,
      behaviors: request.behaviorLabels,
      subject: request.displaySubject,
      cwd: request.cwd,
    });
  }

  async decide(request: ApprovalRequest, ctx: ExtensionCtx, signal?: AbortSignal): Promise<ApprovalOutcome> {
    const { config, allowList, logger, t } = this.deps;
    if (signal?.aborted) return this.aborted();
    const canAsk = canAskUser(ctx);
    const promptOnBlock = config.mode === "auto" && config.autoOnBlock === "prompt" && canAsk;
    const rememberedDecision = (): boolean => {
      if (request.cacheable === false || request.requiresConfirmation ||
          !config.rememberDecisions || request.memoryKey === null) return false;
      if (!allowList.isAllowed(request.toolName, request.memoryKey, request.cwd,
        request.analysisCwd ?? request.cwd)) return false;
      logger.log(`${request.toolName}: remembered decision allows review`);
      return true;
    };
    if (!canAsk && (request.requiresConfirmation || !config.autoInHeadless)) {
      return this.needsApproval(request, request.requiresConfirmation ? "protected_no_ui" : "no_ui", ctx);
    }
    if (!promptOnBlock && rememberedDecision()) {
      this.record(ctx, request, "allowlist");
      return { allowed: true, source: "allowlist" };
    }

    const preModel = resolveGateAction({
      config, canAsk, modelRan: false, decision: null,
      requiresConfirmation: request.requiresConfirmation,
    });
    if (preModel.kind === "needs_approval") return this.needsApproval(request, preModel.reason, ctx);
    if (preModel.kind === "prompt") return this.askUser(request, null, preModel, ctx, signal);

    const analysis = await this.analyze(request, ctx, signal);
    if (signal?.aborted) return this.aborted();
    const decision = this.deps.policy.decide(analysis);
    const sessionId = sessionKey(ctx);
    const fingerprint = `${request.toolName}:${normalize(request.promptSubject)}`;
    const tracker = this.deps.rewriteTracker ?? rewriteTracker;
    const repeated = decision?.verdict === "rewrite"
      ? tracker.recordRewrite(sessionId, fingerprint).repeated
      : false;
    if (decision?.verdict === "allow") tracker.recordAllow(sessionId, fingerprint);
    const action = resolveGateAction({
      config, canAsk, modelRan: true, decision, rewriteRepeated: repeated,
      requiresConfirmation: request.requiresConfirmation,
    });
    logger.log(`${request.toolName}: gate action=${action.kind} verdict=${decision?.verdict ?? "none"}`);

    if (action.kind === "allow") {
      this.record(ctx, request, "allow", { reason: modelDetail(analysis), verdict: "allow" });
      return { allowed: true, source: "model" };
    }
    if (action.kind === "rewrite") {
      this.record(ctx, request, "rewrite", {
        reason: modelDetail(analysis), verdict: "rewrite", hint: action.hint,
      });
      return {
        allowed: false,
        source: "rewrite",
        result: this.error(
          `Narrow the operation before retrying: ${action.hint}\n${request.subjectLabel}: ${request.displaySubject}`,
          { blocked: true, code: "REWRITE", reason: "rewrite", rewrite_hint: action.hint },
        ),
      };
    }
    if (action.kind === "deny") {
      const notification = formatDecisionToast(t.modelBlockReason(action.reason), request.displaySubject);
      this.record(ctx, request, "deny", {
        reason: action.reason,
        verdict: decision?.verdict,
        severe: action.severe ? true : undefined,
      });
      ctx.ui.notify?.(notification, "warning");
      const detail = modelDetail(analysis);
      return {
        allowed: false,
        source: "deny",
        result: this.error(
          `${notification}${detail ? `\n${t.decisionSourceModel(detail)}` : ""}\n${request.subjectLabel}: ${request.displaySubject}`,
          { blocked: true, code: "DENY", reason: action.reason, severe: action.severe },
        ),
      };
    }
    if (action.kind === "needs_approval") return this.needsApproval(request, action.reason, ctx, analysis);
    if (action.kind === "prompt") return this.askUser(request, analysis, action, ctx, signal);
    return this.needsApproval(request, "no_verdict", ctx, analysis);
  }

  private async analyze(request: ApprovalRequest, ctx: ExtensionCtx, signal?: AbortSignal): Promise<ModelDecision | null> {
    const { config, contextGatherer, modelInvoker, logger, t } = this.deps;
    if (!config.llmAnalysis) return null;
    beginAnalysisStatus(ctx, t.analyzing);
    try {
      const sessionCtx = contextGatherer.gather(ctx, config.contextMaxChars);
      const contextSection = contextGatherer.format(sessionCtx, t);
      logger.log(`${request.toolName}: analyzeRisk behaviors=[${request.behaviorLabels.join(",")}]`);
      return await modelInvoker.analyze(
        request.promptSubject, request.promptSubjectLabel, request.behaviorLabels,
        contextSection, t, config.model, signal, ctx,
      );
    } catch (error) {
      logger.log(`${request.toolName}: LLM analysis failed: ${error instanceof Error ? error.message : String(error)}`);
      return null;
    } finally {
      endAnalysisStatus(ctx);
    }
  }

  /** Only a resolveGateAction prompt may reach this dialog entry point. */
  private async askUser(
    request: ApprovalRequest,
    analysis: ModelDecision | null,
    action: Extract<GateAction, { kind: "prompt" }>,
    ctx: ExtensionCtx,
    signal?: AbortSignal,
  ): Promise<ApprovalOutcome> {
    const { config, allowList, logger, t } = this.deps;
    const analysisText = formatAnalysis(analysis, t);
    const body = [
      action.severe ? "SEVERE MODEL VERDICT — one-time confirmation required" : "",
      analysisText ?? (config.llmAnalysis ? t.analysisUnavailable : t.analysisDisabled),
      isNativeAnalysis(analysis) ? "" : `Decision source: ${action.reason}`,
      `${t.promptRule}: ${request.behaviorLabels.join("; ") || request.label}`,
      `${request.subjectLabel}: ${request.displaySubject}`,
      t.allowPrompt,
    ].filter(Boolean).join("\n");
    const cacheable = action.cacheable && request.cacheable !== false && !request.requiresConfirmation;
    const useSelect = config.rememberDecisions &&
      (!cacheable || request.memoryKey !== null || request.remember !== undefined);
    const outcome = await confirmWithRemember(
      ctx, request.title ?? t.confirmTitle(request.label), body, t,
      useSelect, request.rememberScope, cacheable, signal,
    );
    if (signal?.aborted) return this.aborted();
    const tracker = this.deps.rewriteTracker ?? rewriteTracker;
    if (outcome.ok) tracker.recordAllow(sessionKey(ctx), `${request.toolName}:${normalize(request.promptSubject)}`);
    if (!outcome.ok) {
      this.record(ctx, request, "user_denied");
      return {
        allowed: false,
        source: "user",
        result: this.error(`${t.userDenied(request.label)}\n${request.subjectLabel}: ${request.displaySubject}`, {
          blocked: true, code: "DENY", reason: "user_denied",
        }),
      };
    }
    if (cacheable && outcome.remember === "session") {
      if (request.remember) request.remember("session");
      else if (request.memoryKey !== null) allowList.rememberSession(request.toolName, request.memoryKey, request.cwd);
    } else if (cacheable && outcome.remember === "permanent") {
      if (request.remember) request.remember("permanent");
      else if (request.memoryKey !== null) allowList.rememberPermanent(request.toolName, request.memoryKey, request.cwd);
    }
    logger.log(`${request.toolName}: user allowed (remember=${outcome.remember})`);
    this.record(ctx, request, "user_allowed", { remember: outcome.remember });
    return { allowed: true, source: "user" };
  }

  private needsApproval(
    request: ApprovalRequest,
    reason: string,
    ctx: ExtensionCtx,
    analysis: ModelDecision | null = null,
  ): ApprovalOutcome {
    const detail = analysis ? `\n${formatAnalysis(analysis, this.deps.t)}` : "";
    this.record(ctx, request, "needs_approval", { reason, verdict: analysis?.verdict });
    if (ctx.hasUI) {
      ctx.ui.notify?.(formatDecisionToast(this.deps.t.needsApprovalReason(reason), request.displaySubject), "warning");
    }
    return {
      allowed: false,
      source: reason === "no_verdict" ? "no-verdict" : "no-ui",
      result: this.error(
        `${this.deps.t.blockedNoUI(request.label)}\nDecision source: ${reason}${detail}\n${request.subjectLabel}: ${request.displaySubject}\n${this.deps.t.needsApprovalGuidance}`,
        { blocked: true, code: "NEEDS_APPROVAL", reason, behaviors: request.behaviorLabels },
      ),
    };
  }

  private aborted(): ApprovalOutcome {
    return { allowed: false, source: "aborted", result: { content: [{ type: "text", text: "(aborted)" }], details: { aborted: true } } };
  }
  private error(text: string, details: Record<string, unknown>): AgentToolResult {
    return { content: [{ type: "text", text }], details, isError: true };
  }
}
export function modelDetail(analysis: ModelDecision | null): string {
  if (!analysis) return "";
  const protocol = (analysis as ModelDecision & { protocol?: unknown }).protocol;
  if (protocol === "native" || analysis.reason === analysis.verdict ||
      /^Native classifier selected /.test(analysis.reason)) return "";
  return analysis.reason.trim();
}
