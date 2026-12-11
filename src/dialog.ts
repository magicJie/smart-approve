/**
 * Smart Approve — confirmation dialog.
 *
 * Shows the confirmation dialog (with optional remember choices) and
 * formats the LLM risk analysis into dialog body lines.
 */

import type { DialogOptions, ExtensionCtx, RememberChoice, ModelDecision } from "./types";
import type { I18n } from "./i18n";

export function isNativeAnalysis(analysis: ModelDecision | null): boolean {
  return analysis !== null && (analysis.reason === analysis.verdict ||
    (analysis as ModelDecision & { protocol?: unknown }).protocol === "native");
}

/** Format model analysis into dialog body lines. */
export function formatAnalysis(analysis: ModelDecision | null, t: I18n): string | null {
  if (!analysis) return null;
  if (isNativeAnalysis(analysis)) return t.decisionSourceModel(t.modelVerdict(analysis.verdict));
  return [
    `Verdict: ${analysis.verdict}`,
    `Reason: ${analysis.reason}`,
    ...(analysis.rewrite_hint ? [`Rewrite: ${analysis.rewrite_hint}`] : []),
  ].join("\n");
}

const DIALOG_ABORTED = Symbol("dialog-aborted");

async function withDialogAbort<T>(
  operation: (options: DialogOptions) => Promise<T>,
  signal: AbortSignal | undefined,
): Promise<T | typeof DIALOG_ABORTED> {
  if (signal?.aborted) return DIALOG_ABORTED;
  if (!signal) return operation({});

  const settled = Promise.withResolvers<T | typeof DIALOG_ABORTED>();
  const onAbort = (): void => settled.resolve(DIALOG_ABORTED);
  signal.addEventListener("abort", onAbort, { once: true });
  try {
    operation({ signal }).then(
      (value) => settled.resolve(value),
      (error: unknown) => settled.reject(error),
    );
    return await settled.promise;
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

/**
 * Confirmation dialog with optional remember option.
 *
 * scope "both" (default): three choices — session allow, permanent allow,
 * deny.  scope "session": two choices — session allow, deny (used where
 * permanent remember cannot be honored, e.g. eval code).
 *
 * When `rememberDecisions` is false the dialog is a simple allow/deny
 * confirm, so no memory option is shown that would not take effect.
 *
 * Returns: { ok, remember } where ok=false means the user denied.
 */
export async function confirmWithRemember(
  ctx: ExtensionCtx,
  title: string,
  body: string,
  t: I18n,
  rememberDecisions: boolean,
  scope: "session" | "both" = "both",
  cacheable = true,
  signal?: AbortSignal,
): Promise<{ ok: boolean; remember: RememberChoice }> {
  try {
    if (!rememberDecisions || typeof ctx.ui.select !== "function") {
      const ok = await withDialogAbort(
        (options) => ctx.ui.confirm(title, body, options),
        signal,
      );
      return { ok: ok === true, remember: "none" };
    }

    const choices = !cacheable
      ? [t.allowOnce, t.deny]
      : scope === "both"
        ? [t.allowOnce, t.sessionAllow, t.permanentAllow, t.deny]
        : [t.allowOnce, t.sessionAllow, t.deny];
    // The host focuses the first choice by default: Allow once is always the
    // safest affirmative option and never writes decision memory.
    const choice = await withDialogAbort(
      (options) => ctx.ui.select!(title + "\n\n" + body, choices, options),
      signal,
    );

    // OMP resolves select() with the option label (string), not an index.
    // Accept both string-label and numeric-index for robustness across hosts.
    if (choice === t.allowOnce || choice === 0) return { ok: true, remember: "none" };
    if (cacheable && (choice === t.sessionAllow || choice === 1)) {
      return { ok: true, remember: "session" };
    }
    if (cacheable && scope === "both" && (choice === t.permanentAllow || choice === 2)) {
      return { ok: true, remember: "permanent" };
    }
    // Undefined / null / deny label / anything else → deny (fail-closed).
    return { ok: false, remember: "none" };
  } catch {
    // Host cancellation, timeout, and dialog transport failures deny.
    return { ok: false, remember: "none" };
  }
}
