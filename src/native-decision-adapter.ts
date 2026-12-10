import type { LoggerLike } from "./logger";
import type { ModelDecision } from "./types";
import type { NativeDecisionProtocol } from "./native-decision-protocol";

export interface QualifiedModelSelector {
  provider: string;
  modelId: string;
}

export type NativeDecisionAttempt =
  | { matched: false }
  | { matched: true; analysis: ModelDecision | null };

/** Shared host-neutral selector parsing and cancellation/deadline lifecycle. */
export class NativeDecisionAdapter {
  constructor(
    protected readonly protocol: NativeDecisionProtocol,
    protected readonly timeoutMs: number,
    protected readonly logger: LoggerLike,
  ) {}

  protected parseSelector(selector: string): QualifiedModelSelector | null {
    const separator = selector.indexOf("/");
    if (separator <= 0 || separator === selector.length - 1) return null;
    return {
      provider: selector.slice(0, separator),
      modelId: selector.slice(separator + 1),
    };
  }

  protected async runWithDeadline<T>(
    signal: AbortSignal | undefined,
    run: (signal: AbortSignal) => Promise<T>,
    deadline?: number,
  ): Promise<T | null> {
    const controller = new AbortController();
    const cancellation = Promise.withResolvers<null>();
    const timeoutMs = deadline === undefined ? this.timeoutMs : Math.max(0, deadline - Date.now());
    const abort = (): void => {
      if (controller.signal.aborted) return;
      controller.abort();
      cancellation.resolve(null);
    };
    const onParentAbort = (): void => abort();
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", onParentAbort, { once: true });
    const timer = timeoutMs > 0 && !controller.signal.aborted
      ? setTimeout(abort, timeoutMs)
      : undefined;
    if (deadline !== undefined && timeoutMs === 0) abort();

    try {
      if (controller.signal.aborted) return null;
      const operation = Promise.resolve().then(() => run(controller.signal));
      const result = await Promise.race([operation, cancellation.promise]);
      return controller.signal.aborted ? null : result;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onParentAbort);
      abort();
    }
  }
}
