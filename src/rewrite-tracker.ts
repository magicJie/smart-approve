interface CommandChain { count: number }
interface SessionRewrites {
  windowStart: number;
  windowCount: number;
  commands: Map<string, CommandChain>;
}

/** Per-session bounded consecutive rewrite chains; no cross-session directory buckets. */
export class RewriteTracker {
  private readonly sessions = new Map<string, SessionRewrites>();
  constructor(private readonly now: () => number = Date.now) {}

  recordRewrite(sessionId: string, fingerprint: string): { repeated: boolean } {
    const now = this.now();
    let session = this.sessions.get(sessionId);
    if (!session || now - session.windowStart >= 600_000) {
      session = { windowStart: now, windowCount: 0, commands: new Map() };
      this.sessions.set(sessionId, session);
    }
    const command = session.commands.get(fingerprint) ?? { count: 0 };
    if (command.count >= 1 || session.windowCount >= 3) return { repeated: true };
    command.count++;
    session.windowCount++;
    session.commands.set(fingerprint, command);
    return { repeated: false };
  }

  recordAllow(sessionId: string, fingerprint: string): void {
    this.sessions.get(sessionId)?.commands.delete(fingerprint);
  }

  clearSession(sessionId: string): void {
    this.sessions.delete(sessionId);
  }
}

export const rewriteTracker = new RewriteTracker();
