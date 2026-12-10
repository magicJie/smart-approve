interface CommandChain { count: number }
interface SessionRewrites {
  rewrites: number[];
  commands: Map<string, CommandChain>;
}

/** Per-session bounded consecutive rewrite chains and a sliding ten-minute budget. */
export class RewriteTracker {
  private readonly sessions = new Map<string, SessionRewrites>();
  constructor(private readonly now: () => number = Date.now) {}

  recordRewrite(sessionId: string, fingerprint: string): { repeated: boolean } {
    const now = this.now();
    let session = this.sessions.get(sessionId);
    if (!session) {
      session = { rewrites: [], commands: new Map() };
      this.sessions.set(sessionId, session);
    }
    session.rewrites = session.rewrites.filter((timestamp) => now - timestamp < 600_000);
    const command = session.commands.get(fingerprint) ?? { count: 0 };
    if (command.count >= 1 || session.rewrites.length >= 3) return { repeated: true };
    command.count++;
    session.rewrites.push(now);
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
