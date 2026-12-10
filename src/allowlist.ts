/**
 * Smart Approve — decision memory (allow-list).
 *
 * Tracks session (in-memory) and permanent (disk-persisted) allow
 * decisions so a repeated dangerous command doesn't re-prompt within
 * the same session or ever (if permanent).  Encapsulates key generation,
 * dedup, and persistence so the hook stays linear.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import type { AllowEntry } from "./types";
import { normalize, extractSimpleFileTargets } from "./behaviors";
import { matchCommandGlob, expandHomeLiteral, resolveFilesystemPathCandidates, semanticPathCandidates } from "./paths";
import type { Logger } from "./logger";

const LOCK_RETRY_WAIT = new Int32Array(new SharedArrayBuffer(4));

/** Resolve the permission identity independently for each host profile. */
export function resolveApprovalProfile(env: NodeJS.ProcessEnv = process.env): string {
  if ("OMP_PROFILE" in env) return env.OMP_PROFILE?.trim() || "default";
  if ("PI_PROFILE" in env) return env.PI_PROFILE?.trim() || "default";
  const agentDir = env.ORCA_OMP_SOURCE_AGENT_DIR?.trim();
  if (agentDir) {
    const candidates = semanticPathCandidates(agentDir, process.cwd());
    const canonical = path.resolve(candidates[candidates.length - 1] ?? agentDir);
    if (/[\\/]\.omp[\\/]agent[\\/]?$/.test(canonical) || /[\\/]\.pi[\\/]agent[\\/]?$/.test(canonical)) {
      return "default";
    }
    const home = env.HOME?.trim() || process.env.HOME || os.homedir();
    const profileRoots = [
      path.join(home, ".omp", "profiles"),
      path.join(home, ".pi", "profiles"),
    ];
    for (const root of profileRoots) {
      const relative = path.relative(root, canonical);
      const segments = relative.split(path.sep);
      if (
        segments.length === 2 &&
        segments[0] && segments[0] !== ".." &&
        segments[1] === "agent" &&
        !path.isAbsolute(relative)
      ) return segments[0];
    }
    return `dir:${canonical}`;
  }
  return "default";
}

/** Normalize a key for dedup: profile + tool + normalized-content + cwd. */
function makeAllowKey(tool: string, content: string, cwd: string, profile: string): string {
  const normalized = tool === "bash"
    ? normalize(content)
    : path.resolve(cwd, content);
  return `${profile}::${tool}::${normalized}::${cwd}`;
}

/**
 * Allow-list with session + permanent tiers.
 * Session allows live in-memory; permanent allows are JSON-persisted.
 */
export class AllowList {
  private readonly sessionAllows = new Set<string>();
  private permanent: AllowEntry[];
  private readonly allowListPath: string;

  constructor(
    allowListPath: string,
    private readonly logger?: Logger,
    private readonly profile: () => string = () => "default",
  ) {
    this.allowListPath = allowListPath;
    this.permanent = this.loadPermanent();
  }

  /** Load permanent allow-list from disk. */
  private loadPermanent(): AllowEntry[] {
    try {
      if (fs.existsSync(this.allowListPath)) {
        const raw = fs.readFileSync(this.allowListPath, "utf-8");
        const data = JSON.parse(raw);
        if (Array.isArray(data.permanent)) return data.permanent;
        if (Array.isArray(data)) return data; // legacy format
      }
    } catch {
      // ignore
    }
    return [];
  }

  /** Save permanent allow-list to disk atomically. */
  private savePermanent(): void {
    const temporaryPath = `${this.allowListPath}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
    try {
      const dir = path.dirname(this.allowListPath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      let mode = 0o600;
      try {
        mode = fs.statSync(this.allowListPath).mode & 0o777;
      } catch {
        // A new allow-list starts private regardless of the process umask.
      }
      fs.writeFileSync(
        temporaryPath,
        JSON.stringify({ permanent: this.permanent }, null, 2),
        { encoding: "utf-8", mode },
      );
      fs.renameSync(temporaryPath, this.allowListPath);
    } catch {
      // best-effort; don't block execution
    } finally {
      try {
        fs.unlinkSync(temporaryPath);
      } catch {
        // Rename succeeded or the temporary file was never created.
      }
    }
  }

  /**
   * Check if a decision is remembered (session or permanent).
   * Legacy exact entries stay cwd-scoped.  Entries carrying `pattern`
   * and/or `domain` must satisfy ALL of their constraints (B3): the glob
   * matches the full normalized command at argument boundaries, and every
   * filesystem target resolves inside the domain — including quoted,
   * relative, and symlinked targets (B4).  Undeterminable targets make the
   * domain check fail so the command falls back to normal approval.
   */
  isAllowed(tool: string, content: string, cwd: string, analysisCwd = cwd): boolean {
    const profile = this.profile();
    const key = makeAllowKey(tool, content, cwd, profile);
    if (this.sessionAllows.has(key)) return true;
    const normalized = tool === "bash" ? normalize(content) : path.resolve(cwd, content);
    return this.permanent.some((e) => {
      if ((e.profile ?? "default") !== profile || e.tool !== tool) return false;
      const scoped = typeof e.pattern === "string" || typeof e.domain === "string";
      if (!scoped) return e.key === normalized && e.cwd === cwd;
      if (typeof e.pattern === "string" && !matchCommandGlob(e.pattern, normalized)) return false;
      if (typeof e.domain === "string" && !this.allTargetsWithinDomain(tool, content, e, cwd, analysisCwd)) {
        return false;
      }
      return true;
    });
  }

  /**
   * `domain` entries allow a command only when every filesystem target
   * resolves inside the recorded domain (lexical AND canonical — an
   * in-domain symlink pointing outside fails).  Commands with no targets
   * match only when the execution cwd itself is inside the domain.
   * Non-bash tools use their resolved subject path as the single target.
   */
  private allTargetsWithinDomain(
    tool: string,
    content: string,
    entry: AllowEntry,
    cwd: string,
    analysisCwd: string,
  ): boolean {
    // The configured domain root is expanded once (~/, $HOME), then walked
    // with realpath semantics — the raw string never becomes a candidate
    // (W3).  An empty or unresolvable (dynamic `~user`/`$VAR`) root means
    // this entry grants nothing: normal approval, never a cwd fallback (V3).
    const domainRoot = expandHomeLiteral(entry.domain ?? "", process.env.HOME || os.homedir());
    if (!domainRoot) return false;
    const domain = semanticPathCandidates(domainRoot, entry.cwd, { expandHome: false });
    if (domain.length === 0) return false;
    const withinDomain = (candidate: string): boolean =>
      domain.some((directory) =>
        candidate === directory ||
        candidate.startsWith(directory.endsWith("/") ? directory : `${directory}/`),
      );
    const resolvesInside = (target: string, base: string): boolean => {
      // realpath-ordered resolution, shared with permission/dd checks (R3);
      // command targets arrive already home-expanded at the quoting boundary.
      const candidates = semanticPathCandidates(target, base, { expandHome: false });
      return candidates.length > 0 && candidates.every(withinDomain);
    };

    if (tool !== "bash") {
      // The subject is a filesystem target only when the tool actually
      // operates on a single path (write/edit tools) — not for tools whose
      // subject is source code or free text (eval, notebook cells), which
      if (!looksLikeSinglePath(content)) return false;
      // Raw path + cwd go straight to the shared realpath-ordered resolver —
      // a lexical path.resolve here would fold `..` before symlink resolution
      // (W3). Tool-supplied paths may use ~/ — expand at this boundary.
      const expandedSubject = expandHomeLiteral(content, process.env.HOME || os.homedir());
      if (expandedSubject === undefined) return false; // dynamic value — normal approval
      return resolvesInside(expandedSubject, cwd);
    }

    const { targets, undeterminable } = extractSimpleFileTargets(content, analysisCwd);
    if (undeterminable) return false;
    if (targets.length === 0) {
      return semanticPathCandidates(cwd, cwd).every(withinDomain);
    }
    return targets.every((target) => resolvesInside(target.value, target.cwd));
  }

  /** Record a session allow. */
  rememberSession(tool: string, content: string, cwd: string): void {
    this.sessionAllows.add(makeAllowKey(tool, content, cwd, this.profile()));
  }

  /** Record a permanent allow (persisted to disk). */
  rememberPermanent(tool: string, content: string, cwd: string): void {
    const profile = this.profile();
    const entry: AllowEntry = {
      profile,
      tool,
      key: tool === "bash" ? normalize(content) : path.resolve(cwd, content),
      cwd,
      timestamp: new Date().toISOString(),
    };
    const lockPath = `${this.allowListPath}.lock`;
    let lockFd: number | undefined;
    try {
      fs.mkdirSync(path.dirname(this.allowListPath), { recursive: true });
      while (lockFd === undefined) {
        try {
          lockFd = fs.openSync(lockPath, "wx", 0o600);
        } catch (error) {
          const code = error && typeof error === "object" && "code" in error
            ? error.code
            : undefined;
          if (code !== "EEXIST") throw error;
          try {
            if (Date.now() - fs.statSync(lockPath).mtimeMs > 10_000) {
              fs.unlinkSync(lockPath);
              continue;
            }
          } catch {
            continue; // The lock disappeared or cannot be stat'ed; retry open.
          }
          Atomics.wait(LOCK_RETRY_WAIT, 0, 0, 5);
        }
      }

      // Re-read inside the inter-process critical section: another host may
      // have saved a disjoint grant after this instance was constructed.
      this.permanent = this.loadPermanent().filter(
        (e) => !((e.profile ?? "default") === profile && e.tool === entry.tool && e.key === entry.key && e.cwd === entry.cwd),
      );
      this.permanent.push(entry);
      this.savePermanent();
    } catch {
      // Decision persistence remains best-effort; never block the operation.
    } finally {
      if (lockFd !== undefined) {
        try {
          fs.closeSync(lockFd);
        } catch {
          // The descriptor may already be closed after a host failure.
        }
        try {
          fs.unlinkSync(lockPath);
        } catch {
          // Another cleanup path already removed it.
        }
      }
    }
  }
}

/** A tool subject counts as a single path only when it reads like one —
 *  no whitespace/newlines, no shell metacharacters (R2). */
function looksLikeSinglePath(content: string): boolean {
  const trimmed = content.trim();
  return (
    trimmed.length > 0 &&
    trimmed === content &&
    !/[\s;&|()<>$`"'\\]/.test(trimmed)
  );
}
