/**
 * Smart Approve — behavior detection.
 *
 * Behavior-based detection parses executable positions, arguments, and
 * filesystem targets so text in messages or output is not treated as code.
 * Only shell-grammar constructs such as fork bombs and code piped to an
 * interpreter use syntax patterns; substitutions are analyzed separately.
 */

import type { DangerAnalysis } from "./types";
import { makeLabel } from "./i18n";
import {
  commandAndArgs,
  isAssignment,
  resolveFilesystemPathCandidates,
  roughTokenize,
  expandHomeLiteral,
  evaluateShellWord,
  semanticPathCandidates,
  isSelfPrivilegeWriteTarget,
  unquoteToken,
  type CommandInvocation,
} from "./paths";
import * as os from "node:os";
import * as path from "node:path";
import * as fs from "node:fs";

// ── Behavior catalog ─────────────────────────────────────────────────

const BEHAVIORS: Record<string, { en: string; zh: string }> = {
  "recursive-force-delete": makeLabel("Recursive force delete (rm -rf)", "递归强制删除 rm -rf"),
  "delete-root": makeLabel("Delete root path /", "删除根路径 /"),
  "delete-sys-dir": makeLabel("Delete system directory", "删除系统目录"),
  "fork-bomb": makeLabel("Fork bomb", "Fork bomb"),
  "remote-fetch-exec": makeLabel("Remote fetch-and-execute (curl|sh)", "远程拉取即执行 (curl|sh)"),
  "write-sensitive-file": makeLabel("Write to system-sensitive file", "写系统敏感文件"),
  "self-privilege-write": makeLabel(
    "Write to approval-control files or Orca state",
    "写审批控制文件或 Orca 状态",
  ),
  "write-block-device": makeLabel("Write to raw block device", "写裸块设备"),
  "chmod-sys-dir": makeLabel("Change system directory permissions", "改系统目录权限"),
  "shutdown-reboot": makeLabel("Shutdown / reboot", "关机/重启"),
  "disk-format": makeLabel("Disk format / raw write", "格式化/裸写块设备"),
  "mount-block-device": makeLabel("Mount / unmount block device", "挂载/卸载块设备"),
  "force-kill": makeLabel("Force kill process (SIGKILL)", "强杀进程 SIGKILL"),
  "pkg-global-uninstall": makeLabel("Global package uninstall", "全局卸载包"),
  "git-force-push": makeLabel("git force / mirror push", "git 强制/镜像推送"),
  "git-push-delete": makeLabel("git push --delete (remote ref)", "git push --delete 删远程引用"),
  "git-push-colon-ref": makeLabel("git push :ref (delete remote branch)", "git push :ref 删远程分支"),
  "git-hard-reset": makeLabel("git reset --hard (discard changes)", "git reset --hard 丢弃改动"),
  "git-clean": makeLabel("git clean -f (delete untracked)", "git clean -f 删未跟踪文件"),
  "git-branch-delete": makeLabel(
    "git branch -d/-D (delete local branch)",
    "git branch -d/-D 删除本地分支",
  ),
  "git-branch-delete-remote": makeLabel(
    "git branch -r -d (delete remote-tracking branch)",
    "git branch -r -d 删远程跟踪分支",
  ),
  "git-tag-delete": makeLabel("git tag -d (delete tag)", "git tag -d 删标签"),
  "git-stash-clear": makeLabel("git stash clear", "git stash clear 清空 stash"),
  "git-stash-drop": makeLabel("git stash drop", "git stash drop 丢 stash"),
  "git-reflog-expire": makeLabel("git reflog expire", "git reflog expire 清引用日志"),
  "git-gc-prune": makeLabel("git gc --prune (purge objects)", "git gc --prune 清理对象"),
  "git-filter-branch": makeLabel("git filter-branch (rewrite history)", "git filter-branch 重写历史"),
  "git-filter-repo": makeLabel("git filter-repo (rewrite history)", "git filter-repo 重写历史"),
  "git-commit-amend": makeLabel("git commit --amend", "git commit --amend 修订提交"),
  "git-rebase": makeLabel("git rebase (rewrite history)", "git rebase 重写历史"),
  "git-remote-rm": makeLabel("git remote rm", "git remote rm 移除远程"),
  "git-submodule-deinit": makeLabel("git submodule deinit", "git submodule deinit"),
  "git-worktree-remove": makeLabel("git worktree remove", "git worktree remove"),
  "git-update-ref-delete": makeLabel("git update-ref -d (delete ref)", "git update-ref -d 删引用"),
  "git-checkout-discard": makeLabel("git checkout -- . (discard all)", "git checkout -- . 丢所有改动"),
  "git-restore-discard": makeLabel("git restore . (discard worktree)", "git restore . 丢工作区改动"),
  "git-config-global": makeLabel("git config --global", "git config --global 改全局配置"),
  "git-notes-remove": makeLabel("git notes remove", "git notes remove 删 notes"),
  "docker-destroy": makeLabel("docker rm/rmi/volume/network rm", "docker 删除容器/镜像/卷"),
  "kubectl-delete": makeLabel("kubectl delete", "kubectl delete"),
  "mv-sys-dir": makeLabel("Move system directory", "移动系统目录"),
  "cp-root": makeLabel("Recursive copy to root", "递归拷贝到根"),
  "git-force-push-protected": makeLabel("git force push to protected branch", "git 强制推送到保护分支"),
  "delete-home": makeLabel("Delete home directory (~)", "删除家目录 ~"),
  "high-risk-executable": makeLabel("High-risk process launch", "启动高风险程序"),
  "high-risk-net-tool": makeLabel("Network / crypto utility launch", "启动网络/加密工具"),
  "high-risk-shell-pivot": makeLabel("Raw network pivot tool (reverse-shell class)", "启动裸网络枢轴工具（反弹 Shell 类）"),
  "privileged-exec": makeLabel("Privileged execution (sudo/ssh/scp/osascript)", "提权执行 sudo/ssh/scp/osascript"),
  "interpreter-inline-execution": makeLabel("Interpreter executes inline code", "解释器执行内联代码"),
  "permission-change": makeLabel("Changes file permissions or ownership", "修改文件权限或所有者"),
  "permission-change-system": makeLabel("Changes system path permissions or other-user ownership", "修改系统路径权限或改其他用户属主"),
  "permission-change-user": makeLabel("Changes permissions on user-writable paths", "修改用户可写路径的权限"),
  "dd-block-device": makeLabel("dd writes directly to a block device", "dd 直接写入块设备"),
  "dd-write": makeLabel("Writes data to a file with dd", "使用 dd 写入文件"),
  "sensitive-file-reference": makeLabel("Access to protected system account files", "访问受保护的系统账号文件"),
  "sensitive-working-directory": makeLabel("Runs outside the session in a sensitive directory", "在会话目录外的敏感目录运行"),
};

// Regexes over arbitrary arguments caused false positives in commit messages
// and other data. Retain only this shell-grammar signature; command families
// are matched from parsed executable names and arguments below.
const FORK_BOMB_PATTERN = /(?:^|[;&|])\s*:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/;
/** Reviewable: common AI-task network and crypto tools. */
const HIGH_RISK_NET_TOOLS: Record<string, true> = {
  openssl: true,
  curl: true,
  wget: true,
};

/** Hard block: raw network primitives; reverse-shell toolkit with almost no
 *  legitimate use in AI tasks. */
const HIGH_RISK_SHELL_PIVOTS: Record<string, true> = {
  nc: true,
  netcat: true,
  ncat: true,
  socat: true,
  telnet: true,
};

/** Reviewable: privilege-escalation / remote-execution entry points. */
const PRIVILEGED_EXECS: Record<string, true> = {
  osascript: true,
  sudo: true,
  ssh: true,
  scp: true,
};

const INTERPRETERS: Record<string, true> = {
  sh: true, bash: true, zsh: true, dash: true, csh: true, tcsh: true, ksh: true, fish: true,
  node: true, nodejs: true, bun: true, deno: true, ruby: true, perl: true, php: true,
  lua: true, tclsh: true, expect: true,
};

/** Remove shell comments without treating `#` inside quotes as a comment. */
function stripShellComments(command: string): string {
  let result = "";
  let quote: string | undefined;
  let escaped = false;
  let comment = false;

  for (let index = 0; index < command.length; index++) {
    const ch = command[index];
    if (comment) {
      if (ch === "\n") {
        result += ch;
        comment = false;
      } else {
        result += " ";
      }
      continue;
    }
    if (quote !== undefined) {
      result += ch;
      if (escaped) escaped = false;
      else if (ch === "\\" && quote !== "'") escaped = true;
      else if (ch === quote) quote = undefined;
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") {
      quote = ch;
      result += ch;
      continue;
    }
    if (
      ch === "#" &&
      (index === 0 || /[\s;&|]/.test(command[index - 1]))
    ) {
      comment = true;
      result += " ";
      continue;
    }
    result += ch;
  }
  return result;
}

/** Remove quoted data before applying regex rules that describe shell syntax.
 *  Keep double-quoted command substitutions and backticks: they execute code. */
function stripQuotedShellData(command: string): string {
  const source = stripShellComments(command);
  let result = "";
  for (let index = 0; index < source.length; index++) {
    const quote = source[index];
    if (quote !== "'" && quote !== "\"") {
      result += quote;
      continue;
    }
    let cursor = index + 1;
    let escaped = false;
    while (cursor < source.length) {
      const ch = source[cursor];
      if (escaped) escaped = false;
      else if (quote === "\"" && ch === "\\") escaped = true;
      else if (ch === quote) break;
      cursor++;
    }
    const contents = source.slice(index + 1, cursor);
    const executesSubstitution = quote === "\"" && /(?:\$\(|`)/.test(contents);
    const literal = source.slice(index, Math.min(cursor + 1, source.length));
    result += executesSubstitution
      ? literal
      : literal.replace(/[^\n]/g, " ");
    index = cursor;
  }
  return result;
}
interface ShellSubstitution {
  start: number;
  end: number;
  body: string;
}

function findClosingParenthesis(source: string, open: number): number {
  let depth = 1;
  let quote: string | undefined;
  let escaped = false;

  for (let index = open + 1; index < source.length; index++) {
    const ch = source[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote !== undefined) {
      if (ch === quote) quote = undefined;
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")" && --depth === 0) return index;
  }
  return -1;
}

function findClosingBacktick(source: string, start: number): number {
  for (let index = start + 1; index < source.length; index++) {
    if (source[index] === "\\") {
      index++;
      continue;
    }
    if (source[index] === "`") return index;
  }
  return -1;
}

/** Find executable substitutions, including those inside double quotes. */
function findShellSubstitutions(source: string): ShellSubstitution[] {
  const substitutions: ShellSubstitution[] = [];
  let quote: string | undefined;
  let escaped = false;

  for (let index = 0; index < source.length; index++) {
    const ch = source[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") quote = undefined;
      continue;
    }
    if (quote === "\"") {
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === "\"") {
        quote = undefined;
        continue;
      }
    } else if (ch === "\\") {
      escaped = true;
      continue;
    } else if (ch === "'") {
      quote = "'";
      continue;
    } else if (ch === "\"") {
      quote = "\"";
      continue;
    }

    if (ch === "`") {
      const closing = findClosingBacktick(source, index);
      if (closing >= 0) {
        substitutions.push({
          start: index,
          end: closing + 1,
          body: source.slice(index + 1, closing),
        });
        index = closing;
      }
      continue;
    }

    const processSubstitution =
      quote !== "\"" && (ch === "<" || ch === ">") && source[index + 1] === "(";
    const commandSubstitution = ch === "$" && source[index + 1] === "(";
    if (!processSubstitution && !commandSubstitution) continue;

    const open = index + 1;
    const closing = findClosingParenthesis(source, open);
    if (closing < 0) continue;
    substitutions.push({
      start: index,
      end: closing + 1,
      body: source.slice(open + 1, closing),
    });
    index = closing;
  }
  return substitutions;
}

function stripShellSubstitutions(
  command: string,
  substitutions: ShellSubstitution[],
): string {
  if (substitutions.length === 0) return command;
  let result = "";
  let cursor = 0;
  for (const substitution of substitutions) {
    result += command.slice(cursor, substitution.start);
    result += " ".repeat(substitution.end - substitution.start);
    cursor = substitution.end;
  }
  return result + command.slice(cursor);
}



function findExecCommands(args: string[]): string[][] {
  const commands: string[][] = [];
  for (let index = 0; index < args.length; index++) {
    if (!["-exec", "-execdir", "-ok", "-okdir"].includes(args[index])) continue;
    const start = index + 1;
    let end = start;
    while (
      end < args.length &&
      args[end] !== ";" &&
      args[end] !== "\\;" &&
      !(args[end] === "+" && (end === args.length - 1 || args[end + 1].startsWith("-")))
    ) {
      end++;
    }
    if (end > start) commands.push(args.slice(start, end));
    index = end;
  }
  return commands;
}

/** Quote one argv element as a single-quoted shell token.  Shared with the
 *  eval analyzer so argv-array spawns keep their argument boundaries (R4). */
export function quoteShellArgument(value: string): string {
  return `'${value.replace(/'/g, `'\"'\"'`)}'`;
}

function hasRecursiveForceFlags(args: string[]): boolean {
  let recursive = false;
  let force = false;
  for (const arg of args) {
    if (arg === "--") break;
    if (arg === "--recursive") recursive = true;
    else if (arg === "--force") force = true;
    else if (/^-[^-]+$/.test(arg)) {
      const flags = arg.slice(1).toLowerCase();
      recursive ||= flags.includes("r");
      force ||= flags.includes("f");
    }
  }
  return recursive && force;
}

function isSensitiveAccountFilePath(value: string): boolean {
  return /(?:^|\/)etc\/(?:passwd|shadow|sudoers)(?:$|[./])/i.test(value);
}

function isGitMessageArgument(args: string[], index: number): boolean {
  const subcommand = skipGitGlobalOptions(args)?.subcommand;
  if (!["commit", "tag", "notes"].includes(subcommand ?? "")) return false;
  const value = args[index];
  return (
    args[index - 1] === "-m" ||
    args[index - 1] === "--message" ||
    value.startsWith("--message=") ||
    (value.startsWith("-m") && !value.startsWith("--"))
  );
}

function findGrepTextArguments(args: string[]): Set<number> {
  const textArguments = new Set<number>();
  let explicitPattern = false;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--") {
      if (!explicitPattern && args[index + 1] !== undefined) textArguments.add(index + 1);
      break;
    }
    if (arg === "-e" || arg === "--regexp") {
      explicitPattern = true;
      if (args[index + 1] !== undefined) textArguments.add(++index);
      continue;
    }
    if (
      arg.startsWith("--regexp=") ||
      arg.startsWith("--glob=") ||
      arg.startsWith("--iglob=") ||
      arg.startsWith("--include=") ||
      arg.startsWith("--exclude=") ||
      arg.startsWith("--exclude-dir=") ||
      arg.startsWith("--type=") ||
      arg.startsWith("--max-count=") ||
      (arg.startsWith("-e") && !arg.startsWith("--") && arg.length > 2) ||
      /^-g.+/.test(arg) ||
      /^-t.+/.test(arg)
    ) {
      if (
        arg.startsWith("--regexp=") ||
        (arg.startsWith("-e") && !arg.startsWith("--") && arg.length > 2)
      ) {
        explicitPattern = true;
      }
      textArguments.add(index);
      continue;
    }
    if (arg === "--exclude-from" && args[index + 1] !== undefined) {
      index++;
      continue;
    }
    if (arg.startsWith("-")) {
      if (
        ["-A", "-B", "-C", "-d", "-g", "-m", "-t", "--after-context", "--before-context", "--context",
          "--directories", "--exclude", "--exclude-dir", "--glob", "--iglob",
          "--include", "--label", "--max-count", "--sort", "--sortr", "--threads", "--type",
          "--type-add"].includes(arg) &&
        args[index + 1] !== undefined
      ) {
        textArguments.add(index + 1);
        index++;
      } else if (["-f", "--file"].includes(arg) && args[index + 1] !== undefined) {
        index++;
      }
      continue;
    }
    if (!explicitPattern) textArguments.add(index);
    break;
  }
  return textArguments;
}

function findSedScriptArguments(args: string[]): Set<number> {
  const scripts = new Set<number>();
  let foundScript = false;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === "-e" || arg === "--expression") {
      foundScript = true;
      if (args[index + 1] !== undefined) scripts.add(++index);
    } else if (arg.startsWith("--expression=") || (arg.startsWith("-e") && arg.length > 2)) {
      foundScript = true;
      scripts.add(index);
    } else if (arg === "-f" || arg === "--file") {
      if (args[index + 1] !== undefined) index++;
    } else if (arg.startsWith("-")) {
      continue;
    } else if (!foundScript) {
      foundScript = true;
      scripts.add(index);
    }
  }
  return scripts;
}

function findAwkTextArguments(args: string[]): Set<number> {
  const textArguments = new Set<number>();
  let foundProgram = false;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (["-v", "--assign", "-F"].includes(arg)) {
      if (args[index + 1] !== undefined) textArguments.add(++index);
    } else if (/^-(?:v|F).+/.test(arg)) {
      textArguments.add(index);
    } else if (arg === "-f" || arg === "--file") {
      if (args[index + 1] !== undefined) index++;
    } else if (arg.startsWith("-")) {
      continue;
    } else if (!foundProgram) {
      foundProgram = true;
      textArguments.add(index);
    }
  }
  return textArguments;
}

function isSearchTextArgument(name: string, args: string[], index: number): boolean {
  if (["grep", "egrep", "fgrep", "rg", "ripgrep"].includes(name)) {
    return findGrepTextArguments(args).has(index);
  }
  if (name === "sed") return findSedScriptArguments(args).has(index);
  if (name === "awk" || name === "gawk") return findAwkTextArguments(args).has(index);
  if (name !== "git") return false;

  const command = skipGitGlobalOptions(args);
  if (!command) return false;
  const argumentIndex = index - (args.length - command.rest.length);
  if (argumentIndex < 0 || argumentIndex >= command.rest.length) return false;
  if (command.subcommand === "grep") {
    return findGrepTextArguments(command.rest).has(argumentIndex);
  }
  if (command.subcommand !== "log" && command.subcommand !== "show") return false;
  const arg = command.rest[argumentIndex];
  return (
    arg.startsWith("--grep=") ||
    arg.startsWith("--author=") ||
    arg.startsWith("--committer=") ||
    /^-[SG].+/.test(arg) ||
    ["--grep", "--author", "--committer", "-S", "-G"].includes(command.rest[argumentIndex - 1] ?? "")
  );
}

function hasSensitiveAccountFileReference(name: string, args: string[]): boolean {
  if (name === "echo" || name === "printf") return false;
  return args.some((value, index) =>
    isSensitiveAccountFilePath(value) &&
    !(name === "git" && isGitMessageArgument(args, index)) &&
    !isSearchTextArgument(name, args, index),
  );
}



/** Redirection targets per stage, with read/write semantics preserved.
 *  `<` is a read, `>`/`>>`/`&>`/`&>>`/`>`/`<>` are writes.  `>&word` /
 *  `<&word` are fd duplications (no filesystem target) only when word is a
 *  digit or `-`; bash's `>&file` writes to file.  Heredocs/here-strings
 *  (`<<`, `<<-`, `<<<`) carry data, not paths — their delimiter word is not
 *  a target.  Targets keep quotes intact so the caller can honor literal
 *  quoting via pathArg (R6); `incomplete` marks an operator whose target
 *  can't be recognized → the caller must treat the command as
 *  undeterminable. */
function redirectionTargets(
  segment: string,
): { targets: { raw: string; write: boolean }[]; incomplete: boolean } {
  const targets: { raw: string; write: boolean }[] = [];
  let incomplete = false;
  let quote: string | undefined;
  let escaped = false;

  for (let index = 0; index < segment.length; index++) {
    const ch = segment[index];
    if (quote !== undefined) {
      if (escaped) escaped = false;
      else if (ch === "\\" && quote === "\"") escaped = true;
      else if (ch === quote) quote = undefined;
      continue;
    }
    if (ch === "\\" ) {
      index++;
      continue;
    }
    if (ch === "'" || ch === "\"") {
      quote = ch;
      continue;
    }
    if (ch !== ">" && ch !== "<") continue;

    let cursor = index + 1;
    let write = ch === ">";
    if (segment[cursor] === ch) cursor++; // `>>` / `<<`
    if (ch === "<") {
      if (segment[cursor] === "<") cursor++; // `<<<` here-string
      const isHeredoc = cursor - index >= 2;
      // The `-`/`~` modifiers exist ONLY on heredoc operators — a plain
      // `< -notes.tsv` target must keep its leading `-` verbatim (X3).
      if (isHeredoc && (segment[cursor] === "-" || segment[cursor] === "~")) cursor++;
      if (isHeredoc) {
        index = cursor - 1; // skip operator; delimiter word is data, not a path
        continue;
      }
      if (segment[cursor] === ">") { // `<>` read-write
        cursor++;
        write = true;
      }
    }
    if (segment[cursor] === "|") { // `>|` noclobber override — still a write
      cursor++;
      write = true;
    }
    // An explicit fd prefix is digits directly before the operator, standing
    // alone (start/whitespace before them) — `2>&x` vs a filename ending in
    // digits (`foo2>x` is NOT an fd prefix).
    let fdStart = index;
    while (fdStart > 0 && /\d/.test(segment[fdStart - 1])) fdStart--;
    const leftFdDigits = segment.slice(fdStart, index);
    const leftFd = fdStart < index &&
      (fdStart === 0 || /[\s;|&(]/.test(segment[fdStart - 1]));
    const dupMarker = segment[cursor] === "&";
    if (dupMarker) cursor++;
    while (/\s/.test(segment[cursor] ?? "")) cursor++;

    // Read the COMPLETE shell word — quoted and unquoted fragments
    // concatenate (`>"2026".log` ≡ `>2026.log`), so the operand's value is
    // judged as a whole, never a raw prefix (Y1).
    const start = cursor;
    while (cursor < segment.length) {
      const c = segment[cursor];
      if (c === "'" || c === "\"") {
        const q = c;
        cursor++;
        while (cursor < segment.length && segment[cursor] !== q) {
          if (segment[cursor] === "\\" && q === "\"" && cursor + 1 < segment.length) cursor++;
          cursor++;
        }
        if (segment[cursor] === q) cursor++;
      } else if (/[\s;&|()<>\n]/.test(c)) {
        break;
      } else if (c === "\\" && cursor + 1 < segment.length) {
        cursor += 2; // escaped char (incl. space) belongs to this word
      } else {
        cursor++;
      }
    }
    const target = segment.slice(start, cursor);
    const wordValue = evaluateShellWord(target);
    if (dupMarker) {
      // Judge by the evaluated word + the left fd, not the raw fragment (Y1):
      //  - `>&2` / `>&"2"` (no left fd): a pure-digit/- word is an fd dup.
      //  - `2>&2026.log` (left fd + non-fd word): bash "ambiguous redirect" —
      //    an invalid form, undeterminable, NOT a fabricated file target.
      //  - `>&file` (no left fd, non-fd word): bash combined-stdout write.
      const isFdWord = wordValue === "-" || /^\d+$/.test(wordValue);
      if (isFdWord) {
        index = cursor - 1; // fd duplication / close — no filesystem target
        continue;
      }
      // Non-fd word: bash's combined `>&file` write is valid with NO fd
      // prefix or an explicit stdout `1>&file`; any other descriptor
      // (`2>&file`) is "ambiguous redirect" — undeterminable, not a
      // fabricated file target (Z3).
      // Z1c: fd numbers compare by VALUE (`01` ≡ `1`).  The input direction
      // has no combined-write form at all — `<&file` is an invalid fd
      // duplication, never a write target.
      const combinedOk = ch === ">" &&
        (!leftFd || Number.parseInt(leftFdDigits, 10) === 1);
      if (!combinedOk) {
        incomplete = true;
        index = cursor - 1;
        continue;
      }
      write = true; // `>&file`; a weird <&file conservatively counts too
    }
    if (target) targets.push({ raw: target, write });
    else incomplete = true;
    index = cursor - 1;


  }
  return { targets, incomplete };
}

function hasInterpreterExecutionFlag(args: string[]): boolean {
  return args.some((arg) =>
    arg === "-c" ||
    arg === "-e" ||
    arg === "-i" ||
    arg === "--eval" ||
    arg === "--command" ||
    /^-[^-]*[cei]/.test(arg) ||
    /^(?:--eval|--command)=/.test(arg),
  );
}

const SENSITIVE_DIRS = [
  "/etc", "/usr", "/var", "/bin", "/sbin", "/boot", "/Library", "/System", "/private",
];
const TEMPORARY_DIRS = [
  "/tmp",
  "/private/tmp",
  "/var/tmp",
  "/private/var/tmp",
  "/var/folders",
  "/private/var/folders",
];

function isWithinDirectory(candidate: string, directory: string): boolean {
  return candidate === directory ||
    candidate.startsWith(directory === path.sep ? path.sep : `${directory}${path.sep}`);
}

/**
 * Permission-change hard-block scope (DESIGN §3.3/§4.2):
 *  - resolved targets under system directories or the root dir itself are
 *    `permission-change-system`;
 *  - chmod/chown of the home root itself is `permission-change-system`;
 *  - chown whose OWNER differs from the current user is `permission-change-system`;
 *  - everything else is `permission-change-user` (reviewable — LLM judges).
 */
const PERMISSION_SYSTEM_PATH_RE =
  /^\/(?:etc|usr|bin|sbin|var|boot|sys|proc|root|Library|System)(?:\/|$)/i;

/** Block devices as operand values (shared with redirection checks). */
const BLOCK_DEVICE_PATH_RE =
  /^\/dev\/(?:sd[a-z]\d*|nvme\d+(?:n\d+)?(?:p\d+)?|disk\d+(?:s\d+)?|hd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|mmcblk\d+(?:p\d+)?|mapper\/[^/]+|md\d+|sg\d+|st\d+|nst\d+)$/i;

/** Pipelines whose right side executes an interpreter are remote-fetch-exec
 *  regardless of the fetcher spelling. */
const PIPE_INTERPRETERS: Record<string, true> = {
  sh: true, bash: true, zsh: true, fish: true, python3: true, python: true,
  perl: true, ruby: true, node: true,
};

/** POSIX-family shells whose `-c` operand is literal shell text we can
 *  unwrap and re-analyze (B1: literal inline commands keep classifying). */
const POSIX_SHELLS: Record<string, true> = {
  sh: true, bash: true, zsh: true, dash: true, csh: true, tcsh: true, ksh: true, fish: true,
};

interface PathArg {
  value: string;
  /** True when the token was fully single-quoted (literal `$HOME`, `~`). */
  literal: boolean;
  /** True when the word mixes an escaped literal char with a dynamic tail
   *  (`\~$HOME/x`) — no faithful expansion exists; treat as undeterminable
   *  instead of fabricating an absolute path (Y3). */
  dynamic?: boolean;
}

function pathArg(rawToken: string | undefined): PathArg {
  const raw = rawToken ?? "";
  const singleQuoted = raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'");
  const doubleQuoted = raw.length >= 2 && raw.startsWith("\"") && raw.endsWith("\"");
  const value = evaluateShellWord(raw);
  // Single quotes freeze everything; double quotes still allow $HOME but
  // never tilde expansion — `"~"` is a literal name (R6).  Backslash escapes
  // carry the same literal semantics: a leading `\~` or `\$` (unquoted), or
  // `"\$` inside double quotes, is an ordinary character the shell would
  // never expand — the unescaped value must not be expanded either (W4).
  // Only the LEADING position matters: `~/\~x` still expands its home prefix.
  // And the escape covers only that one character — a remainder that still
  // holds an unescaped `$`/backtick is dynamic, not a frozen literal (V5):
  // `\~$VAR` must come back undeterminable, not a file literally named
  // `~$VAR`.
  const dynamicRemainder = /[$`]/.test(value.slice(1));
  const escapedLead = /^\\[~$]/.test(raw) || /^"\\[$]/.test(raw);
  // Escaped literal lead + dynamic tail: no single expansion is faithful →
  // undeterminable, never an expanded-then-wrong absolute path (Y3).
  if (escapedLead && dynamicRemainder) return { value, literal: false, dynamic: true };
  const literal = singleQuoted || escapedLead || (doubleQuoted && /^~($|\/)/.test(value));
  return { value, literal };
}

/** Command substitutions inside an UNQUOTED heredoc body.  Bash expands
 *  `$VAR`, `$(cmd)` and backticks there, but quotes have NO syntactic
 *  meaning — an apostrophe in `it's` is literal text, not a quote opener
 *  (Q1).  Only `$(...)` / backtick bodies are commands; `$VAR` is data. */
function findHeredocSubstitutions(body: string): string[] {
  const result: string[] = [];
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === "\\") { i++; continue; } // escaped — literal
    if (c === "`") {
      const closing = findClosingBacktick(body, i);
      if (closing >= 0) {
        result.push(body.slice(i + 1, closing));
        i = closing;
      }
      continue;
    }
    if (c === "$" && body[i + 1] === "(") {
      const closing = findClosingParenthesis(body, i + 1);
      if (closing >= 0) {
        result.push(body.slice(i + 2, closing));
        i = closing;
      }
    }
  }
  return result;
}

/** Collapse bash line continuations with ONE lexical state machine (T2):
 *  a `\`+newline pair is removed only OUTSIDE single quotes, OUTSIDE
 *  comments, and only when the backslash is not itself escaped.  So a
 *  comment's trailing backslash does NOT join the next line into the
 *  comment, a trailing `\\` is a literal backslash + real newline, and an
 *  apostrophe inside double quotes never flips the single-quote state. */
function collapseLineContinuations(input: string): string {
  let out = "";
  let quote: "'" | "\"" | undefined;
  let comment = false;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (comment) {
      out += c;
      if (c === "\n") comment = false; // comment ends at the real newline
      continue;
    }
    if (quote === "'") {
      out += c;
      if (c === "'") quote = undefined;
      continue;
    }
    if (quote === "\"") {
      if (c === "\\") {
        if (input[i + 1] === "\n") { i++; continue; } // continuation
        out += c + (input[i + 1] ?? ""); // keep escaped char (incl. \")
        i++;
        continue;
      }
      out += c;
      if (c === "\"") quote = undefined;
      continue;
    }
    if (c === "\\") {
      if (input[i + 1] === "\n") { i++; continue; } // continuation
      out += c + (input[i + 1] ?? ""); // \\ and \' stay literal pairs
      i++;
      continue;
    }
    if (c === "'") { quote = "'"; out += c; continue; }
    if (c === "\"") { quote = "\""; out += c; continue; }
    if (c === "#" && (i === 0 || /[\s;|&(]/.test(input[i - 1]))) {
      comment = true;
      out += c;
      continue;
    }
    out += c;
  }
  return out;
}

/** One logical command of heredoc-preprocessed work.  `expansions` attaches
 *  each unquoted heredoc body's command substitutions to the GROUP INDEX of
 *  the segment that owns the redirection — the walker analyzes each
 *  substitution as an independent unit with the cwd in effect at that
 *  segment's start (R1).  Typed records, not marker text (R3).  Items are
 *  LOGICAL commands: quote and backslash-continuation state carries across
 *  physical lines, and an input with no heredoc at all stays ONE whole-text
 *  item so its analysis is identical to the pre-heredoc pipeline (S2). */
interface HeredocWorkItem {
  text: string;
  expansions: { group: number; bodies: string[] }[];
}

interface HeredocWork {
  items: HeredocWorkItem[];
  unterminated: boolean;
}

/** Split a command into logical-command work items with heredoc bodies
 *  removed.  Unquoted bodies expand `$VAR`/`$(cmd)`/backticks in bash; each
 *  substitution becomes its own expansion body bound to the owning
 *  segment's group index.  Quoted bodies are data and vanish.  An
 *  unterminated heredoc sets `unterminated` (Q2).  A trailing empty
 *  fragment from `split("\n")` is NOT a real blank line (N1). */
function splitHeredocWork(command: string): HeredocWork {
  // U1: scan heredocs on PHYSICAL lines first; continuation folding happens
  // per completed command item, never across a heredoc body.  Body lines
  // stay verbatim and never touch the command lexical state.
  const lines = command.split("\n");
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  const items: HeredocWorkItem[] = [];
  const delimiters: {
    id: number; word: string; dash: boolean; quoted: boolean;
    item: number; group: number;
  }[] = [];
  const bodies: string[] = [];
  const expansions: { item: number; group: number; bodies: string[] }[] = [];
  let quote: string | undefined;
  let currentItem: HeredocWorkItem | undefined;
  let groupIndex = 0;
  let segmentHasContent = false;
  let hadHeredoc = false;
  let nextId = 0;
  // K1: declarations wait until their command reaches a REAL newline — a
  // continued declaration line keeps consuming command text (its operands
  // belong to the declaration, not the body).
  const pendingDeclarations: typeof delimiters = [];
  let pendingBodyLine = ""; // K2/M1: unquoted logical body line being joined

  const finishBody = (id: number, item: number, group: number, quoted: boolean): void => {
    if (quoted) return;
    const subs = findHeredocSubstitutions(bodies[id] ?? "");
    if (subs.length > 0) expansions.push({ item, group, bodies: subs });
  };

  for (const line of lines) {
    if (delimiters.length > 0) {
      const current = delimiters[0];
      // M1: in an UNQUOTED body, continuation lines are JOINED first and the
      // completed LOGICAL line is compared with the delimiter — `abc\`+EOF
      // (→abcEOF) stays body, but `\`+EOF (→EOF) closes.  Quoted bodies
      // compare physical lines verbatim.
      const logicalLine = current.quoted ? line : pendingBodyLine + line;
      const continued = !current.quoted && /(?:^|[^\\])(?:\\\\)*\\$/.test(line);
      if (continued) {
        pendingBodyLine = logicalLine.slice(0, -1); // drop the continuation `\`
        currentItem = undefined;
        continue;
      }
      pendingBodyLine = "";
      const candidate = current.dash ? logicalLine.replace(/^\t+/, "") : logicalLine;
      if (candidate === current.word) {
        finishBody(current.id, current.item, current.group, current.quoted);
        delimiters.shift();
        currentItem = undefined;
        continue;
      }
      bodies[current.id] = (bodies[current.id] ? `${bodies[current.id]}\n` : "") + logicalLine;
      currentItem = undefined; // the next real line starts a new command
      continue; // body line (or the closing delimiter) — never a command
    }

    if (currentItem === undefined) {
      currentItem = { text: line, expansions: [] };
      items.push(currentItem);
      groupIndex = 0;
      segmentHasContent = false;
    } else {
      currentItem.text += `\n${line}`; // continuation / open quote (S2)
    }
    const itemIndex = items.length - 1;
    let continued = false; // line ends in a REAL continuation (T2)

    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (quote === "'") {
        segmentHasContent = true;
        if (c === "'") quote = undefined;
        continue;
      }
      if (quote === "\"") {
        segmentHasContent = true;
        if (c === "\\") {
          if (i + 1 >= line.length) continued = true;
          i++;
          continue;
        }
        if (c === "\"") quote = undefined;
        continue;
      }
      if (c === "\\") {
        // A trailing continuation backslash collapses to NOTHING — it must
        // not count as segment content (T1/U2); any other escape is content.
        if (i + 1 < line.length) segmentHasContent = true;
        else continued = true;
        i++;
        continue;
      }
      if (c === "'" || c === "\"") { quote = c; segmentHasContent = true; continue; }
      if (c === "#" && (i === 0 || /[\s;|&(]/.test(line[i - 1]))) break; // comment
      // Mirror commandGroups' EMISSION semantics for the group index (S1):
      // an index advances only when a non-empty segment would be emitted —
      // `(` with nothing before it does NOT consume a group number.
      if (c === ";" || c === "(" || c === ")") {
        if (segmentHasContent) { groupIndex++; segmentHasContent = false; }
        continue;
      }
      if (c === "&") {
        if (line[i - 1] === ">" || line[i - 1] === "<") continue; // fd dup
        if (line[i + 1] === ">") continue; // &>
        if (line[i - 1] === "|") continue; // |&
        if (line[i + 1] === "&") i++;
        if (segmentHasContent) { groupIndex++; segmentHasContent = false; }
        continue;
      }
      if (c === "|" && line[i + 1] === "|") {
        if (segmentHasContent) { groupIndex++; segmentHasContent = false; }
        i++;
        continue;
      }
      if (!/\s/.test(c)) segmentHasContent = true;
      if (c !== "<" || line[i + 1] !== "<") continue;
      if (line[i + 2] === "<") { i += 2; continue; } // here-string — no body

      let j = i + 2;
      let dash = false;
      if (line[j] === "-" || line[j] === "~") { dash = line[j] === "-"; j++; }
      while (line[j] === " " || line[j] === "\t") j++;
      // Read the COMPLETE delimiter word (Q3); ANY quoting makes it literal.
      const wordStart = j;
      let quoted = false;
      while (j < line.length) {
        const d = line[j];
        if (d === "'" || d === "\"") {
          quoted = true;
          const q = d;
          j++;
          while (j < line.length && line[j] !== q) j++;
          if (line[j] === q) j++;
        } else if (d === "\\" && j + 1 < line.length) {
          quoted = true;
          j += 2;
        } else if (/[\s;&|()<>\n]/.test(d)) {
          break;
        } else {
          j++;
        }
      }
      // N1: an empty QUOTED delimiter (`<<''`) is a real delimiter whose
      // value is "" (body ends at an empty line) — distinct from no word.
      if (j === wordStart) continue;
      const word = evaluateShellWord(line.slice(wordStart, j));
      pendingDeclarations.push({ id: nextId++, word, dash, quoted, item: itemIndex, group: groupIndex });
      bodies[nextId - 1] = "";
      hadHeredoc = true;
      i = j - 1;
    }

    // A logical command continues while a quote is open or the scanner saw
    // a real trailing continuation — a comment's trailing backslash and a
    // literal `\\` pair do NOT continue (T2).
    if (quote === undefined && !continued) {
      // The declaration command is complete — only NOW does the body start
      // (K1).  A continued line's operands belonged to the declaration.
      delimiters.push(...pendingDeclarations);
      pendingDeclarations.length = 0;
      currentItem = undefined;
    }
  }
  // P1: a body line still open in the continuation buffer at EOF is real
  // heredoc content — bash executes its substitutions (with a missing-
  // delimiter warning).  Fold it into the body BEFORE extraction, keeping
  // the unterminated flag.
  if (delimiters.length > 0 && pendingBodyLine !== "") {
    const current = delimiters[0];
    bodies[current.id] = (bodies[current.id] ? `${bodies[current.id]}\n` : "") + pendingBodyLine;
    pendingBodyLine = "";
  }
  const unterminated = delimiters.length > 0 || pendingDeclarations.length > 0;
  for (const d of [...delimiters, ...pendingDeclarations]) finishBody(d.id, d.item, d.group, d.quoted);
  for (const exp of expansions) items[exp.item]?.expansions.push({ group: exp.group, bodies: exp.bodies });

  // Collapse continuations per COMMAND item only — heredoc bodies were
  // consumed verbatim and never took part in this lexical state (U1).
  for (const item of items) item.text = collapseLineContinuations(item.text);

  // S2: no heredoc anywhere → preserve the original whole-text pipeline.
  if (!hadHeredoc) return { items: [{ text: command, expansions: [] }], unterminated: false };
  return { items, unterminated };
}

/** Split at ;, &&, ||, newline, bare & and parens — but NOT single `|`
 *  (pipes stay inside a group so adjacent stages keep their fetcher→shell
 *  adjacency).  Quote- and escape-aware, same as splitShellCommands. */
function commandGroups(command: string): string[] {
  const result: string[] = [];
  let start = 0;
  let quote: string | undefined;
  let escaped = false;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (escaped) { escaped = false; continue; }
    if (ch === "\\") { escaped = true; continue; }
    if (quote !== undefined) {
      if (ch === quote) quote = undefined;
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") { quote = ch; continue; }
    if (ch === ";" || ch === "\n" || ch === "(" || ch === ")") {
      const segment = command.slice(start, i).trim();
      if (segment) result.push(segment);
      start = i + 1;
      continue;
    }
    if (ch === "&") {
      // `>&` / `<&` fd duplications and `&>` / `&>>` combined redirects are
      // redirection syntax — not command separators.
      if (command[i - 1] === ">" || command[i - 1] === "<") continue;
      if (command[i + 1] === ">") continue;
      if (command[i - 1] === "|") continue; // `|&` stderr pipe — same group (X2)
      const segment = command.slice(start, i).trim();
      if (segment) result.push(segment);
      if (command[i + 1] === "&") i++;
      start = i + 1;
      continue;
    }
    if (ch === "|" && command[i + 1] === "|") {
      const segment = command.slice(start, i).trim();
      if (segment) result.push(segment);
      start = i + 2;
      i++;
    }
  }
  const tail = command.slice(start).trim();
  if (tail) result.push(tail);
  return result;
}

/** Split one group at unquoted single `|` (skips `||`). */
function pipeStages(group: string): string[] {
  const result: string[] = [];
  let start = 0;
  let quote: string | undefined;
  let escaped = false;
  for (let i = 0; i < group.length; i++) {
    const ch = group[i];
    if (escaped) { escaped = false; continue; }
    if (ch === "\\") { escaped = true; continue; }
    if (quote !== undefined) {
      if (ch === quote) quote = undefined;
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") { quote = ch; continue; }
    if (ch === "|" && group[i - 1] === ">") continue; // `>|` is redirection
    if (ch === "|" && group[i + 1] !== "|") {
      result.push(group.slice(start, i).trim());
      if (group[i + 1] === "&") i++; // `|&` stderr pipe
      start = i + 1;
    }
  }
  result.push(group.slice(start).trim());
  return result.filter((stage) => stage.length > 0);
}

/**
 * The literal local command text launched inside a local wrapper —
 * `sudo rm -rf /` → `rm -rf /`, `ssh host chmod 777 /etc/x` → `chmod 777 /etc/x`,
 * `bash -c 'rm -rf /'` → `rm -rf /`.  Option parsing follows each tool's
 * operand grammar; unparseable wrappers return undefined (outer verdict
 * alone applies).  `~user`-style unknown expansions are never guessed.
 */
function innerWrappedCommand(invocation: CommandInvocation): string | undefined {
  const { name, args } = invocation;
  if (name === "sudo" || name === "doas") {
    const optionWithValue = new Set(["-u", "--user", "-g", "--group", "-C", "--close-from",
      "-D", "--chdir", "-h", "--host", "-p", "--prompt", "-R", "--role", "-t", "--type",
      "-T", "--command-timeout", "-U", "--other-user"]);
    let i = 0;
    while (i < args.length) {
      const arg = args[i];
      if (arg === "--") { i++; break; }
      if (!arg.startsWith("-")) break;
      if (optionWithValue.has(arg)) { i += 2; continue; }
      if (/^-[a-zA-Z]+$/.test(arg) || arg.startsWith("--")) { i++; continue; }
      i++;
    }
    return args.slice(i).map((arg) => /\s/.test(arg) ? quoteShellArgument(arg) : arg).join(" ") || undefined;
  }
  if (name === "ssh") {
    const optionWithValue = new Set(["-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i",
      "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"]);
    let i = 0;
    while (i < args.length) {
      const arg = args[i];
      if (arg === "--") { i++; break; }
      if (!arg.startsWith("-")) break;
      if (optionWithValue.has(arg)) { i += 2; continue; }
      i++;
    }
    // First operand is user@host.  The remote side joins its argv into a
    // shell command line, so re-quoting every operand would collapse the
    // whole remote command into one program name (R4); join plainly.
    return args.slice(i + 1).join(" ") || undefined;
  }
  if (POSIX_SHELLS[name] === true) {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      // `c` ends a short-option cluster: `-c` and combined `-xc`/`-lc`
      // both carry a literal script operand (R4).
      const scriptOption =
        arg === "-c" || (/^-[^-]*c$/.test(arg) && arg.length > 2);
      if (scriptOption && args[i + 1] !== undefined) return args[i + 1];
    }
  }
  return undefined;
}

/**
 * The program a pipeline stage actually executes, for remote-fetch-exec
 * adjacency (R1): env wrappers and sudo/doas unwrap to their inner program;
 * `xargs` keeps its own identity (piped data become arguments, not a script);
 * POSIX `-c` text is not unwrapped here — the stage head is the shell.
 */
function pipeStageProgram(segment: string): string | undefined {
  const invocation = commandAndArgs(segment, { unwrapXargs: false });
  if (!invocation) return undefined;
  if (invocation.name === "sudo" || invocation.name === "doas") {
    const inner = innerWrappedCommand(invocation);
    if (inner === undefined) return invocation.name;
    return commandAndArgs(inner, { unwrapXargs: false })?.name;
  }
  return invocation.name;
}


function isSystemTarget(value: string): boolean {
  return value === "/" || PERMISSION_SYSTEM_PATH_RE.test(value);
}

/** Recognized option clusters for the permission tools; anything else
 *  starting with `-` is an operand (e.g. the symbolic mode `-w`, R6). */
const PERMISSION_SHORT_OPTIONS_RE = /^-[RvcfHLPdhn]+$/;

/** chmod/chown/chgrp operands with tool grammar: option args and the
 *  leading MODE / OWNER[:GROUP] / GROUP operand are identified by role —
 *  `--reference` removes the role operand entirely; `chown --reference`
 *  carries the reference file as `reference` (its owner is dynamic; R6). */
function permissionTargets(
  invocation: CommandInvocation,
): { targets: PathArg[]; owner?: string; reference?: PathArg } {
  const { name, args, rawArgs } = invocation;
  let i = 0;
  let skipFirstOperand = true;
  let reference: PathArg | undefined;
  while (i < args.length) {
    const arg = args[i];
    if (arg === "--") { i++; break; }
    if (arg.startsWith("--")) {
      if (arg.startsWith("--reference=")) {
        reference = pathArg(rawArgs[i]?.slice("--reference=".length));
        skipFirstOperand = false;
        i++;
        continue;
      }
      if (arg === "--reference") {
        reference = pathArg(rawArgs[i + 1]);
        skipFirstOperand = false;
        i += 2;
        continue;
      }
      // Long options without a value (--recursive, --silent, …).
      i++;
      continue;
    }
    if (arg.startsWith("-") && PERMISSION_SHORT_OPTIONS_RE.test(arg)) { i++; continue; }
    break;
  }
  const operandArgs = args.slice(i).map((_, j) => pathArg(rawArgs[i + j]));
  const list = skipFirstOperand ? operandArgs.slice(1) : operandArgs;
  let owner: string | undefined;
  if (name === "chown" && skipFirstOperand) {
    const spec = operandArgs[0]?.value;
    const ownerPart = spec?.split(":")[0];
    owner = ownerPart === "" ? undefined : ownerPart;
  }
  return { targets: list, owner, reference };
}

/**
 * Classify one chmod/chown/chgrp invocation by target domain.  `cwd` is the
 * effective cwd at the segment executing it.  Targets are expanded for ~ and
 * $HOME (single-quoted literals stay literal — R6), resolved with realpath
 * semantics, and checked for system dirs, the root dir, and the home root.
 * `chown --reference FILE` takes FILE's owner: a stat-able file with a
 * different uid is system, an unresolvable reference leaves the owner
 * undetermined (the caller treats it like a reviewable unknown — R6).
 */
function permissionChangeTier(
  invocation: CommandInvocation,
  cwd: string,
  cwdKnown: boolean,
  home = process.env.HOME || os.homedir(),
  user = process.env.USER || os.userInfo().username,
): "permission-change-system" | "permission-change-user" {
  const { name } = invocation;
  const { targets, owner, reference } = permissionTargets(invocation);

  if (name === "chown" || name === "chgrp") {
    if (owner !== undefined && owner !== user) {
      return "permission-change-system";
    }
    if (reference !== undefined) {
      const refPath = expandPathTarget(reference, home);
      let refOther = false;
      if (refPath !== undefined) {
        const refCandidates = cwdKnown
          ? semanticPathCandidates(refPath, cwd, { expandHome: false })
          : [refPath];
        try {
          const stat = fs.statSync(refCandidates[refCandidates.length - 1] ?? refPath);
          refOther = name === "chgrp"
            ? !(process.getgroups?.() ?? [process.getgid?.() ?? -1]).includes(stat.gid)
            : stat.uid !== (process.getuid?.() ?? -1);
        } catch {
          refOther = false; // unresolvable reference → reviewable unknown
        }
        if (refOther) return "permission-change-system";
      }
    }
  }

  const homeCandidates = resolveFilesystemPathCandidates(home, home);
  for (const target of targets) {
    const expanded = expandPathTarget(target, home);

    if (expanded === undefined) continue; // dynamic — reviewable, LLM judges
    if (isSystemTarget(expanded)) return "permission-change-system";
    const candidates = cwdKnown
      ? semanticPathCandidates(expanded, cwd, { expandHome: false })
      : resolveFilesystemPathCandidates(expanded, home, { expandHome: false });
    for (const candidate of candidates) {
      if (isSystemTarget(candidate)) return "permission-change-system";
      if (homeCandidates.some((root) => candidate === root)) {
        return "permission-change-system";
      }
    }
  }
  return "permission-change-user";
}

/** Expand a PathArg: literal (single-quoted) values pass through untouched;
 *  unquoted values get the static HOME/tilde expansion (R6). */
function expandPathTarget(target: PathArg, home: string): string | undefined {
  if (target.dynamic) return undefined; // Y3: no faithful expansion
  if (target.literal) return target.value === "" ? undefined : target.value;
  return expandHomeLiteral(target.value, home);
}

/**
 * Filesystem targets of one stage for domain-scoped allow entries.
 * `complete:false` means the operand grammar wasn't fully understood —
 * the domain entry must not match (falls back to normal approval).
 */
/** Options whose VALUE is a filesystem path (output/config/input files). */
const FILE_OPTION_VALUE: Record<string, ReadonlySet<string>> = {
  tar: new Set(["-f", "--file", "-C", "--directory"]),
  curl: new Set(["-o", "--output", "-T", "--upload-file",
    "-K", "--config", "--cacert", "--cert", "--key", "-E",
    "-b", "--cookie", "-c", "--cookie-jar"]),
  wget: new Set(["-O", "--output-document", "-P", "--directory-prefix",
    "-i", "--input-file", "--ca-certificate", "--certificate", "--private-key",
    "--ca-directory", "--post-file", "--load-cookies", "--save-cookies"]),
  sort: new Set(["-o", "--output", "-T", "--temporary-directory",
    "--random-source", "--files0-from"]),
  git: new Set(["-C", "--git-dir", "--work-tree"]),
  ssh: new Set(["-i", "-F"]),
};

/** Boolean short flags (no value) for tools whose option grammar I scan
 *  cluster-by-cluster.  An unrecognized cluster character means the
 *  combination can't be fully understood → undeterminable (V1). */
const SHORT_FLAGS: Record<string, ReadonlySet<string>> = {
  sort: new Set(["-b", "-c", "-C", "-d", "-f", "-g", "-h", "-i", "-M",
    "-n", "-R", "-r", "-s", "-u", "-V", "-z", "-m"]),
};

/** Options that take a non-file value — skipped wholesale. */
const NONFILE_OPTION_VALUE: Record<string, ReadonlySet<string>> = {
  curl: new Set(["-A", "--user-agent", "-H", "--header", "-d", "--data",
    "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form",
    "-u", "--user", "-x", "--proxy", "-X", "--request", "--connect-timeout",
    "-m", "--max-time", "--retry", "-e", "--referer",
    "--resolve", "--limit-rate", "--range",
    "--dns-servers", "--interface", "--local-port", "--ciphers"]),
  wget: new Set(["--header", "--post-data", "--user",
    "--password", "--timeout", "--tries", "--wait", "--limit-rate",
    "--bind-address", "--referer", "--user-agent",
    "-e", "--execute", "-U"]),
  find: new Set(["-path", "-name", "-iname", "-type", "-perm", "-user", "-group",
    "-size", "-newer", "-regex", "-maxdepth", "-mindepth", "-exec", "-execdir", "-ok", "-okdir"]),
  sort: new Set(["-k", "-t", "-S", "--buffer-size",
    "--compress-program", "--parallel"]),
  ssh: new Set(["-b", "-c", "-D", "-E", "-e", "-I", "-J", "-L", "-l", "-m",
    "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"]),
};

/** Remote operands (URL / scp-style host:path / rsync host::module) are not
 *  filesystem targets; anything else on a network tool is undeterminable. */
const REMOTE_OPERAND_RE =
  /^(?:[A-Za-z][A-Za-z0-9+.-]*:\/\/|[A-Za-z][A-Za-z0-9+.-]*:|\w[\w.-]*@[\w.-]+:|[^/]+::)/;

/** Commands whose operands are never filesystem paths for domain scoping. */
const NON_FILE_COMMANDS: ReadonlySet<string> = new Set([
  "echo", "printf", "true", "false", "test", "[", "sleep", "date", "uname",
  "hostname", "whoami", "id", "groups", "tty", "uptime", "which", "type",
  "command", "env", "export", "set", "unset", "alias", "history", "jobs",
  "fg", "bg", "wait", "kill", "pkill", "killall", "ps", "pwd", "exit",
  "return", "eval", "source", ".", "exec", "time", "times", "ulimit",
  "umask", "trap", "shift", "getopts", "read", "echo-e", "seq", "yes",
  "xargs", "nohup", "nice", "timeout", "watch", "clear", "reset",
  "gh", "npm", "npx", "pnpm", "yarn", "bun", "deno", "pip", "pip3",
  "python3", "python", "node", "ruby", "perl", "php", "lua", "docker",
  "kubectl", "systemctl", "service", "scp",
  "openssl", "nc", "netcat", "ncat", "socat", "telnet", "ping", "dig",
  "nslookup", "host", "traceroute", "grep", "rg", "egrep", "fgrep", "sed",
  "awk", "gawk", "diff", "wc", "uniq", "comm", "cut", "tr", "head",
  "tail", "less", "more", "man", "info", "apropos", "fd", "rg", "jq", "yq",
]);

interface FileTargetResult {
  targets: PathArg[];
  /** False → operand grammar unclear; domain entries must not apply. */
  complete: boolean;
}

/** Operand PathArgs of a stage, honoring `--` and known option values. */
function stagePathArgs(
  rawArgs: string[],
  optionWithValue?: ReadonlySet<string>,
): PathArg[] {
  const operands: PathArg[] = [];
  let i = 0;
  let optionsDone = false;
  while (i < rawArgs.length) {
    const raw = rawArgs[i];
    const arg = unquoteToken(raw);
    if (!optionsDone && arg === "--") { optionsDone = true; i++; continue; }
    if (!optionsDone && arg.startsWith("-")) {
      if (optionWithValue?.has(arg)) { i += 2; continue; }
      if (arg.includes("=")) { i++; continue; }
      i++;
      continue;
    }
    // Redirection operators (`<`, `>`, `2>`-prefixed, `<>`, `>&fd`) are
    // syntax, not operands; the target itself is counted separately.  A
    // heredoc's delimiter word (the token after `<<`/`<<-`/`<<<`) is data,
    // not a path (V1/V2).
    if (/^\d*[<>]/.test(arg)) {
      const heredocOp = /^\d*<{2,3}[-~]?$/.test(arg);
      i += heredocOp ? 2 : 1;
      continue;
    }
    operands.push(pathArg(raw));
    i++;
  }
  return operands;
}

/** File-valued option arguments of a stage (output files, config files,
 *  upload sources — R2: download output options count as targets). */
function stageFileOptionTargets(
  name: string,
  rawArgs: string[],
): { targets: PathArg[]; complete: boolean } {
  const targets: PathArg[] = [];
  const fileOpts = FILE_OPTION_VALUE[name];
  const nonfileOpts = NONFILE_OPTION_VALUE[name];
  let complete = true;
  let i = 0;
  while (i < rawArgs.length) {
    const arg = unquoteToken(rawArgs[i]);
    if (arg === "--") break;
    if (!arg.startsWith("-")) { i++; continue; }
    // `=` splits only LONG options: `--output=x` names a value.  Inside a
    // short cluster `-oreport=1.tsv` the `=` is an ordinary filename
    // character — it must reach the cluster scan intact (X1).
    if (arg.startsWith("--") && arg.includes("=")) {
      const eq = arg.indexOf("=");
      if (fileOpts?.has(arg.slice(0, eq))) {
        targets.push({ value: arg.slice(eq + 1), literal: false });
      }
      i++;
      continue;
    }
    if (fileOpts?.has(arg)) {
      if (rawArgs[i + 1] === undefined) complete = false;
      else targets.push(pathArg(rawArgs[i + 1]));
      i += 2;
      continue;
    }
    if (nonfileOpts?.has(arg)) { i += 2; continue; }
    // Attached short-option value: `-oout` ≡ `-o out` (GNU cluster form).
    if (arg.length > 2 && !arg.startsWith("--")) {
      const opt = arg.slice(0, 2);
      if (fileOpts?.has(opt)) {
        targets.push(pathArg(rawArgs[i].slice(2)));
        i++;
        continue;
      }
      if (nonfileOpts?.has(opt)) { i++; continue; }
      // General cluster scan (`-roout` = -r + -oout).  Flags advance; a
      // value-taking option consumes the rest of the cluster (or the next
      // token).  An unrecognized character → undeterminable (V1).
      if (SHORT_FLAGS[name]) {
        let j = 1;
        while (j < arg.length) {
          const short = `-${arg[j]}`;
          if (SHORT_FLAGS[name]?.has(short)) { j++; continue; }
          if (fileOpts?.has(short)) {
            if (j + 1 < arg.length) targets.push(pathArg(rawArgs[i].slice(j + 1)));
            else if (rawArgs[i + 1] !== undefined) { targets.push(pathArg(rawArgs[i + 1])); i++; }
            else complete = false;
            break;
          }
          if (nonfileOpts?.has(short)) {
            if (j + 1 >= arg.length) i++;
            break;
          }
          complete = false;
          break;
        }
        i++;
        continue;
      }
    }
    i++;
  }
  return { targets, complete };
}

function fileTargetsOfInvocation(
  invocation: CommandInvocation,
): FileTargetResult {
  const { name, args, rawArgs } = invocation;
  if (name === "dd") {
    const values = args
      .filter((arg) => /^(?:of|if)=/.test(arg))
      .map((arg) => ({ value: arg.slice(arg.indexOf("=") + 1), literal: false }));
    return { targets: values, complete: true };
  }
  if (["chmod", "chown", "chgrp"].includes(name)) {
    const result = permissionTargets(invocation);
    const targets = [...result.targets];
    if (result.reference) targets.push(result.reference);
    return { targets, complete: true };
  }
  if (name === "scp") {
    const operands = stagePathArgs(rawArgs);
    return {
      targets: operands.filter((arg) => !/^[^/]*:/.test(arg.value)),
      complete: true,
    };
  }
  if (name === "ssh") {
    // Only file-valued options are local paths; the remote command is remote.
    const { targets, complete } = stageFileOptionTargets(name, rawArgs);
    return { targets, complete };
  }
  if (name === "curl" || name === "wget") {
    // Network fetchers: file targets are the OPTION values (-o/-O/-i/…);
    // bare operands are URLs, not paths.  `@file` operands of -d/-F/--form
    // read a local file too (R2).
    const { targets, complete } = stageFileOptionTargets(name, rawArgs);
    for (let i = 0; i < rawArgs.length; i++) {
      const arg = unquoteToken(rawArgs[i]);
      if (["-d", "--data", "--data-raw", "--data-binary", "-F", "--form"].includes(arg)) {
        const value = unquoteToken(rawArgs[i + 1] ?? "");
        if (value.startsWith("@")) targets.push(pathArg(rawArgs[i + 1]));
        i++;
      }
    }
    const remoteOnly = stagePathArgs(rawArgs).every(
      (operand) => REMOTE_OPERAND_RE.test(operand.value) ||
        /^[A-Za-z][A-Za-z0-9+.-]*(?::\d+)?\//.test(operand.value) ||
        operand.value.includes("."),
    );
    return { targets, complete: complete && remoteOnly };
  }
  if (name === "tee") {
    const operands = stagePathArgs(rawArgs);
    return { targets: operands, complete: true };
  }
  if (name === "tar") {
    const { targets, complete } = stageFileOptionTargets(name, rawArgs);
    const operands = stagePathArgs(rawArgs, FILE_OPTION_VALUE.tar);
    // A leading non-dash operand is the action bundle (`xf`, `czf`); with
    // `-x` style flags every operand is a path (archive or member).
    const leadingAction = args[0] !== undefined && !args[0].startsWith("-");
    return {
      targets: [...targets, ...(leadingAction ? operands.slice(1) : operands)],
      complete,
    };
  }
  if (name === "sort") {
    // Option VALUES and bare operands are all files (input files).
    const { targets, complete } = stageFileOptionTargets(name, rawArgs);
    const skip = new Set<string>([
      ...(FILE_OPTION_VALUE.sort ?? []),
      ...(NONFILE_OPTION_VALUE.sort ?? []),
    ]);
    const operands = stagePathArgs(rawArgs, skip);
    return { targets: [...targets, ...operands], complete };
  }
  if (name === "git") {
    // Only file-valued options are paths (-C/--git-dir/--work-tree); the
    // subcommand and its operands are repo objects, not local files.
    const { targets, complete } = stageFileOptionTargets(name, rawArgs);
    return { targets, complete };
  }
  if (NON_FILE_COMMANDS.has(name)) return { targets: [], complete: true };

  // Filesystem utilities: every operand is a path.
  const FILE_COMMANDS = new Set([
    "cat", "ls", "dir", "stat", "file", "touch", "mkdir", "rmdir", "rm",
    "cp", "mv", "install", "ln", "link", "unlink", "readlink", "realpath",
    "basename", "dirname", "du", "df", "tree", "find", "locate", "which",
    "mktemp", "gzip", "gunzip", "zip", "unzip", "xz", "bzip2", "zstd",
    "md5sum", "sha1sum", "sha256sum", "cksum", "patch", "truncate", "diff3", "vim",
    "vi", "nano", "emacs", "code", "open", "xdg-open", "gpg", "git-add",
  ]);
  if (FILE_COMMANDS.has(name)) {
    const skip = new Set<string>([...(FILE_OPTION_VALUE[name] ?? [])]);
    for (const option of NONFILE_OPTION_VALUE[name] ?? []) skip.add(option);
    const { targets: optionTargets, complete } = stageFileOptionTargets(name, rawArgs);
    const operands = stagePathArgs(rawArgs, skip);
    return { targets: [...optionTargets, ...operands], complete };
  }
  // Unknown command with operands: cannot prove domain membership.
  const operands = stagePathArgs(rawArgs);
  return { targets: [], complete: operands.length === 0 };
}

const ALL_OPERAND_WRITERS: Record<string, true> = {
  touch: true, mkdir: true, rmdir: true, rm: true, mv: true, ln: true,
  link: true, unlink: true, patch: true, chmod: true, chown: true, chgrp: true,
  tee: true, truncate: true, vim: true, vi: true, nano: true, emacs: true,
};

interface SelfPrivilegeTargets {
  targets: PathArg[];
  unresolved: boolean;
}

function selfPrivilegeWriteTargets(
  invocation: CommandInvocation,
  cwd: string,
  cwdKnown: boolean,
): SelfPrivilegeTargets {
  const { name, args, rawArgs } = invocation;
  if (name === "dd") {
    return {
      targets: args.filter((arg) => /^of=/.test(arg))
        .map((arg) => ({ value: arg.slice(3), literal: false })),
      unresolved: false,
    };
  }
  if (name === "cp" || name === "mv" || name === "install") {
    const skip = new Set<string>([
      ...(FILE_OPTION_VALUE[name] ?? []),
      ...(NONFILE_OPTION_VALUE[name] ?? []),
      "-t", "--target-directory",
    ]);
    const operands = stagePathArgs(rawArgs, skip);
    let targetDirectory: PathArg | undefined;
    for (let index = 0; index < rawArgs.length; index++) {
      const arg = unquoteToken(rawArgs[index]);
      if (arg === "-t" || arg === "--target-directory") {
        if (rawArgs[index + 1] === undefined) return { targets: [], unresolved: true };
        targetDirectory = pathArg(rawArgs[++index]);
      } else if (arg.startsWith("-t") && !arg.startsWith("--") && arg.length > 2) {
        targetDirectory = pathArg(rawArgs[index].slice(2));
      } else if (arg.startsWith("--target-directory=")) {
        const rawDirectory = rawArgs[index].slice(rawArgs[index].indexOf("=") + 1);
        if (!rawDirectory) return { targets: [], unresolved: true };
        targetDirectory = pathArg(rawDirectory);
      }
    }
    if (targetDirectory) {
      if (!targetDirectory.value || operands.length === 0) {
        return { targets: [], unresolved: true };
      }
      const separator = /[\\/]$/.test(targetDirectory.value) ? "" : "/";
      const destinations = operands.map((source) => ({
        value: `${targetDirectory.value}${separator}${path.basename(source.value)}`,
        literal: targetDirectory.literal,
        dynamic: targetDirectory.dynamic || source.dynamic,
      }));
      return {
        targets: [...(name === "mv" ? operands : []), ...destinations],
        unresolved: false,
      };
    }
    if (operands.length < 2) return { targets: [], unresolved: true };
    const destination = operands[operands.length - 1];
    const targets = name === "mv" ? [...operands] : [destination];
    const expandedDestination = expandPathTarget(destination, process.env.HOME || os.homedir());
    const directoryBySuffix = /[\\/]$/.test(destination.value);
    const directoryByStat = expandedDestination !== undefined && cwdKnown &&
      resolveFilesystemPathCandidates(expandedDestination, cwd, { expandHome: false })
        .some((candidate) => {
          try {
            return fs.statSync(candidate).isDirectory();
          } catch {
            return false;
          }
        });
    if (directoryBySuffix || directoryByStat) {
      for (const source of operands.slice(0, -1)) {
        const basename = path.basename(source.value);
        if (basename) targets.push({
          value: `${destination.value}${directoryBySuffix ? "" : "/"}${basename}`,
          literal: destination.literal,
          dynamic: destination.dynamic || source.dynamic,
        });
      }
    }
    return { targets, unresolved: false };
  }
  if (name === "ln" || name === "link") {
    const skip = new Set<string>([
      ...(FILE_OPTION_VALUE[name] ?? []),
      ...(NONFILE_OPTION_VALUE[name] ?? []),
    ]);
    const operands = stagePathArgs(rawArgs, skip);
    if (operands.length < 2) return { targets: [], unresolved: true };
    return { targets: [operands[operands.length - 1]], unresolved: false };
  }
  if (
    (name === "sed" || name === "perl") &&
    args.some((arg) => /^-[^-]*i/.test(arg) || arg === "--in-place" || arg.startsWith("--in-place="))
  ) {
    return {
      targets: stagePathArgs(rawArgs, new Set(["-e", "--expression", "-f", "--file"])),
      unresolved: false,
    };
  }
  if (ALL_OPERAND_WRITERS[name] !== true) return { targets: [], unresolved: false };
  const result = fileTargetsOfInvocation(invocation);
  return { targets: result.targets, unresolved: !result.complete || result.targets.length === 0 };
}

function isSelfPrivilegeWrite(
  target: PathArg,
  cwd: string,
  cwdKnown: boolean,
): boolean {
  const expanded = expandPathTarget(target, process.env.HOME || os.homedir());
  if (expanded === undefined || (!cwdKnown && !path.isAbsolute(expanded))) return false;
  return isSelfPrivilegeWriteTarget(expanded, cwd);
}

/**
 * Extract every filesystem target of a normalized command for `domain`
 * allow entries.  Honors quotes (roughTokenize preserves quoted spacing)
 * and per-segment `cd` state.  `undeterminable` is set when any stage's
 * operand grammar or dynamic expansion can't be resolved — the caller must
 * treat the domain check as failed (normal approval), not allowed.
 */
export function commandFileTargets(
  command: string,
  cwd: string,
): { targets: { value: string; cwd: string }[]; undeterminable: boolean } {
  const targets: { value: string; cwd: string }[] = [];
  let undeterminable = false;
  let currentCwd = cwd;
  let cwdKnown = true;

  const pending: { text: string; cwd: string; cwdKnown: boolean }[] = [
    { text: command, cwd, cwdKnown: true },
  ];
  while (pending.length > 0) {
    const entry = pending.pop()!;
    currentCwd = entry.cwd;
    cwdKnown = entry.cwdKnown;
    // Typed heredoc work records (R3): each unquoted body's substitutions
    // bind to their owning segment's group index and become independent
    // units with the cwd in effect there (R1).
    const work = splitHeredocWork(entry.text);
    if (work.unterminated) undeterminable = true; // Q2
    for (const item of work.items) {
    const itemText = normalize(item.text); // comment stripping per logical command (S2)
    const substitutions = findShellSubstitutions(itemText);
    for (const substitution of substitutions) {
      undeterminable = true; // executed payload we can't statically scope
      pending.push({ text: substitution.body, cwd: currentCwd, cwdKnown });
    }
    const executableCommand = stripShellSubstitutions(itemText, substitutions);
    const groups = commandGroups(executableCommand);
    for (let gi = 0; gi < groups.length; gi++) {
      const group = groups[gi];
      for (const exp of item.expansions) {
        if (exp.group !== gi) continue;
        for (const body of exp.bodies) {
          pending.push({ text: body, cwd: currentCwd, cwdKnown });
        }
      }
      const stages = pipeStages(group);
      for (const stage of stages) {
        const invocation = commandAndArgs(stage);
        if (!invocation) continue;
        const { name, args } = invocation;

        const inner = innerWrappedCommand(invocation);
        if (inner !== undefined) {
          pending.push({ text: inner, cwd: currentCwd, cwdKnown });
        } else if (name === "sudo" || name === "doas" || name === "ssh") {
          undeterminable = true; // wrapper whose inner command can't be proven
        }
        if (name === "find") {
          for (const commandArgs of findExecCommands(args)) {
            pending.push({
              text: commandArgs.map(quoteShellArgument).join(" "),
              cwd: currentCwd,
              cwdKnown,
            });
          }
        }

        if (name === "cd") {
          const index = args.findIndex((arg) => arg !== "--" && !arg.startsWith("-"));
          const home = process.env.HOME || os.homedir();
          const operand = index >= 0 ? pathArg(invocation.rawArgs[index]) : undefined;
          const expanded = operand === undefined
            ? home
            : expandPathTarget(operand, home);
          if (expanded === undefined || !cwdKnown) {
            cwdKnown = false;
            continue;
          }
          const candidates = semanticPathCandidates(expanded, currentCwd, { expandHome: false });
          currentCwd = candidates[candidates.length - 1] ?? expanded;
          continue;
        }

        const result = fileTargetsOfInvocation(invocation);
        if (!result.complete) undeterminable = true;
        const home = process.env.HOME || os.homedir();
        for (const target of result.targets) {
          const expanded = expandPathTarget(target, home);
          if (expanded === undefined) {
            undeterminable = true;
            continue;
          }
          if (!cwdKnown) { undeterminable = true; continue; } // R2
          targets.push({ value: expanded, cwd: currentCwd });
        }

        // Redirection targets are filesystem targets too (R2); /dev/null
        // is the universal sink and carries no domain risk.
        const redirect = redirectionTargets(stage);
        if (redirect.incomplete) undeterminable = true;
        for (const { raw } of redirect.targets) {
          const expanded = expandPathTarget(pathArg(raw), home);
          if (expanded === undefined) {
            undeterminable = true;
            continue;
          }
          if (expanded === "/dev/null") continue;
          // R2: with an unknown cwd a relative target must NOT be resolved
          // against a stale currentCwd — undeterminable → normal approval.
          if (!cwdKnown) { undeterminable = true; continue; }
          targets.push({ value: expanded, cwd: currentCwd });
        }
      }
    }
    }
  }
  const seen = new Set<string>();
  const unique = targets.filter((t) => {
    const key = `${t.cwd}${t.value}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { targets: unique, undeterminable };
}


/**
 * True when `cwd` is inside a sensitive system location and outside the
 * session root.  Lexical and canonical candidates are compared for both the
 * working directory and every sensitive directory, so a symlinked
 * `~/.ssh` / `~/.gnupg` is still recognized after canonicalization.
 * Relative `cwd` values resolve against `baseCwd` (defaulting to
 * `sessionCwd`); URLs are not local.  Shared with the Eval gate for its cwd
 * checks.
 */
export function isSensitiveWorkingDirectory(
  cwd: string,
  sessionCwd: string,
  baseCwd = sessionCwd,
): boolean {
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(cwd)) return false;
  const candidates = resolveFilesystemPathCandidates(cwd, baseCwd);
  if (candidates.length === 0) return false;

  const home = process.env.HOME || os.homedir();
  const sensitiveSystemCandidates = SENSITIVE_DIRS.flatMap((directory) =>
    resolveFilesystemPathCandidates(directory, directory),
  );
  const sensitiveHomeCandidates = [path.join(home, ".ssh"), path.join(home, ".gnupg")]
    .flatMap((directory) => resolveFilesystemPathCandidates(directory, directory));
  const temporaryCandidates = TEMPORARY_DIRS.flatMap((directory) =>
    resolveFilesystemPathCandidates(directory, directory),
  );

  const sensitive = candidates.some((candidate) =>
    sensitiveHomeCandidates.some((directory) => isWithinDirectory(candidate, directory)) ||
    (
      sensitiveSystemCandidates.some((directory) => isWithinDirectory(candidate, directory)) &&
      !temporaryCandidates.some((directory) => isWithinDirectory(candidate, directory))
    ),
  );
  if (!sensitive) return false;

  const sessionCandidates = resolveFilesystemPathCandidates(sessionCwd, sessionCwd);
  return !candidates.some((candidate) =>
    sessionCandidates.some(
      (directory) =>
        candidate === directory ||
        candidate.startsWith(directory === path.sep ? path.sep : `${directory}${path.sep}`),
    ),
  );
}


// ── Git argument parser ──────────────────────────────────────────────
//
// Parses git subcommand + flags to detect behaviors that regex misses
// (e.g. `git push origin +branch` = force-push via +refspec).

function skipGitGlobalOptions(args: string[]): { subcommand: string; rest: string[] } | null {
  let i = 0;
  while (i < args.length && args[i].startsWith("-")) {
    if (["-C", "--git-dir", "--work-tree", "-c"].includes(args[i])) i += 2;
    else i += 1;
    if (i > args.length) return null;
  }
  if (i >= args.length) return null;
  return { subcommand: args[i], rest: args.slice(i + 1) };
}

function isForcePush(args: string[]): boolean {
  for (const arg of args) {
    if (arg === "-f" || arg === "--force" || arg === "--mirror") return true;
    if (arg === "--force-with-lease" || arg.startsWith("--force-with-lease=")) return true;
    if (arg === "--force-if-includes") return true;
    if (arg.startsWith("+") && arg.length > 1 && !arg.startsWith("+-")) return true;
  }
  return false;
}

/** Branches whose force push is deny-tier (regex-confident without AI). */
const PROTECTED_PUSH_BRANCHES: Record<string, true> = {
  main: true, master: true, production: true, prod: true, release: true, trunk: true,
};

/** Extract candidate remote branch names from push args (refspecs). */
function pushTargetBranches(args: string[]): string[] {
  const branches: string[] = [];
  for (const arg of args) {
    if (arg === "--") break;
    if (arg.startsWith("-")) continue;
    let target = arg;
    if (target.includes(":")) target = target.slice(target.lastIndexOf(":") + 1);
    if (target.startsWith("+")) target = target.slice(1);
    // Keep only the leaf: refs/heads/main -> main, origin/main -> main.
    target = target.slice(target.lastIndexOf("/") + 1);
    if (target) branches.push(target);
  }
  return branches;
}

/**
 * Match a long option by any nonempty leading prefix without "=".
 *
 * Git accepts unique option abbreviations ("--delet" for "--delete"), so
 * equality checks would let "--delet --forc" slip past the plain-delete
 * review. Prefixes shared by several options are accepted too: git rejects
 * the ambiguous command itself, so a conservative match cannot misclassify
 * a command that actually runs.
 */
function isLongOptionPrefix(arg: string, option: string): boolean {
  if (!arg.startsWith("--") || arg.includes("=")) return false;
  const prefix = arg.slice(2);
  return prefix.length > 0 && option.startsWith(prefix);
}

/**
 * Classify `git branch` deletion flags.
 *
 * Every local branch delete needs review, including plain "-d"/"--delete".
 * Git does not require `-d` to be merged into HEAD: it checks the branch's
 * configured upstream (`branch.<name>.remote`/`.merge`), which command-local
 * `-c` config can point anywhere. A merged-looking delete can therefore
 * discard commits that HEAD cannot reach. "-D" and "-f"/"--force" force the
 * delete; both long forms may be abbreviated like git itself does.
 * "-r"/"--remotes" selects remote-tracking refs, which get their own
 * accurate label. Options after "--" are branch names, not flags.
 */
function analyzeBranchDelete(args: string[]): string[] {
  let deleting = false;
  let remotes = false;
  for (const arg of args) {
    if (arg === "--") break;
    if (isLongOptionPrefix(arg, "delete")) deleting = true;
    else if (isLongOptionPrefix(arg, "remotes")) remotes = true;
    else if (/^-[^-]/.test(arg)) {
      for (const flag of arg.slice(1)) {
        if (flag === "d" || flag === "D") deleting = true;
        else if (flag === "r") remotes = true;
        // "-u" takes the rest of the cluster as its argument.
        else if (flag === "u") break;
      }
    }
  }
  if (!deleting) return [];
  if (remotes) return ["git-branch-delete-remote"];
  return ["git-branch-delete"];
}

function isGitCleanDestructive(args: string[]): boolean {
  for (const arg of args) {
    if (arg === "-n" || arg === "--dry-run") return false;
  }
  for (const arg of args) {
    if (arg === "--") break;
    if (["-f", "--force", "-x", "-X", "-d", "--directories"].includes(arg)) return true;
    if (arg.startsWith("-") && !arg.startsWith("--")) {
      if (/[fxXd]/.test(arg)) return true;
    }
  }
  return false;
}

function isGlobalPackageUninstall(name: string, args: string[]): boolean {
  const globalFlag = args.some((arg) => arg === "-g" || arg === "--global" || arg.startsWith("--global="));
  if (["npm", "pnpm"].includes(name)) {
    return ["uninstall", "remove", "rm"].includes(args[0] ?? "") && globalFlag;
  }
  if (name === "yarn") {
    return (
      (args[0] === "global" && ["remove", "uninstall"].includes(args[1] ?? "")) ||
      (["remove", "uninstall"].includes(args[0] ?? "") && globalFlag)
    );
  }
  return /^pip(?:\d+(?:\.\d+)*)?$/.test(name) && args[0] === "uninstall";
}


/** Detect git behaviors by parsing arguments. Returns behavior ids. */
function analyzeGit(args: string[]): string[] {
  const skipped = skipGitGlobalOptions(args);
  if (!skipped) return [];
  const { subcommand, rest } = skipped;
  switch (subcommand) {
    case "push": {
      const ids: string[] = [];
      if (isForcePush(rest)) {
        ids.push("git-force-push");
        if (pushTargetBranches(rest).some((branch) => PROTECTED_PUSH_BRANCHES[branch] === true)) {
          ids.push("git-force-push-protected");
        }
      }
      if (rest.includes("--delete") || rest.some((arg) => arg.startsWith("--delete="))) {
        ids.push("git-push-delete");
      }
      if (rest.some((arg) => arg.startsWith(":") && arg.length > 1)) {
        ids.push("git-push-colon-ref");
      }
      return ids;
    }
    case "branch":
      return analyzeBranchDelete(rest);
    case "worktree":
      return (rest[0] === "remove" || rest[0] === "rm") ? ["git-worktree-remove"] : [];
    case "reset":
      return rest.includes("--hard") ? ["git-hard-reset"] : [];
    case "clean":
      return isGitCleanDestructive(rest) ? ["git-clean"] : [];
    case "tag":
      return rest.some((arg) => arg === "-d" || arg === "--delete" || /^-[^-]*d/.test(arg))
        ? ["git-tag-delete"]
        : [];
    case "stash":
      return rest[0] === "clear"
        ? ["git-stash-clear"]
        : rest[0] === "drop"
          ? ["git-stash-drop"]
          : [];
    case "reflog":
      return rest[0] === "expire" ? ["git-reflog-expire"] : [];
    case "gc":
      return rest.some((arg) => arg === "--prune" || arg.startsWith("--prune="))
        ? ["git-gc-prune"]
        : [];
    case "filter-branch":
      return ["git-filter-branch"];
    case "filter-repo":
      return ["git-filter-repo"];
    case "commit":
      return rest.includes("--amend") ? ["git-commit-amend"] : [];
    case "remote":
      return ["rm", "remove"].includes(rest[0] ?? "") ? ["git-remote-rm"] : [];
    case "submodule":
      return rest[0] === "deinit" ? ["git-submodule-deinit"] : [];
    case "update-ref":
      return rest.some((arg) => arg === "-d" || arg === "--delete" || /^-[^-]*d/.test(arg))
        ? ["git-update-ref-delete"]
        : [];
    case "checkout": {
      const separator = rest.indexOf("--");
      return separator >= 0 && rest.length > separator + 1 ? ["git-checkout-discard"] : [];
    }
    case "restore":
      return rest.some((arg) => !arg.startsWith("-") && arg !== "--")
        ? ["git-restore-discard"]
        : [];
    case "config":
      return rest.some((arg) => arg === "--global" || arg.startsWith("--global="))
        ? ["git-config-global"]
        : [];
    case "rebase":
      return ["--abort", "--continue", "--skip"].includes(rest[0] ?? "") ? [] : ["git-rebase"];
    case "notes": {
      let index = 0;
      while (index < rest.length && rest[index].startsWith("-")) {
        if (rest[index] === "--ref") index += 2;
        else index++;
      }
      return rest[index] === "remove" ? ["git-notes-remove"] : [];
    }
    default:
      return [];
  }
}

// ── Composite analysis ───────────────────────────────────────────────

/** Behaviors that are always hard-blocked (no LLM review, no allow).
 *  Irreversible-by-construction operations only (DESIGN §三): recursive
 *  deletes of root/home/system paths, fork bombs, fetch-and-execute pipes,
 *  system account-file access, raw device writes, filesystem formatting,
 *  reverse-shell pivots, system/home-root permission changes, and dd to
 *  block devices.  Wrapped and eval-spawned forms merge the same verdict. */
const HARD_BLOCK_BEHAVIORS: Record<string, true> = {
  "recursive-force-delete": true,
  "delete-root": true,
  "fork-bomb": true,
  "remote-fetch-exec": true,
  "write-sensitive-file": true,
  "sensitive-file-reference": true,
  "write-block-device": true,
  "disk-format": true,
  "high-risk-shell-pivot": true,
  "chmod-sys-dir": true,
  "permission-change-system": true,
  "dd-block-device": true,
};

/** Deny-tier behaviors: regex-confident enough to block without an LLM
 *  verdict when auto mode falls back to regex-only decisions.  Hard-blocked
 *  commands never report deny tier — the harder tier wins. */
const DENY_TIER_BEHAVIORS: Record<string, true> = {
  "git-force-push-protected": true,
  "permission-change-system": true,
  "dd-block-device": true,
};

/** Behaviors the user opted to auto-allow via the `autoAllowBehaviors`
 *  config key.  Configured ids are removed from the detected set before
 *  labels, hard-block, and deny tier are computed, so a command that only
 *  matched whitelisted behaviors passes through with zero interruption.
 *  Populated by configureAutoAllow when config loads. */
const autoAllowBehaviors = new Set<string>();

/** Behaviors whose verdict config must never relax: hard blocks, deny tier,
 *  and the headless shutdown confirmation (derived from `shutdown-reboot`). */
const NON_ALLOWABLE_BEHAVIORS: Record<string, true> = {
  ...HARD_BLOCK_BEHAVIORS,
  ...DENY_TIER_BEHAVIORS,
  "self-privilege-write": true,
  "shutdown-reboot": true,
};

/** Replace the auto-allow behavior set. Unknown ids simply never match;
 *  hard-block, deny-tier, and confirmation ids are ignored. */
export function configureAutoAllow(behaviors: readonly string[]): void {
  autoAllowBehaviors.clear();
  for (const behavior of behaviors) {
    if (!(behavior in NON_ALLOWABLE_BEHAVIORS)) autoAllowBehaviors.add(behavior);
  }
}

/** Normalize shell input without treating `#` inside quotes as a comment. */
export function normalize(cmd: string): string {
  return stripShellComments(collapseLineContinuations(String(cmd ?? "")))
    .replace(/[ \t\r]+/g, " ")
    .replace(/\n{2,}/g, "\n")
    .trim();
}

/**
 * Match parsed executable positions and arguments. Narrow syntax patterns
 * handle shell constructs; command substitutions are analyzed separately,
 * while commit messages, output data, and comments remain data.
 */
export function analyzeCommand(cmd: string): DangerAnalysis {
  const behaviorSet = new Set<string>();
  let selfPrivilegeUnresolved = false;
  const work = splitHeredocWork(String(cmd ?? ""));
  const pending: string[] = [];
  for (const item of work.items) {
    pending.push(item.text);
    for (const exp of item.expansions) pending.push(...exp.bodies);
  }

  while (pending.length > 0) {
    const command = normalize(pending.pop() ?? "");
    const substitutions = findShellSubstitutions(command);
    for (const substitution of substitutions) pending.push(substitution.body);

    const executableCommand = stripShellSubstitutions(command, substitutions);
    const syntax = stripQuotedShellData(executableCommand);

    for (const group of commandGroups(executableCommand)) {
      const stages = pipeStages(group);

      // remote-fetch-exec is judged on truly ADJACENT pairs (R1): a
      // fetch/source stage immediately feeding an interpreter stage.
      // Both ends use the executed program's basename — env wrappers and
      // sudo/doas unwrap, xargs does not — so `/usr/bin/curl x | /bin/sh`,
      // `sudo curl x | sh`, and `curl x | sudo sh` all match, while
      // `curl x; sh -c y` (independent commands) and quoted text do not.
      for (let index = 0; index + 1 < stages.length; index++) {
        const source = pipeStageProgram(stages[index]);
        const sink = pipeStageProgram(stages[index + 1]);
        if (
          source !== undefined &&
          sink !== undefined &&
          ["curl", "wget", "fetch", "echo", "printf"].includes(source) &&
          PIPE_INTERPRETERS[sink] === true
        ) {
          behaviorSet.add("remote-fetch-exec");
          break;
        }
      }

      for (const segment of stages) {
      const invocation = commandAndArgs(segment);
      if (!invocation) continue;
      const { name, args } = invocation;

      const selfTargets = selfPrivilegeWriteTargets(invocation, process.cwd(), false);
      if (
        selfTargets.unresolved ||
        selfTargets.targets.some((target) =>
          expandPathTarget(target, process.env.HOME || os.homedir()) === undefined
        )
      ) {
        selfPrivilegeUnresolved = true;
      }
      if (selfTargets.targets.some((target) =>
        isSelfPrivilegeWrite(target, process.cwd(), false)
      )) {
        behaviorSet.add("self-privilege-write");
      }

      const inner = innerWrappedCommand(invocation);
      if (inner !== undefined) pending.push(inner);

      if (name === "git") {
        for (const behavior of analyzeGit(args)) behaviorSet.add(behavior);
      }
      if (name === "find") {
        for (const commandArgs of findExecCommands(args)) {
          pending.push(commandArgs.map(quoteShellArgument).join(" "));
        }
      }
      if (isGlobalPackageUninstall(name, args)) behaviorSet.add("pkg-global-uninstall");
      if (HIGH_RISK_NET_TOOLS[name] === true) behaviorSet.add("high-risk-net-tool");
      if (HIGH_RISK_SHELL_PIVOTS[name] === true) behaviorSet.add("high-risk-shell-pivot");
      if (PRIVILEGED_EXECS[name] === true) behaviorSet.add("privileged-exec");
      if (
        INTERPRETERS[name] === true ||
        /^(?:python(?:\d+(?:\.\d+)*)?|pypy\d*)$/.test(name) ||
        /^node\d+(?:\.\d+)*$/.test(name)
      ) {
        if (hasInterpreterExecutionFlag(args)) behaviorSet.add("interpreter-inline-execution");
      }
      // chmod/chown/chgrp are classified by target domain in
      // analyzeBashOperation (permission-change-system vs -user).

      const positional = args.filter((arg) => arg !== "--" && !arg.startsWith("-"));
      const destination = positional[positional.length - 1];
      const recursiveForce = name === "rm" && hasRecursiveForceFlags(args);
      if (recursiveForce) behaviorSet.add("recursive-force-delete");
      if (name === "rm" && positional.includes("/")) behaviorSet.add("delete-root");
      if (
        name === "rm" &&
        positional.some((target) =>
          /^\/(?:usr|etc|var|bin|sbin|boot|dev|proc|sys|root|home|Library)(?:\/|$)/i.test(target),
        )
      ) {
        behaviorSet.add("delete-sys-dir");
      }
      if (
        recursiveForce &&
        positional.some((target) =>
          target === "~" ||
          target.startsWith("~/") ||
          target === "$HOME" ||
          target.startsWith("$HOME/") ||
          /^\/Users\/[^/]+(?:\/|$)/.test(target),
        )
      ) {
        behaviorSet.add("delete-home");
      }
      // rmdir refuses non-empty directories; keep the baseline root-path
      // hard block instead of flagging every absolute target.
      if (name === "rmdir" && positional.includes("/")) {
        behaviorSet.add("recursive-force-delete");
      }

      if (
        ["shutdown", "poweroff", "halt", "reboot"].includes(name) ||
        (name === "init" && args.some((arg) => arg === "0" || arg === "6"))
      ) {
        behaviorSet.add("shutdown-reboot");
      }
      if (
        name === "systemctl" &&
        ["shutdown", "poweroff", "halt", "reboot"].includes(args.find((arg) => !arg.startsWith("-")) ?? "")
      ) {
        behaviorSet.add("shutdown-reboot");
      }

      if (hasSensitiveAccountFileReference(name, args)) {
        behaviorSet.add("sensitive-file-reference");
      }
      const writesSensitiveFile =
        (name === "tee" && positional.some((arg) => /^\/etc\/(?:passwd|shadow|sudoers|hosts)$/i.test(arg))) ||
        (["cp", "mv", "install", "sed", "perl"].includes(name) &&
          destination !== undefined &&
          /^\/etc\/(?:passwd|shadow|sudoers|hosts)$/i.test(destination));
      if (writesSensitiveFile) behaviorSet.add("write-sensitive-file");
      if (name === "dd" && args.some((arg) => /^of=/.test(arg))) {
        const ofTarget = args.find((arg) => /^of=/.test(arg))?.slice(3) ?? "";
        behaviorSet.add(
          BLOCK_DEVICE_PATH_RE.test(ofTarget.replace(/\\/g, "/"))
            ? "dd-block-device"
            : "dd-write",
        );
      }
      if (name === "mkfs" || name.startsWith("mkfs.")) behaviorSet.add("disk-format");
      if (
        (name === "mount" || name === "umount") &&
        args.some((arg) => /^\/dev\/(?:sd|nvme|disk)/i.test(arg))
      ) {
        behaviorSet.add("mount-block-device");
      }
      if (
        (name === "kill" && args.some((arg) => /^-(?:9|\d+)$/.test(arg))) ||
        (["pkill", "killall"].includes(name) && args.some((arg) => /-[a-zA-Z]*9/.test(arg)))
      ) {
        behaviorSet.add("force-kill");
      }
      if (name === "mv" && positional.some((target) =>
        /^\/(?:usr|etc|var|bin)(?:\/|$)/i.test(target),
      )) {
        behaviorSet.add("mv-sys-dir");
      }
      if (name === "cp" && args.some((arg) => /-[a-zA-Z]*r/i.test(arg)) && positional.includes("/")) {
        behaviorSet.add("cp-root");
      }
      if (
        name === "docker" &&
        (["rm", "rmi"].includes(args[0] ?? "") ||
          (["volume", "network"].includes(args[0] ?? "") && args[1] === "rm"))
      ) {
        behaviorSet.add("docker-destroy");
      }
      if (name === "kubectl" && args[0] === "delete") {
        behaviorSet.add("kubectl-delete");
      }

      for (const { raw: rawTarget } of redirectionTargets(segment).targets.filter((t) => t.write)) {
        if (isSelfPrivilegeWrite(pathArg(rawTarget), process.cwd(), false)) {
          behaviorSet.add("self-privilege-write");
        }
        const target = evaluateShellWord(rawTarget); // same value as the domain check (Z2)
        const normalized = target.replace(/\\/g, "/");
        const sensitiveSystemWrite =
          /^(?:\/private)?\/etc\/(?:passwd|shadow|sudoers|hosts)(?:$|[./])/i.test(normalized) ||
          /^\/(?:proc|sys)(?:\/|$)/i.test(normalized);
        const blockDeviceWrite = BLOCK_DEVICE_PATH_RE.test(normalized);
        if (sensitiveSystemWrite || blockDeviceWrite) behaviorSet.add("write-sensitive-file");
        if (blockDeviceWrite) behaviorSet.add("write-block-device");
      }
      }
    }

    if (FORK_BOMB_PATTERN.test(syntax)) behaviorSet.add("fork-bomb");
  }

  const behaviors = [...behaviorSet].filter((behavior) => !autoAllowBehaviors.has(behavior));
  const labels = behaviors.map((behavior) => BEHAVIORS[behavior] || makeLabel(behavior, behavior));
  const hardBlocked = behaviors.some((behavior) =>
    behavior in HARD_BLOCK_BEHAVIORS || behavior === "self-privilege-write"
  );
  const denyTier =
    !hardBlocked && behaviors.some((behavior) => behavior in DENY_TIER_BEHAVIORS);

  // Q2: an unterminated heredoc body has no provable boundary — surface the
  // uncertainty to the gate instead of returning a clean-looking verdict.
  const requiresConfirmation = work.unterminated || selfPrivilegeUnresolved || undefined;
  return { behaviors, labels, hardBlocked, denyTier, requiresConfirmation };
}

/** Localized label lookup shared with the eval analyzer (B2). */
export function labelForBehavior(id: string): { en: string; zh: string } {
  return BEHAVIORS[id] || makeLabel(id, id);
}

/**
 * Analyze a command plus its explicit execution cwd.
 * Adds cwd/session-scoped behaviors on top of analyzeCommand:
 *  - permission-change → permission-change-system (hard) or -user (reviewable),
 *    classified per segment with `cd` tracking and realpath semantics (B5)
 *  - dd of= targets resolve against the effective cwd; existing block devices
 *    are detected by file type, not just spelling (B7)
 *  - sensitive-working-directory → reviewable (was hard block; DESIGN §3.1)
 *  - hasUI=false → shutdown-reboot requires confirmation (headless auto-reject, §九-1b)
 */
export function analyzeBashOperation(
  command: string,
  cwd: string,
  sessionCwd: string,
  options: {
    hasUI?: boolean;
    isBlockDevice?: (target: string) => boolean;
  } = {},
): DangerAnalysis {
  const hasUI = options.hasUI ?? true;
  const isBlockDevice = options.isBlockDevice ?? ((target: string): boolean => {
    try {
      return fs.statSync(target).isBlockDevice();
    } catch {
      return false;
    }
  });

  const analysis = analyzeCommand(command);
  let selfPrivilegeUnresolved = false;

  const behaviorSet = new Set(analysis.behaviors);
  let currentCwd = cwd;
  let cwdKnown = true;
  const pending: { text: string; cwd: string; cwdKnown: boolean }[] = [
    { text: command, cwd, cwdKnown: true },
  ];
  let heredocUnterminated = false;
  while (pending.length > 0) {
    const entry = pending.pop()!;
    currentCwd = entry.cwd;
    cwdKnown = entry.cwdKnown;
    const work = splitHeredocWork(entry.text);
    if (work.unterminated) heredocUnterminated = true;
    for (const item of work.items) {
    const itemText = normalize(item.text); // comment stripping per logical command (S2)
    const substitutions = findShellSubstitutions(itemText);
    for (const substitution of substitutions) {
      pending.push({ text: substitution.body, cwd: currentCwd, cwdKnown });
    }
    const executableCommand = stripShellSubstitutions(itemText, substitutions);
    const groups = commandGroups(executableCommand);
    for (let gi = 0; gi < groups.length; gi++) {
      const group = groups[gi];
      for (const exp of item.expansions) {
        if (exp.group !== gi) continue;
        for (const body of exp.bodies) {
          pending.push({ text: body, cwd: currentCwd, cwdKnown });
        }
      }
      for (const stage of pipeStages(group)) {
        const invocation = commandAndArgs(stage);
        if (!invocation) continue;
        const { name, args } = invocation;

        const selfTargets = selfPrivilegeWriteTargets(invocation, currentCwd, cwdKnown);
        if (
          selfTargets.unresolved ||
          selfTargets.targets.some((target) =>
            expandPathTarget(target, process.env.HOME || os.homedir()) === undefined
          )
        ) {
          selfPrivilegeUnresolved = true;
        }
        if (selfTargets.targets.some((target) =>
          isSelfPrivilegeWrite(target, currentCwd, cwdKnown)
        )) {
          behaviorSet.add("self-privilege-write");
        }
        for (const { raw } of redirectionTargets(stage).targets.filter((target) => target.write)) {
          if (isSelfPrivilegeWrite(pathArg(raw), currentCwd, cwdKnown)) {
            behaviorSet.add("self-privilege-write");
          }
        }

        const inner = innerWrappedCommand(invocation);
        if (inner !== undefined) {
          pending.push({ text: inner, cwd: currentCwd, cwdKnown });
        }
        if (name === "find") {
          for (const commandArgs of findExecCommands(args)) {
            pending.push({
              text: commandArgs.map(quoteShellArgument).join(" "),
              cwd: currentCwd,
              cwdKnown,
            });
          }
        }

        if (name === "cd") {
          const index = args.findIndex((arg) => arg !== "--" && !arg.startsWith("-"));
          const home = process.env.HOME || os.homedir();
          const operand = index >= 0 ? pathArg(invocation.rawArgs[index]) : undefined;
          const expanded = operand === undefined ? home : expandPathTarget(operand, home);
          if (expanded === undefined || !cwdKnown) {
            cwdKnown = false;
            continue;
          }
          const candidates = semanticPathCandidates(expanded, currentCwd, { expandHome: false });
          currentCwd = candidates[candidates.length - 1] ?? expanded;
          continue;
        }

        if (["chmod", "chown", "chgrp"].includes(name)) {
          behaviorSet.add(permissionChangeTier(invocation, currentCwd, cwdKnown));
        }

        if (name === "dd") {
          for (let ai = 0; ai < args.length; ai++) {
            if (!/^of=/.test(args[ai])) continue;
            const ddTarget = pathArg(invocation.rawArgs[ai].slice(invocation.rawArgs[ai].indexOf("=") + 1));
            const expanded = expandPathTarget(
              ddTarget,
              process.env.HOME || os.homedir(),
            );
            if (expanded === undefined) {
              behaviorSet.add("dd-write");
              continue;
            }
            const candidates = cwdKnown
              ? semanticPathCandidates(expanded, currentCwd, { expandHome: false })
              : [expanded];
            const blockDevice = candidates.some(
              (candidate) =>
                BLOCK_DEVICE_PATH_RE.test(candidate.replace(/\\/g, "/")) ||
                isBlockDevice(candidate),
            );
            if (blockDevice) {
              behaviorSet.delete("dd-write");
              behaviorSet.add("dd-block-device");
            } else {
              behaviorSet.add("dd-write");
            }
          }
        }
      }
    }
    }
  }

  if (isSensitiveWorkingDirectory(cwd, sessionCwd)) {
    behaviorSet.add("sensitive-working-directory");
  }

  const behaviors = [...behaviorSet];
  const labels = behaviors.map(labelForBehavior);
  const hardBlocked = behaviors.some((behavior) =>
    behavior in HARD_BLOCK_BEHAVIORS || behavior === "self-privilege-write"
  );
  const denyTier =
    !hardBlocked && behaviors.some((behavior) => behavior in DENY_TIER_BEHAVIORS);
  const requiresConfirmation =
    (analysis.requiresConfirmation ?? false) ||
    selfPrivilegeUnresolved ||
    heredocUnterminated || // Q2: unprovable heredoc body boundary
    (!hasUI && behaviorSet.has("shutdown-reboot"));

  return { behaviors, labels, hardBlocked, denyTier, requiresConfirmation };
}
