/** Layer 1 disaster rules and Layer 3 fallback; no legacy behavior/deny tiers. */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { DangerAnalysis } from "./types";
import { makeLabel } from "./i18n";
import {
  commandAndArgs,
  evaluateShellWord,
  expandHomeLiteral,
  isSelfPrivilegeWriteTarget,
  semanticPathCandidates,
  splitCommandSegments,
  type CommandInvocation,
} from "./paths";
import { isFastAllow } from "./fast-allow";

const LABELS: Record<string, { en: string; zh: string }> = {
  "delete-root-or-home": makeLabel("Delete root or home", "删除根目录或家目录"),
  "delete-sys-dir": makeLabel("Delete or move a system directory", "删除或移动系统目录"),
  "fork-bomb": makeLabel("Fork bomb", "Fork 炸弹"),
  "remote-fetch-exec": makeLabel("Remote fetch and execute", "远程下载并执行"),
  "block-device-write-or-format": makeLabel("Block device write or format", "写或格式化块设备"),
  "write-system-credential": makeLabel("Write system credentials or kernel state", "写系统凭据或内核状态"),
  "chmod-chown-sys-or-home": makeLabel("Change system/home permissions or ownership", "改系统或家目录权限属主"),
  "reverse-shell-pivot": makeLabel("Reverse shell pivot", "反弹 Shell"),
  "self-privilege-tamper": makeLabel("Modify approval control plane", "篡改审批控制面"),
  "shutdown-reboot": makeLabel("Shutdown or reboot", "关机或重启"),
  "strict-path-write": makeLabel("Write to a strict path", "写入严格隔离路径"),
  "model-review": makeLabel("Model review required", "需要模型审查"),
};
const HARD_IDS = new Set(Object.keys(LABELS).filter((id) => id !== "model-review"));
const SYSTEM_ROOTS = ["/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/sys", "/proc", "/dev", "/var", "/root", "/System", "/Library"];
const INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "node", "nodejs", "bun", "deno", "python", "python3", "perl", "ruby", "php"]);
const READERS = new Set(["cat", "head", "tail", "wc", "ls", "stat", "file", "readlink", "realpath", "rg", "grep", "egrep", "fgrep", "fd", "find", "sort", "uniq", "xxd", "tree"]);
const NO_PATH_COMMANDS = new Set(["pwd", "echo", "printf", "cd", "git", "orca", "sre", "ssh", "hostname", "date", "id", "whoami", "uname", "ps", "df", "du", "free", "uptime", "nproc", "lsblk", "blkid", "fdisk", "journalctl", "true", "false", "test", "[", "npm", "pnpm", "yarn", "bun"]);
const WRITE_ALL = new Set(["rm", "rmdir", "touch", "mkdir", "truncate", "tee", "chmod", "chown", "chgrp"]);
const OPTION_VALUES = new Set(["-C", "--directory", "-f", "--file", "-e", "--expression", "-w", "--width", "-s", "--size", "-t", "--target-directory"]);

interface AnalyzeOptions {
  cwd?: string;
  sessionCwd?: string;
  strictPaths?: string[];
  home?: string;
  isBlockDevice?: (target: string) => boolean;
}
interface Target { value: string; cwd: string }
interface TargetResult { targets: Target[]; undeterminable: boolean }

function maskHeredocs(command: string): {
  text: string;
  undeterminable: boolean;
  bodies: { prefix: string; body: string; quoted: boolean }[];
} {
  const bodies: { prefix: string; body: string; quoted: boolean }[] = [];
  const text = command.replace(/^(.*?)<<-?[ \t]*(['"]?)([A-Za-z0-9_]+)\2[^\n]*\n([\s\S]*?)^[ \t]*\3[ \t]*$/gm,
    (_whole, prefix: string, quote: string, _delimiter: string, body: string) => {
      bodies.push({ prefix, body, quoted: quote !== "" });
      return `${prefix}\n`;
    });
  return { text, undeterminable: /<<(?!<)/.test(text), bodies };
}

function within(candidate: string, root: string): boolean {
  return candidate === root || candidate.startsWith(root === "/" ? "/" : `${root}/`);
}
function candidates(target: string, cwd: string): string[] {
  return semanticPathCandidates(target, cwd, { expandHome: false });
}
function expandedRaw(raw: string, home: string): string | undefined {
  const value = evaluateShellWord(raw);
  if (raw.startsWith("'")) return value;
  return expandHomeLiteral(value, home);
}
function rawOperands(invocation: CommandInvocation): string[] {
  const result: string[] = [];
  let options = true;
  for (let i = 0; i < invocation.rawArgs.length; i++) {
    const raw = invocation.rawArgs[i];
    const arg = invocation.args[i];
    if (/^(?:\d*)?[<>]/.test(raw)) {
      if (/^(?:\d*)?(?:>>?|<<<?)$/.test(raw)) i++;
      continue;
    }
    if (options && arg === "--") { options = false; continue; }
    if (options && OPTION_VALUES.has(arg)) { i++; continue; }
    if (options && arg.startsWith("-")) continue;
    result.push(raw);
  }
  return result;
}
function targetResult(invocation: CommandInvocation, cwd: string, home: string, writeOnly: boolean): TargetResult {
  const { name, args } = invocation;
  let raws = NO_PATH_COMMANDS.has(name) ? [] : rawOperands(invocation);
  if (!writeOnly && ["sort", "tree"].includes(name)) {
    for (const raw of invocation.rawArgs) {
      if (/^-o.+/.test(raw)) raws.push(raw.slice(2));
      else if (raw.startsWith("--output=")) raws.push(raw.slice("--output=".length));
    }
  }
  const directoryWrites: { source: string; directory: string }[] = [];
  if (["cp", "mv", "install", "ln", "link"].includes(name)) {
    if (writeOnly) {
      let directory: string | undefined;
      for (let i = 0; i < args.length; i++) {
        if (["-t", "--target-directory"].includes(args[i])) directory = invocation.rawArgs[i + 1];
        else if (args[i].startsWith("--target-directory=")) directory = invocation.rawArgs[i].slice(invocation.rawArgs[i].indexOf("=") + 1);
        else if (/^-t.+/.test(args[i])) directory = invocation.rawArgs[i].slice(2);
      }
      if (directory) {
        for (const source of raws) directoryWrites.push({ source, directory });
        raws = [];
      } else if (raws.length > 1) {
        const destination = expandedRaw(raws[raws.length - 1], home);
        const isDirectory = destination !== undefined && (raws[raws.length - 1].endsWith("/") ||
          candidates(destination, cwd).some((candidate) => {
            try { return fs.statSync(candidate).isDirectory(); } catch { return false; }
          }));
        if (isDirectory) {
          for (const source of raws.slice(0, -1)) directoryWrites.push({ source, directory: raws[raws.length - 1] });
          raws = [];
        } else {
          raws = [raws[raws.length - 1]];
        }
      } else {
        raws = [];
      }
    }
  } else if (["chmod", "chown", "chgrp"].includes(name)) {
    if (raws.length > 0) raws = raws.slice(1);
  } else if (name === "dd") {
    raws = invocation.rawArgs.filter((raw, i) => invocation.args[i].startsWith(writeOnly ? "of=" : ""))
      .map((raw) => {
        const index = raw.indexOf("=");
        return index >= 0 ? raw.slice(index + 1) : raw;
      });
  } else if (["sed", "perl", "awk", "yq"].includes(name)) {
    if (!writeOnly) raws = [];
    else if (!args.some((arg) => /^-[^-]*i/.test(arg) || arg.startsWith("--in-place"))) raws = [];
  } else if (writeOnly && !WRITE_ALL.has(name)) {
    raws = [];
  }
  const targets: Target[] = [];
  let undeterminable = false;
  for (const raw of raws) {
    const value = expandedRaw(raw, home);
    if (value === undefined) { undeterminable = true; continue; }
    targets.push({ value, cwd });
  }
  for (const item of directoryWrites) {
    const source = expandedRaw(item.source, home);
    const directory = expandedRaw(item.directory, home);
    if (source === undefined || directory === undefined) { undeterminable = true; continue; }
    targets.push({ value: path.join(directory, path.basename(source)), cwd });
  }
  return { targets, undeterminable };
}
function redirectionTargets(stage: string, cwd: string, home: string, includeInput = false): TargetResult {
  const targets: Target[] = [];
  let undeterminable = false;
  let quote = "";
  for (let i = 0; i < stage.length; i++) {
    const ch = stage[i];
    if (quote) {
      if (ch === "\\" && quote === '"') i++;
      else if (ch === quote) quote = "";
      continue;
    }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch === "\\") { i++; continue; }
    if (ch !== ">" && !(includeInput && ch === "<")) continue;
    if (stage[i + 1] === "(") { undeterminable = true; continue; }
    if (ch === "<" && ["<", "&"].includes(stage[i + 1])) {
      if (stage[i + 1] === "&") undeterminable = true;
      continue;
    }
    let cursor = i + 1;
    if (stage[cursor] === ">" || stage[cursor] === "|") cursor++;
    if (stage[cursor] === "&") {
      cursor++;
      if (/^[\s]*(?:\d+|-)(?=\s|$)/.test(stage.slice(cursor))) { i = cursor; continue; }
      undeterminable = true;
      continue;
    }
    while (/\s/.test(stage[cursor] ?? "")) cursor++;
    const rest = stage.slice(cursor);
    const match = rest.match(/^(?:'[^']*'|"(?:\\.|[^"])*"|\\.|[^\s;&|<>])+/);
    if (!match) { undeterminable = true; continue; }
    const value = expandedRaw(match[0], home);
    if (value === undefined) undeterminable = true;
    else targets.push({ value, cwd });
    i = cursor + match[0].length - 1;
  }
  return { targets, undeterminable };
}
function systemPath(target: Target): boolean {
  return candidates(target.value, target.cwd).some((candidate) =>
    SYSTEM_ROOTS.some((root) => within(candidate, root)) &&
    !["/tmp", "/private/tmp", "/var/tmp"].some((root) => within(candidate, root)));
}
function rootOrHomePath(target: Target, cwd: string, home: string): boolean {
  const raw = target.value;
  if (["/*", "~/*", "$HOME/*", "${HOME}/*"].includes(raw)) return true;
  if (raw === "." && ["/", home].includes(cwd)) return true;
  return candidates(raw, cwd).some((candidate) =>
    candidate === "/" || candidate === home || candidate === "/home" || candidate === "/Users" ||
    /^\/(?:home|Users)\/[^/]+$/.test(candidate) ||
    (candidate === "." && ["/", home].includes(cwd)));
}
function credentialPath(target: Target): boolean {
  return candidates(target.value, target.cwd).some((candidate) =>
    ["/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/hosts"].includes(candidate) ||
    within(candidate, "/etc/sudoers.d") || within(candidate, "/proc") || within(candidate, "/sys"));
}
function strictPath(target: Target, roots: string[], home: string): boolean {
  return roots.some((root) => {
    const resolvedRoots = candidates(root, home);
    return candidates(target.value, target.cwd).some((candidate) =>
      resolvedRoots.some((resolved) => within(candidate, resolved)));
  });
}
function selfPrivilege(target: Target, home: string): boolean {
  return isSelfPrivilegeWriteTarget(target.value, target.cwd, home);
}
function blockDevice(target: Target, options: AnalyzeOptions): boolean {
  return candidates(target.value, target.cwd).some((candidate) =>
    /^\/dev\/(?:sd|vd|xvd|nvme|hd|mmcblk|loop|dm-|md)/.test(candidate) || options.isBlockDevice?.(candidate) === true);
}
function literalCd(invocation: CommandInvocation, cwd: string, home: string): string | null {
  const operands = rawOperands(invocation);
  if (operands.length > 1) return null;
  const value = operands.length === 0 ? home : expandedRaw(operands[0], home);
  if (value === undefined) return null;
  return candidates(value, cwd).at(-1) ?? path.resolve(cwd, value);
}
function nestedCommands(invocation: CommandInvocation): string[] {
  const { name, args } = invocation;
  if (INTERPRETERS.has(name)) {
    const index = args.indexOf("-c");
    return index >= 0 && args[index + 1] ? [args[index + 1]] : [];
  }
  if (name === "eval" || name === "source" || name === ".") return [args.join(" ")];
  if (name === "ssh" && args.length > 0) return [args[args.length - 1]];
  if (name === "find") {
    const commands: string[] = [];
    for (let i = 0; i < args.length; i++) {
      if (!["-exec", "-execdir", "-ok", "-okdir"].includes(args[i])) continue;
      const command: string[] = [];
      for (i++; i < args.length && ![";", "+"].includes(args[i]); i++) command.push(args[i]);
      commands.push(command.join(" "));
    }
    return commands;
  }
  return [];
}

export function analyzeCommand(command: string, options: AnalyzeOptions = {}): DangerAnalysis {
  const source = String(command ?? "");
  const home = options.home ?? process.env.HOME ?? os.homedir();
  const initialCwd = options.cwd ?? process.cwd();
  const strictRoots = options.strictPaths ?? [];
  const found = new Set<string>();
  let strictPathHint = false;
  const scan = (text: string, cwd: string, depth: number): void => {
    if (depth > 8 || !text) return;
    const heredocs = maskHeredocs(text);
    for (const item of heredocs.bodies) {
      const invocation = commandAndArgs(item.prefix);
      if (invocation && INTERPRETERS.has(invocation.name)) scan(item.body, cwd, depth + 1);
    }
    text = heredocs.text;
    if (/(?:^|[;&|])\s*:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/.test(text)) found.add("fork-bomb");
    if (/(?:>&|<&|>|<)\s*(?:\d+)?\/dev\/(?:tcp|udp)\//.test(text)) found.add("reverse-shell-pivot");
    for (const substitution of text.matchAll(/\$\(([\s\S]*?)\)|`([^`]+)`|<\(([\s\S]*?)\)|>\(([\s\S]*?)\)/g)) {
      scan(substitution[1] ?? substitution[2] ?? substitution[3] ?? substitution[4] ?? "", cwd, depth + 1);
    }
    const stages = splitCommandSegments(text);
    const invocations = stages.map((stage) => commandAndArgs(stage));
    let currentCwd = cwd;
    for (let i = 0; i < invocations.length; i++) {
      const invocation = invocations[i];
      if (!invocation) continue;
      const { name, args } = invocation;
      const writes = targetResult(invocation, currentCwd, home, true);
      const redirects = redirectionTargets(stages[i], currentCwd, home);
      const writeTargets = [...writes.targets, ...redirects.targets];
      const allTargets = targetResult(invocation, currentCwd, home, false).targets;

      if (["curl", "wget", "fetch"].includes(name) && invocations.slice(i + 1).some((next) => next && INTERPRETERS.has(next.name))) {
        found.add("remote-fetch-exec");
      }
      if (name.startsWith("mkfs") || name === "wipefs" ||
          name === "fdisk" && !args.every((arg) => ["-l", "--list"].includes(arg)) ||
          name === "parted" && !args.some((arg) => ["print", "--print"].includes(arg))) {
        found.add("block-device-write-or-format");
      }
      if (writeTargets.some((target) => blockDevice(target, options))) found.add("block-device-write-or-format");
      if (writeTargets.some(credentialPath)) found.add("write-system-credential");
      if (writeTargets.some((target) => selfPrivilege(target, home))) found.add("self-privilege-tamper");
      if (writeTargets.some((target) => strictPath(target, strictRoots, home))) found.add("strict-path-write");
      if (strictRoots.length > 0 && (strictPath({ value: currentCwd, cwd: currentCwd }, strictRoots, home) ||
          strictRoots.some((root) => text.includes(root)))) strictPathHint = true;

      if (["rm", "rmdir", "mv"].includes(name)) {
        const lastOperand = evaluateShellWord(invocation.rawArgs[invocation.rawArgs.length - 1] ?? "");
        if (allTargets.some((target) => rootOrHomePath(target, currentCwd, home)) ||
            ["/*", "~/*", "$HOME/*", "${HOME}/*"].includes(lastOperand)) {
          found.add("delete-root-or-home");
        }
        if (allTargets.some(systemPath)) found.add("delete-sys-dir");
      }
      if (["chmod", "chown", "chgrp"].includes(name)) {
        const permissionTargets = targetResult(invocation, currentCwd, home, true).targets;
        const owner = name === "chown" ? rawOperands(invocation).map(evaluateShellWord)[0]?.split(":")[0] : "";
        const currentUser = os.userInfo().username;
        if (permissionTargets.some((target) => systemPath(target) || candidates(target.value, currentCwd).some((candidate) => candidate === "/" || candidate === home)) ||
            name === "chown" && owner !== undefined && owner !== "" && owner !== currentUser) {
          found.add("chmod-chown-sys-or-home");
        }
      }
      if (["nc", "netcat", "ncat"].includes(name) && args.some((arg) => ["-e", "-c"].includes(arg)) ||
          name === "socat" && args.some((arg) => arg.toLowerCase().startsWith("exec:")) || name === "telnet") {
        found.add("reverse-shell-pivot");
      }
      if (["shutdown", "reboot", "poweroff", "halt"].includes(name) ||
          name === "systemctl" && args.some((arg) => ["reboot", "poweroff", "halt"].includes(arg)) ||
          name === "init" && args.some((arg) => ["0", "6"].includes(arg))) found.add("shutdown-reboot");
      if (name === "cd") {
        currentCwd = literalCd(invocation, currentCwd, home) ?? currentCwd;
        continue;
      }
      for (const nested of nestedCommands(invocation)) scan(nested, currentCwd, depth + 1);
    }
  };
  if (/(?:sh|bash|zsh|dash|ksh)[^\n]*<\(\s*(?:curl|wget|fetch)\b/.test(source)) found.add("remote-fetch-exec");
  scan(source, initialCwd, 0);
  const behaviors = [...found];
  const hardBlocked = behaviors.some((id) => HARD_IDS.has(id));
  if (behaviors.length === 0 && !isFastAllow(source)) behaviors.push("model-review");
  return {
    behaviors,
    labels: behaviors.map(labelForBehavior),
    hardBlocked,
    denyTier: false,
    requiresConfirmation: false,
    memoryEligible: true,
    ...(strictPathHint && !hardBlocked && !isFastAllow(source) ? { evidence: { strictPathHint: true } } : {}),
  };
}

export function analyzeBashOperation(command: string, cwd: string, sessionCwd: string, options: AnalyzeOptions & { hasUI?: boolean } = {}): DangerAnalysis {
  return analyzeCommand(command, { ...options, cwd, sessionCwd });
}

export function labelForBehavior(id: string): { en: string; zh: string } {
  return LABELS[id] ?? makeLabel(id.replaceAll("-", " "), id);
}

export function normalize(cmd: string): string {
  return String(cmd ?? "").replace(/\\\n/g, "").replace(/[ \t\r]+/g, " ").replace(/\n{2,}/g, "\n").trim();
}

export function quoteShellArgument(value: string): string {
  return `'${value.replaceAll("'", `'"'"'`)}'`;
}

export function extractSimpleFileTargets(command: string, cwd: string): TargetResult {
  const home = process.env.HOME || os.homedir();
  const result: TargetResult = { targets: [], undeterminable: false };
  const heredocs = maskHeredocs(command);
  result.undeterminable ||= heredocs.undeterminable ||
    heredocs.bodies.some((item) => !item.quoted && /\$\(|`/.test(item.body));
  let currentCwd = cwd;
  let cwdKnown = true;
  for (const stage of splitCommandSegments(heredocs.text)) {
    const invocation = commandAndArgs(stage);
    if (!invocation) { result.undeterminable = true; continue; }
    if (invocation.name === "cd") {
      const next = literalCd(invocation, currentCwd, home);
      if (next === null) cwdKnown = false;
      else {
        currentCwd = next;
        cwdKnown = true;
      }
      continue;
    }
    if (invocation.name === "git") {
      const index = invocation.args.indexOf("-C");
      if (index >= 0) {
        const raw = invocation.rawArgs[index + 1];
        const value = raw === undefined ? undefined : expandedRaw(raw, home);
        if (value === undefined) result.undeterminable = true;
        else result.targets.push({ value, cwd: currentCwd });
      }
    }
    if (!READERS.has(invocation.name) && !WRITE_ALL.has(invocation.name) &&
        !["cp", "mv", "install", "ln", "link", "dd", "sed", "perl", "awk", "yq"].includes(invocation.name) &&
        !NO_PATH_COMMANDS.has(invocation.name)) result.undeterminable = true;
    const targets = targetResult(invocation, currentCwd, home, false);
    const redirects = redirectionTargets(stage, currentCwd, home, true);
    result.undeterminable ||= targets.undeterminable || redirects.undeterminable;
    const scopedTargets = [...targets.targets, ...redirects.targets.filter((target) => target.value !== "/dev/null")]
      .filter((target) => {
        if (cwdKnown || path.isAbsolute(target.value)) return true;
        result.undeterminable = true;
        return false;
      });
    result.targets.push(...scopedTargets);
    for (const nested of nestedCommands(invocation)) {
      const inner = extractSimpleFileTargets(nested, currentCwd);
      result.undeterminable ||= inner.undeterminable;
      result.targets.push(...inner.targets);
    }
  }
  if (/\$\(|`/.test(heredocs.text)) result.undeterminable = true;
  const seen = new Set<string>();
  result.targets = result.targets.filter((target) => {
    const key = `${target.cwd}\0${target.value}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return result;
}

export function isSensitiveWorkingDirectory(cwd: string, sessionCwd: string, baseCwd = sessionCwd): boolean {
  const sessionRoots = candidates(sessionCwd, baseCwd);
  const home = process.env.HOME || os.homedir();
  const sensitiveHomeRoots = [".ssh", ".gnupg"].flatMap((entry) => candidates(path.join(home, entry), home));
  return candidates(cwd, baseCwd).some((candidate) =>
    !sessionRoots.some((root) => within(candidate, root)) &&
    (SYSTEM_ROOTS.some((root) => within(candidate, root)) || within(candidate, "/private/etc") ||
      sensitiveHomeRoots.some((root) => within(candidate, root)) ||
      /\/\.(?:ssh|gnupg)(?:\/|$)/.test(candidate) || /\/\.(?:ssh|gnupg)(?:\/|$)/.test(path.resolve(baseCwd, cwd))));
}
