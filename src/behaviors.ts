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
  isWithinDirectory as within,
  resolveStrictPathRoots,
  semanticPathCandidates,
  splitCommandSegments,
  type CommandInvocation,
} from "./paths";
import { isFastAllow } from "./fast-allow";
import { quoteShellArgument, splitHeredocWork } from "./file-targets";
export { extractSimpleFileTargets, quoteShellArgument, isSensitiveWorkingDirectory } from "./file-targets";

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
  "protected-file-write": makeLabel("Write to a protected file", "写入受保护文件"),
  "model-review": makeLabel("Model review required", "需要模型审查"),
};
const HARD_IDS = new Set(Object.keys(LABELS).filter((id) => !["model-review", "protected-file-write", "strict-path-write"].includes(id)));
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
  cwdKnown?: boolean;
  protectedPathMatcher?: { isProtected(filePath: string, cwd?: string): boolean };
  isBlockDevice?: (target: string) => boolean;
}
interface Target { value: string; cwd: string }
interface TargetResult { targets: Target[]; undeterminable: boolean }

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
    if (options && OPTION_VALUES.has(arg)) {
      if (arg === "-f" && ["mv", "rm", "cp", "ln"].includes(invocation.name)) continue;
      i++;
      continue;
    }
    if (options && arg.startsWith("-")) continue;
    result.push(raw);
  }
  return result;
}
function targetResult(invocation: CommandInvocation, cwd: string, home: string, writeOnly: boolean, cwdKnown = true): TargetResult {
  const { name, args } = invocation;
  let raws = NO_PATH_COMMANDS.has(name) ? [] : rawOperands(invocation);
  if (writeOnly && ["sort", "tree"].includes(name)) {
    raws = [];
    for (let i = 0; i < invocation.rawArgs.length; i++) {
      const raw = invocation.rawArgs[i];
      if (["-o", "--output"].includes(args[i])) raws.push(invocation.rawArgs[++i] ?? "");
      else if (/^-o.+/.test(raw)) raws.push(raw.slice(2));
      else if (raw.startsWith("--output=")) raws.push(raw.slice("--output=".length));
    }
  } else if (writeOnly && ["uniq", "xxd"].includes(name)) {
    raws = raws.length >= 2 ? [raws[raws.length - 1]] : [];
  } else if (writeOnly && name === "git") {
    raws = [];
    for (let i = 0; i < invocation.rawArgs.length; i++) {
      if (invocation.args[i] === "--output") raws.push(invocation.rawArgs[++i] ?? "");
      else if (invocation.args[i].startsWith("--output=")) raws.push(invocation.rawArgs[i].slice(invocation.rawArgs[i].indexOf("=") + 1));
    }
  } else if (!writeOnly && ["sort", "tree"].includes(name)) {
    for (const raw of invocation.rawArgs) {
      if (/^-o.+/.test(raw)) raws.push(raw.slice(2));
      else if (raw.startsWith("--output=")) raws.push(raw.slice("--output=".length));
    }
  }
  const directoryWrites: { source: string; directory: string }[] = [];
  const moveSources = writeOnly && name === "mv" ? [...raws] : [];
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
  } else if (writeOnly && !WRITE_ALL.has(name) && !["sort", "tree", "uniq", "xxd", "git"].includes(name)) {
    raws = [];
  }
  const targets: Target[] = [];
  raws.push(...moveSources);
  let undeterminable = false;
  for (const raw of raws) {
    const value = expandedRaw(raw, home);
    if (value === undefined || !cwdKnown && !path.isAbsolute(value)) { undeterminable = true; continue; }
    targets.push({ value, cwd });
  }
  for (const item of directoryWrites) {
    const source = expandedRaw(item.source, home);
    const directory = expandedRaw(item.directory, home);
    if (source === undefined || directory === undefined || !cwdKnown && !path.isAbsolute(directory)) { undeterminable = true; continue; }
    targets.push({ value: path.join(directory, path.basename(source)), cwd });
  }
  return { targets, undeterminable };
}
function redirectionTargets(stage: string, cwd: string, home: string, includeInput = false, cwdKnown = true): TargetResult {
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
    if (ch === "#" && (i === 0 || /[\s;&|]/.test(stage[i - 1]))) break;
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
    if (value === undefined || !cwdKnown && !path.isAbsolute(value)) undeterminable = true;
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
  return candidates(target.value, target.cwd).some((candidate) => {
    const normalized = candidate.replace(/^\/private(?=\/etc(?:\/|$))/, "");
    return ["/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/hosts"].some((root) =>
      within(normalized, root) || normalized.startsWith(`${root}.`)) ||
      within(normalized, "/proc") || within(normalized, "/sys");
  });
}
function strictPath(target: Target, roots: readonly string[]): boolean {
  return candidates(target.value, target.cwd).some((candidate) =>
    roots.some((resolved) => within(candidate, resolved)));
}
function selfPrivilege(target: Target, home: string): boolean {
  return isSelfPrivilegeWriteTarget(target.value, target.cwd, home);
}
function blockDevice(target: Target, options: AnalyzeOptions): boolean {
  return candidates(target.value, target.cwd).some((candidate) =>
    /^\/dev\/(?:sd[a-z]+\d*|vd[a-z]+\d*|xvd[a-z]+\d*|nvme\d+(?:n\d+)?(?:p\d+)?|hd[a-z]+\d*|mmcblk\d+(?:boot\d+|rpmb|p\d+)?|loop\d+(?:p\d+)?|dm-[^/]+|md\d+(?:p\d+)?|disk\d+(?:s\d+)?|mapper\/[^/]+|sg\d+|st\d+|nst\d+)$/.test(candidate) || options.isBlockDevice?.(candidate) === true);
}

/** Canonical L1 system-credential/kernel-state and raw-device write check for every tool surface. */
export function isSystemSensitiveWriteTarget(filePath: string, cwd: string): boolean {
  const target = { value: filePath, cwd };
  return credentialPath(target) || blockDevice(target, {});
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
  if (["sudo", "doas"].includes(name)) {
    const valueOptions = new Set(["-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--chdir", "-h", "--host"]);
    const command: string[] = [];
    for (let i = 0; i < args.length; i++) {
      if (valueOptions.has(args[i])) { i++; continue; }
      if (args[i].startsWith("-")) continue;
      command.push(...args.slice(i).map(quoteShellArgument));
      break;
    }
    return command.length > 0 ? [command.join(" ")] : [];
  }
  if (INTERPRETERS.has(name)) {
    const index = args.findIndex((arg) => arg === "-c" || arg === "--command" ||
      ["sh", "bash", "zsh", "dash", "ksh"].includes(name) && /^-[^-]*c/.test(arg));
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
  const strictPathConfig = options.strictPaths ?? [];
  const strictRoots = resolveStrictPathRoots(strictPathConfig, options.sessionCwd ?? initialCwd, home);
  const cwdKnown = options.cwdKnown !== false;
  const found = new Set<string>();
  let strictPathHint = false;
  const scan = (text: string, cwd: string, depth: number): void => {
    if (depth > 8 || !text) return;
    const heredocs = splitHeredocWork(text);
    for (const item of heredocs.bodies) {
      const interpreter = splitCommandSegments(item.prefix).some((part) => {
        const invocation = commandAndArgs(part);
        return invocation !== undefined && INTERPRETERS.has(invocation.name);
      });
      if (interpreter) scan(item.body, cwd, depth + 1);
    }
    for (const item of heredocs.items) {
      for (const expansion of item.expansions) {
        for (const body of expansion.bodies) scan(body, cwd, depth + 1);
      }
    }
    text = heredocs.items.map((item) => item.text).join("\n");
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
      const writes = targetResult(invocation, currentCwd, home, true, cwdKnown);
      const redirects = redirectionTargets(stages[i], currentCwd, home, false, cwdKnown);
      const writeTargets = [...writes.targets, ...redirects.targets];
      const allTargets = targetResult(invocation, currentCwd, home, false, cwdKnown).targets;

      if (["curl", "wget", "fetch"].includes(name) && invocations.slice(i + 1).some((next) => next && INTERPRETERS.has(next.name))) {
        found.add("remote-fetch-exec");
      }
      const fdiskList = name === "fdisk" && args.some((arg) => ["-l", "--list"].includes(arg));
      if (name.startsWith("mkfs") || name === "wipefs" ||
          name === "fdisk" && !fdiskList ||
          name === "parted" && !args.some((arg) => ["print", "--print"].includes(arg))) {
        found.add("block-device-write-or-format");
      }
      if (writeTargets.some((target) => blockDevice(target, options))) found.add("block-device-write-or-format");
      if (writeTargets.some(credentialPath)) found.add("write-system-credential");
      if (writeTargets.some((target) => selfPrivilege(target, home))) found.add("self-privilege-tamper");
      if (writeTargets.some((target) => strictPath(target, strictRoots))) found.add("strict-path-write");
      if (writeTargets.some((target) => options.protectedPathMatcher?.isProtected(target.value, target.cwd))) found.add("protected-file-write");
      if (strictPathConfig.length > 0 && (!cwdKnown || strictPath({ value: currentCwd, cwd: currentCwd }, strictRoots) ||
          strictPathConfig.some((root) => text.includes(root)))) strictPathHint = true;

      if (["rm", "rmdir", "mv"].includes(name)) {
        const lastOperand = evaluateShellWord(invocation.rawArgs[invocation.rawArgs.length - 1] ?? "");
        if (allTargets.some((target) => rootOrHomePath(target, currentCwd, home)) ||
            ["/*", "~/*", "$HOME/*", "${HOME}/*"].includes(lastOperand)) {
          found.add("delete-root-or-home");
        }
        if (allTargets.some(systemPath)) found.add("delete-sys-dir");
      }
      if (["chmod", "chown", "chgrp"].includes(name)) {
        const permissionTargets = targetResult(invocation, currentCwd, home, true, cwdKnown).targets;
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
    requiresConfirmation: found.has("protected-file-write") || found.has("strict-path-write"),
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

