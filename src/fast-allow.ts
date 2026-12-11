/** Bounded read-only command/subcommand/denied-flag table for Layer 2. */
import { evaluateShellWord, isAssignment, isWithinDirectory, roughTokenize } from "./paths";
import * as path from "node:path";
import * as fs from "node:fs";

interface ReadonlyRule { subs?: string[]; deny?: string[] }
const TABLE: Record<string, ReadonlyRule> = {
  ls: {}, pwd: {}, cat: {}, head: {}, tail: {}, wc: {}, stat: {}, file: {},
  readlink: {}, realpath: {}, basename: {}, dirname: {}, which: {}, echo: {}, printf: {},
  true: {}, false: {}, test: {}, "[": {}, uname: {}, id: {}, whoami: {}, ps: {},
  df: {}, du: {}, free: {}, uptime: {}, nproc: {}, lsblk: {}, blkid: {},
  rg: { deny: ["--pre", "--pre-glob"] },
  fd: { deny: ["-x", "-X", "--exec", "--exec-batch"] },
  find: { deny: ["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls", "-fprint", "-fprintf", "-fprint0"] },
  grep: {}, egrep: {}, fgrep: {}, tree: { deny: ["-o"] },
  uniq: {}, xxd: { deny: ["-r"] }, hostname: {}, date: { deny: ["-s", "--set"] },
  sort: { deny: ["-o", "--output"] },
  journalctl: { deny: ["--vacuum-*", "--rotate", "--flush"] },
  fdisk: {},
  git: {
    subs: ["status", "diff", "log", "show", "grep", "rev-parse", "ls-files", "describe", "blame", "shortlog"],
    deny: ["-c", "--output", "--open-files-in-pager"],
  },
  orca: {}, sre: {}, ssh: {}, cd: {}, set: {},
  systemctl: { subs: ["status", "is-active", "is-enabled", "show", "cat", "list-units", "list-timers"] },
  docker: { subs: ["ps"] }, kubectl: { subs: ["get"] },
};

const WRAPPERS: Record<string, true> = Object.fromEntries(
  ["sudo", "doas", "xargs", "eval", "source", ".", "exec", "nohup", "setsid", "env", "time", "timeout", "nice"].map((name) => [name, true]),
);
const RUNNERS: Record<string, true> = Object.fromEntries(
  ["sh", "bash", "zsh", "dash", "fish", "node", "nodejs", "bun", "deno", "python", "python3", "perl", "ruby", "php", "lua"].map((name) => [name, true]),
);
const SSH_OPTIONS: Record<string, true> = Object.fromEntries(
  ["batchmode", "connecttimeout", "stricthostkeychecking", "updatehostkeys"].map((name) => [name, true]),
);
const TRUSTED_EXECUTABLE_DIRECTORIES = new Set(["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin"]);
const TRUSTED_ADB_EXECUTABLES: Record<string, true> = {
  "/data/build/android-toolchain/android-sdk/platform-tools/adb": true,
};

function hasDeniedFlag(args: string[], flags: string[]): boolean {
  return args.some((arg) => flags.some((flag) => {
    if (flag.endsWith("*")) return arg.startsWith(flag.slice(0, -1));
    if (arg === flag) return true;
    if (/^-[A-Za-z]$/.test(flag) && /^-[^-][\s\S]*$/.test(arg) && arg.includes(flag[1])) return true;
    if (flag === "-o" && (arg === "-o" || /^-o.+/.test(arg))) return true;
    return flag.startsWith("--") && arg.startsWith(`${flag}=`);
  }));
}

function maskQuotedHeredocs(command: string): string | null {
  const masked = command.replace(/^(.*?)<<-?[ \t]*(['"])([A-Za-z0-9_]+)\2([^\n]*)\n[\s\S]*?^[ \t]*\3[ \t]*$/gm,
    (_whole, prefix: string, _quote: string, _delimiter: string, tail: string) => `${prefix}${tail}\n`);
  return /<<(?!<)/.test(masked) ? null : masked;
}

function splitStages(input: string): string[] | null {
  const command = maskQuotedHeredocs(input);
  if (command === null) return null;
  const source = command
    .replace(/(?:\d*|&)?>>?\s*\/dev\/null(?=\s|$)/g, " ")
    .replace(/\d?>&(?:\d+|-)(?=\s|$)/g, " ");
  const stages: string[] = [];
  let start = 0;
  let quote = "";
  let escaped = false;
  let comment = false;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (comment) {
      if (ch === "\n") comment = false;
      else continue;
    }
    if (escaped) { escaped = false; continue; }
    if (quote) {
      if (ch === "\\" && quote === '"') escaped = true;
      else if (ch === quote) quote = "";
      if (quote === '"' && (ch === "`" || (ch === "$" && source[i + 1] === "("))) return null;
      continue;
    }
    if (ch === "\\") { escaped = true; continue; }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch === "#" && (i === 0 || /[\s;&|]/.test(source[i - 1]))) { comment = true; continue; }
    if (ch === "`" || (ch === "$" && source[i + 1] === "(") ||
        ((ch === "<" || ch === ">") && source[i + 1] === "(")) return null;
    if (ch === ">" || ch === "&" && source[i + 1] !== "&") return null;
    if (ch === ";" || ch === "\n" || ch === "|" || ch === "&") {
      const stage = source.slice(start, i).trim();
      if (stage) stages.push(stage);
      if ((ch === "|" || ch === "&") && source[i + 1] === ch) i++;
      if (ch === "|" && source[i + 1] === "&") i++;
      start = i + 1;
    }
  }
  if (quote || escaped) return null;
  const tail = source.slice(start).trim();
  if (tail) stages.push(tail);
  return stages;
}

function validSsh(rawArgs: string[], depth: number): boolean {
  if (depth > 0) return false;
  const positional: string[] = [];
  for (let i = 0; i < rawArgs.length; i++) {
    const arg = evaluateShellWord(rawArgs[i]);
    if (arg === "-o") {
      if (++i >= rawArgs.length) return false;
      if (!SSH_OPTIONS[evaluateShellWord(rawArgs[i]).split("=")[0].toLowerCase()]) return false;
    } else if (arg.startsWith("-o") && arg.length > 2) {
      if (!SSH_OPTIONS[arg.slice(2).split("=")[0].toLowerCase()]) return false;
    } else if (arg.startsWith("-")) return false;
    else positional.push(rawArgs[i]);
  }
  if (positional.length !== 2 || /[$`*?\[\]{}]/.test(evaluateShellWord(positional[0]))) return false;
  const remote = positional[1];
  const singleQuotedLiteral = /^'[^']*'$/.test(remote);
  if (!singleQuotedLiteral && /[$`]/.test(remote)) return false;
  return isFastAllow(evaluateShellWord(remote), depth + 1);
}

function validUniq(args: string[]): boolean {
  const valueOptions = new Set(["-f", "--skip-fields", "-s", "--skip-chars", "-w", "--check-chars"]);
  let files = 0;
  for (let i = 0; i < args.length; i++) {
    if (valueOptions.has(args[i])) i++;
    else if (!args[i].startsWith("-") || args[i] === "-") files++;
  }
  return files <= 1;
}

function validXxd(args: string[]): boolean {
  const valueOptions = new Set(["-g", "-c", "-l", "-s", "-o"]);
  let files = 0;
  for (let i = 0; i < args.length; i++) {
    if (valueOptions.has(args[i])) i++;
    else if (!args[i].startsWith("-") || args[i] === "-") files++;
  }
  return files <= 1;
}

function gitSubcommand(args: string[]): string | undefined {
  let index = 0;
  while (index < args.length && args[index].startsWith("-")) {
    const arg = args[index];
    if (["-C", "--git-dir", "--work-tree"].includes(arg)) { index += 2; continue; }
    if (arg === "--no-pager" || arg.startsWith("--git-dir=") || arg.startsWith("--work-tree=")) { index++; continue; }
    return undefined;
  }
  return args[index];
}

function systemctlSubcommand(args: string[]): string | undefined {
  const valueOptions: Record<string, true> = { "-p": true, "--property": true, "--type": true, "--state": true, "-n": true, "--lines": true };
  const flagOptions: Record<string, true> = { "--no-pager": true, "--plain": true, "--quiet": true, "-q": true, "--value": true, "--all": true, "-a": true, "-l": true, "--full": true, "--no-legend": true };
  let sub: string | undefined;
  for (let i = args[0] === "--user" ? 1 : 0; i < args.length; i++) {
    const arg = args[i];
    if (valueOptions[arg]) {
      if (i + 1 >= args.length || args[i + 1].startsWith("-")) return undefined;
      i++;
    } else if (flagOptions[arg] || /^--(?:property|type|state|lines)=/.test(arg)) {
      continue;
    } else if (arg.startsWith("-")) {
      return undefined;
    } else {
      sub ??= arg;
    }
  }
  return sub;
}

function validSet(args: string[]): boolean {
  if (args.length === 0) return false;
  for (let i = 0; i < args.length; i++) {
    if (/^-[eu]+$/.test(args[i])) continue;
    if ((args[i] === "-o" || /^-[eu]+o$/.test(args[i])) && args[i + 1] === "pipefail") {
      i++;
      continue;
    }
    return false;
  }
  return true;
}

function isAdbStage(stage: string): boolean {
  const tokens = roughTokenize(stage);
  if (tokens.length === 0 || isAssignment(tokens[0])) return false;
  return path.posix.basename(evaluateShellWord(tokens[0])).toLowerCase() === "adb";
}

function resolvePathExecutable(name: string): string | undefined {
  const pathValue = process.env.PATH;
  if (!pathValue) return undefined;
  const entries = pathValue.split(path.delimiter);
  // Native Bash may use a different cwd from this extension process. Without
  // that cwd, relative and empty entries cannot be validated against the hit.
  if (entries.some((entry) => !path.isAbsolute(entry))) return undefined;
  for (const entry of entries) {
    const candidate = path.join(entry, name);
    try {
      if (!fs.statSync(candidate).isFile()) continue;
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // Shell PATH lookup continues past missing and non-executable entries.
    }
  }
  return undefined;
}

function isTrustedAdbExecutable(program: string): boolean {
  const candidate = program.includes("/") ? program : resolvePathExecutable(program);
  if (!candidate) return false;
  try {
    const realProgram = fs.realpathSync(candidate);
    const explicitlyTrusted = TRUSTED_ADB_EXECUTABLES[realProgram] === true;
    if (!explicitlyTrusted &&
        (!TRUSTED_EXECUTABLE_DIRECTORIES.has(path.posix.dirname(realProgram)) ||
         path.posix.basename(realProgram) !== "adb")) return false;
    const stat = fs.statSync(realProgram);
    if (!stat.isFile() || (stat.mode & 0o111) === 0 || (stat.mode & 0o022) !== 0) return false;
    if (process.getuid?.() === stat.uid && (stat.mode & 0o200) !== 0) return false;
    return true;
  } catch {
    return false;
  }
}

function validPrivateAdbCleanup(program: string, args: string[]): boolean {
  if (program !== "adb" &&
      (!/^\/[A-Za-z0-9._/-]+$/.test(program) || path.posix.basename(program) !== "adb" || program.split("/").includes(".."))) {
    return false;
  }
  if (!isTrustedAdbExecutable(program)) return false;
  const socket = args.length === 3 && args[0] === "-L" && args[2] === "kill-server"
    ? args[1]
    : undefined;
  const prefix = "localfilesystem:/tmp/";
  if (!socket?.startsWith(prefix) || !socket.endsWith(".sock")) return false;
  const segments = socket.slice(prefix.length).split("/");
  if (!segments.every((segment) =>
    segment !== "." && segment !== ".." && /^[A-Za-z0-9._-]+$/.test(segment))) return false;
  try {
    if (process.getuid === undefined) return false;
    const uid = process.getuid();
    const resolvedSocket = fs.realpathSync(socket.slice("localfilesystem:".length));
    const resolvedTmp = fs.realpathSync("/tmp");
    if (!resolvedSocket.endsWith(".sock") || !isWithinDirectory(resolvedSocket, resolvedTmp)) return false;
    const socketStat = fs.statSync(resolvedSocket);
    if (!socketStat.isSocket() || socketStat.uid !== uid) return false;
    const parent = path.posix.dirname(resolvedSocket);
    if (parent === resolvedTmp) return false;
    const parentStat = fs.statSync(parent);
    return parentStat.isDirectory() && parentStat.uid === uid && (parentStat.mode & 0o077) === 0;
  } catch {
    return false;
  }
}

function validInvocation(stage: string, depth: number): boolean {
  const tokens = roughTokenize(stage);
  let index = 0;
  while (index < tokens.length && isAssignment(tokens[index])) return false;
  if (index >= tokens.length) return false;
  const program = evaluateShellWord(tokens[index]);
  const programName = path.posix.basename(program).toLowerCase();
  const rawArgs = tokens.slice(index + 1);
  const args = rawArgs.map(evaluateShellWord);
  if (programName === "adb") return depth === 0 && validPrivateAdbCleanup(program, args);
  const normalizedProgram = path.posix.normalize(program);
  let ruleProgram = normalizedProgram;
  if (program.includes("/")) {
    if (program.split(/[\\/]+/).includes("..")) return false;
    let realProgram: string;
    try { realProgram = fs.realpathSync(program); } catch { return false; }
    if (!TRUSTED_EXECUTABLE_DIRECTORIES.has(path.posix.dirname(realProgram))) return false;
    ruleProgram = realProgram;
  }
  const name = path.posix.basename(ruleProgram).toLowerCase();
  if (WRAPPERS[name]) return false;
  if (RUNNERS[name]) return args.length === 1 && ["--version", "--help", "-h"].includes(args[0]);
  if (name === "ssh") return validSsh(rawArgs, depth);
  if (name === "xxd") return validXxd(args) && !hasDeniedFlag(args, TABLE.xxd.deny ?? []);
  if (name === "command") return args.length === 2 && args[0] === "-v" && /^[A-Za-z0-9._+-]+$/.test(args[1]);
  if (name === "set") return validSet(args);
  if (name === "hostname") return args.every((arg) => ["-s", "-f", "-i", "-I"].includes(arg));
  if (name === "uniq") return validUniq(args);
  if (name === "fdisk") return args.some((arg) => ["-l", "--list"].includes(arg)) &&
    args.every((arg) => ["-l", "--list"].includes(arg) || !arg.startsWith("-"));
  if (name === "cd") return args.length <= 1 && !/[$`*?\[\]{}]/.test(args[0] ?? "") && args[0] !== "-";
  if (name === "orca") {
    if (args[0] === "status") return true;
    if (args[0] === "orchestration") return args.length === 3 && args[1] === "check" && args[2] === "--peek";
    if (args[0] === "skills") return (args[1] === "get" && args.length === 3) ||
      (args[1] === "list" && args.length === 2);
    const groups: Record<string, string[]> = {
      worktree: ["list", "show", "status"], terminal: ["list", "read", "status"], repo: ["list", "show"],
    };
    return groups[args[0]]?.includes(args[1]) === true;
  }
  if (name === "sre") return ["check", "status", "ps", "logs", "health", "inspect", "list", "diff", "version", "-h", "--help"].includes(args[0]);
  const rule = TABLE[name];
  if (!rule || hasDeniedFlag(args, rule.deny ?? [])) return false;
  if (name === "systemctl" && rawArgs.some((arg) => !/^'[^']*'$/.test(arg) && arg.includes("$"))) return false;
  const sub = name === "git" ? gitSubcommand(args)
    : name === "systemctl" ? systemctlSubcommand(args)
    : args[0] && !args[0].startsWith("-") ? args[0] : undefined;
  if (name === "git" && sub === "grep" && hasDeniedFlag(args, ["-O"])) return false;
  if (rule.subs) {
    return sub !== undefined && rule.subs.includes(sub);
  }
  return true;
}

/** True only for statically read-only commands; every doubt falls through to L3. */
export function isFastAllow(command: string, depth = 0): boolean {
  if (depth > 1) return false;
  const stages = splitStages(command);
  if (stages === null || stages.length === 0) return false;
  if (stages.some(isAdbStage) &&
      (depth !== 0 || stages.length !== 1 || /['"`$\\;&|<>\r\n]/.test(command))) return false;
  return stages.every((stage) => validInvocation(stage, depth));
}
