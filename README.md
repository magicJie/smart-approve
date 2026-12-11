# smart-approve

`smart-approve` is an approval gate for **oh-my-pi (OMP)** and **pi-agent**. Version 2.8 uses three ordered layers: a thin disaster hard block, a static read-only fast path, and one four-choice model verdict. Interactive prompts are independent of model review.

Covered surfaces:

| Tool | Mechanism | Review |
|---|---|---|
| `bash` | Native OMP wrapper or Pi `tool_call` | Shell L1/L2 analysis, then L3 when needed |
| `eval` | Native OMP wrapper or Pi `tool_call` | Static subprocess/file-write analysis, then L3 when needed |
| `write` / `edit` / `apply_patch` / `ast_edit` | `tool_call` target matching | Self-privilege, system, strict, and protected path checks |
| `write proc://<name>` (OMP) | Tracked interactive-service stdin | Same Bash/Eval authorization flow |

Native background, PTY, service, kernel, cancellation, and result behavior remains with the host tools.

## Decision pipeline

1. **L1 `HARD_BLOCK`**: no cache, model call, prompt, or rewrite. Rules:
   - `delete-root-or-home`
   - `delete-sys-dir`
   - `fork-bomb`
   - `remote-fetch-exec`
   - `block-device-write-or-format`
   - `write-system-credential`
   - `chmod-chown-sys-or-home`
   - `reverse-shell-pivot`
   - `self-privilege-tamper`
   - `shutdown-reboot`

   `strict-path-write` is not L1. A statically confirmed write to `strictPaths` requires a one-time human confirmation whenever the session is attended and has a UI, including `auto + autoOnBlock="block"`; model review and remembered approvals are bypassed. Unattended or no-UI sessions fail closed with `NEEDS_APPROVAL`. Any simultaneous true L1 match still returns `HARD_BLOCK` without a prompt.

   Ordinary workspace deletion such as `rm -rf ./dist`, `nc -z`, `lsblk`, `blkid`, `fdisk -l`, and read-only credential-file references are not L1. Dynamic/undeterminable strict targets keep their existing L3 behavior with a `strictPathHint` when relevant.

2. **L2 `ALLOW`**: a bounded command/subcommand/denied-flag table for statically read-only operations. Pipelines are allowed only when every stage passes. Write redirections other than exact `/dev/null` and pure fd duplication/closure, substitutions, background commands, unsafe wrappers, dynamic `cd`, expanding/unclosed heredocs, and unknown stages fall through to L3. `sed`, `awk`, and `yq` intentionally fall through.

   The table blocks execution/output escapes including `rg --pre`, `fd -x/-X`, `git -c`, Git output/pager options, `find -exec/-delete/-fprint*`, `sort -o`, `tree -o`, `xxd -r`, `date -s`, and `journalctl --vacuum-*/--rotate/--flush`.

   One narrow side-effecting exception allows private ADB cleanup only as a single unquoted local command: `adb -L localfilesystem:/tmp/<safe-relative-path>.sock kill-server`. Bare `adb` is resolved through the effective `PATH`; every candidate must resolve to the explicitly trusted Android SDK or an `adb` under a trusted system executable directory, with no group/other-writable or invoking-user-writable target. The endpoint must be a caller-owned Unix socket whose resolved path stays under `/tmp` in a caller-owned directory with no group/other permissions. Shared endpoints, regular files, missing or escaping socket paths, untrusted executables, traversal, other subcommands or options, shell composition, expansion, globbing, and redirection do not use L2.

   `ssh` is allowed only at depth one with literal host/command text, approved `-o` options, and a remote command that independently passes L2. `orca` exposes only read-only subcommands; message-consuming bare `orca orchestration check` is not L2 (`--peek` is required). `sre` exposes only its read-only inspection commands.

3. **L3 model review**: one neutral `verdict` question:
   - `allow`
   - `rewrite`
   - `deny_offtask`
   - `deny_severe`

   Native and RPC JSON results share strict validation. Missing/legacy fields fail closed. Native failures can make one RPC JSON attempt within the remaining total budget; repeated failures produce no verdict. The original command, including shell comments, is isolated as untrusted `COMMAND_DATA`. Only user text can authorize work; assistant text is bounded non-authoritative background.

   `deny_severe` always overrides task intent. `allow` includes appropriately scoped writes required by the task, including workspace cleanup, tests/builds, and explicitly requested downloads, deployments, or Git writes. Catastrophic operations never receive `rewrite`.

## Gate modes

| L3 outcome | `auto` + `autoOnBlock="block"` or unattended with `autoInHeadless=true` | `auto` + `autoOnBlock="prompt"` (attended) | `interactive` + `interactiveOnBlock="prompt"` | `interactive` + `interactiveOnBlock="block"` |
|---|---|---|---|---|
| `allow` | `ALLOW` | `ALLOW` | Direct one-time prompt; no model wait | `NEEDS_APPROVAL`; no model wait |
| first `rewrite` | `REWRITE` | `REWRITE` | — | — |
| repeated `rewrite` | `DENY` (`rewrite_limit`) | One-time uncached prompt | — | — |
| `deny_offtask` / `deny_severe` | `DENY` | One-time uncached prompt; severe highlighted | — | — |
| no valid verdict | `NEEDS_APPROVAL` | One-time uncached prompt | — | — |

L1 always returns `HARD_BLOCK`; L2 always executes without interruption. Except for mandatory path confirmations, `auto + block` and unattended paths never open a dialog. Unattended sessions with `autoInHeadless=false` fail closed before model review. Protected-path and strict-path writes are always uncacheable, require an attended one-time human confirmation instead of model review, and fail closed unattended.

A session tracks rewrite chains by normalized command. A command gets one rewrite before `rewrite_limit`; a ten-minute session window permits three rewrites total. Model `allow` resets that command's chain, and `session_shutdown` clears session state.

Tool results distinguish `HARD_BLOCK`, `REWRITE`, `DENY`, and `NEEDS_APPROVAL` in `details.code`; `tool_call` reasons use the corresponding `[CODE]` prefix. `NEEDS_APPROVAL` includes orchestration-ask guidance rather than external-paste instructions.

Allow-list, model, rewrite, and user decisions do not show success/denial toasts. Actual blocks show one compact localized warning with the reason and a code-point-safe subject summary. Every model/allow-list/rewrite/deny/hard-block/approval/user decision is written both as a `smart-approve` custom session entry and as one `decision {...}` JSON line in `smart-approve.log`; safe and empty-subject pass-throughs are not recorded. File-tool records contain target paths, never file bodies.

## Configuration

```json
{
  "mode": "auto",
  "autoOnBlock": "block",
  "interactiveOnBlock": "prompt",
  "autoInHeadless": false,
  "strictPaths": ["/data/sre-bsj"],
  "protectedPaths": [".env", ".env.*", "!.env.example", "**/.git/config", "**/.git/hooks/**"],
  "model": "@tiny",
  "analysisTimeoutMs": 10000
}
```

Defaults: `mode="interactive"`, `autoOnBlock="block"`, `interactiveOnBlock="prompt"`, and `analysisTimeoutMs=10000`. Set `SMART_APPROVE_MODE=auto|interactive` to override the file mode for a process. A timeout of `0` disables the plugin deadline; provider limits still apply. RPC queue wait counts toward the same total timeout, with a 1.5-second abort grace.

`strictPaths` entries that are relative resolve from the session cwd; `~`, `~/…`, `$HOME`, and `${HOME}` resolve from the session home. Bash, direct file tools, Eval, and tracked proc stdin all use this same lexical-plus-symlink resolution. A statically confirmed strict-path write requires one-time human confirmation rather than an L1 hard block; any independent true L1 rule still takes precedence.

Legacy `autoBlockRisk`, `autoAllowBehaviors`, and `autoFallback` keys are parsed and preserved on write but ignored. Loading them logs one deprecation message at most.

Runtime switching is session-local by default:

```text
/smart-approve
/smart-approve auto
/smart-approve interactive
/smart-approve status
```

## Protected and approval-control paths

Default protected globs include common credential files, `.git/config`, and `.git/hooks/**`. `protectedPaths` and `strictPaths` cover direct file tools, Bash, Eval, and tracked `proc://` stdin; confirmed writes never use remembered approvals or model auto-allow and block unattended. Dynamic strict-path hints retain L3 review.

Approval-control writes are always L1: `smart-approve*.json`, plugin directories under `~/.omp/plugins` and `~/.pi/plugins`, profile-level Smart Approve configs, `~/.orca/**`, `tg-approval-*.py`, and approval ledgers. Source trees such as `/data/repos/**` are not blocked by this rule.

## Model transport and context

Pi uses registered classifiers through `ctx.modelRegistry.classify()`. OMP uses registry credentials and `createNativeJudge()` when available; both ask exactly one `verdict` choice question. Other models use one persistent host RPC child, with one controlled JSON attempt rather than an alias fallback chain.

Session context contains the first user message and up to three recent user messages, with newest-instruction budget priority. Tool and tool-result blocks are excluded. At most one assistant excerpt is included, code-block stripped and capped at 400 characters as non-authoritative background.

## Development

```sh
bun install
bun run typecheck
bun test
bun run build
```

Read-only sanitized replay (emits aggregate counts only, never source commands):

```sh
bun run scripts/offline-replay.ts
```

The replay scans complete, provably untruncated subjects in `~/.omp/logs/smart-approve.log` and `smart-approve.1.log`, checks all 10 L1 rules and strict-path confirmation/self-lock elimination, and runs explicitly authorized L3 fixtures without network or model calls.
