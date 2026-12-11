# Rebase 报告：feat/approval-policy-redesign → upstream/main (2.7.6)

日期：2026-11-23
执行分支：`rebase/approval-policy-redesign`（worktree：`/data/repos/magicjie/smart-approve-rebase`）
原分支 `feat/approval-policy-redesign`（6a8b222）未改动；主 worktree 未做任何 git 写操作。

## 结果

- 基座：`upstream/main` = 5e9ffa2（npm 2.7.6，含 2.7.2→2.7.6 共 17 commits）
- 重放：本地 44 commits 全部保留 + 1 个合并修正 commit（测试契约对齐）
- 分支 HEAD：**f17c656**
- 验证：`bun install` / `bun run typecheck` / `bun run build` 全绿；**319 tests pass / 0 fail**（14 个测试文件）
- 冲突：4 个 commit 出现冲突，共 12 处冲突区块，涉及 5 个文件（gate.ts、approval.ts 间接、eval-tool.ts、eval-analyzer.ts、bash-tool.ts、eval-analyzer.test.ts 为后续签名修正）

## 上游 17 commits 内容

| 范围 | 内容 |
|---|---|
| ae778ba / f9855dd | `git branch -d` 全量需审查（含 command-local `-c` 绕过）、`-D`/`-f` 强删、`-r` 远程跟踪删除独立 label `git-branch-delete-remote`；rmdir 只保留 `/` 硬阻断 |
| 21be48d / f3617c3 | Eval 宿主工具调用审查：`xd://` 写入 = host-tool 调用（denyTier fail-closed）、`tool.mcp__*` / MCP namespace 调用识别（`eval-mcp-tool-invocation`）、动态宿主分发（`eval-dynamic-host-tool-invocation`）；eval-analyzer 大幅重写（ScrubRegion、f-string、模板插值保留、object-form tool.write targets） |
| 81503a3 | **统一审批流重构**：新增 `src/approval.ts`（ApprovalFlow），gate.ts 内联管线改为委托；policy.decide 去掉 denyTier 参数、无有效判断返回 null；autoFallback 变为 legacy 键（无判断时有 UI 问人、无 UI 阻断）；新增 memoryEligible；dialog/i18n/config/mode-manager 配套改动 |
| e48da9e / e79db27 / 8a49f7c / 5e9ffa2 等 | 版本号与文档（2.7.4/2.7.5/2.7.6）、状态行 direct-tool coverage |

## 冲突清单与取舍

### 1. 2fbf8c0（tiered behaviors）— gate.ts 1 处
- 上游改了什么：gate.ts 内联审批管线被 81503a3 抽取为 `ApprovalFlow.decide()` 委托。
- 本地怎么保留：采用上游委托结构，把本地语义作为 `ApprovalRequest` 新字段传入 `requiresConfirmation` / `denyTier` / `analysisCwd`；`privileged-exec` 提示注入 behaviorLabels（gate.ts 组装处）；`auto-allow-reviewable` 日志移入 `ApprovalFlow.applyAutoDecision`。
- 合并后语义：本地分级行为语义不变，管线物理位置上移到 approval.ts。

### 2. b210b95（B1–B8）— gate.ts、eval-tool.ts、eval-analyzer.ts、bash-tool.ts 共 5 处
- 上游改了什么：eval-analyzer 签名第五参为 `hostContext?: EvalHostToolContext`；eval-tool 传 hostToolContext。
- 本地怎么保留：签名合并为 `(code, language?, baseCwd?, sessionCwd?, hostContext?, hasUI = true)`；`requiresConfirmation` 条件取并集（shellUnresolvedCwd / externalSource / innerRequiresConfirmation / dynamic-host-tool）；`denyTier` 取并集（MCP 调用 OR innerDenyTier）；B8（headless + autoInHeadless 在 interactive 模式也走 auto 路径）在 `ApprovalFlow.decide` 中实现；bash-tool 保留本地 R3 analysisCwd + options 形式 hasUI。
- 合并后语义：MCP/宿主工具增量与本地 B2 深层 bash 分析、headless shutdown 确认同时生效。

### 3. f400321（R2）— gate.ts 2 处、eval-analyzer.ts 2 处、bash-tool.ts 1 处（遗留 marker）
- 上游改了什么：无新语义（上游结构已在 HEAD）。
- 本地怎么保留：gate.ts 两处均保留委托侧（allow-list/analysisCwd 已在 ApprovalFlow 内）；eval-analyzer 删除旧 B2 循环（R2 已把 launch 分析迁移到位置感知段落，自动合入），denyTier 保留并集写法。
- 注意：本 commit（2d5e6dd）的中间树里 bash-tool.ts 残留了一对冲突 marker（空白行冲突），在下一 commit（fc41eea 解决时）清除。**最终树干净，但该中间 commit 不可编译**，如需逐 commit bisect 请注意。

### 4. fc41eea（R4 位置感知 launch 分析）— eval-analyzer.ts 1 处
- 取舍：`collectEvalWriteTargets` 返回值同时携带上游 `hostToolTargets` 与本地 `cwdOperations`（纯增量冲突，两者都保留）。

### 5. 合并修正 commit f17c656
- eval-analyzer.test.ts：headless shutdown 用例改为新签名 `analyze(..., undefined, false)`。
- gate.test.ts / index.test.ts：14 个上游 81503a3 契约测试按合并后语义改写（见下）。

## 关键语义取舍（需要你确认的点）

1. **受保护路径直接写入（write/edit）仍强制人工确认。**
   上游 81503a3 把 protected-path 写入也交给模型先行裁决（auto 模式可由模型放行）；本地重设计为「必须人工」。合并方案：index.ts 的 ApprovalRequest 设 `requiresConfirmation: true`——无 UI 必阻断、auto 不自动裁决、remembered 不短路，但模型分析仍作为对话框证据展示。若你希望采用上游 model-first 行为，删掉该标志即可。
2. **requiresConfirmation 不再跳过模型分析。**
   本地 gate 内联管线对 requiresConfirmation 操作完全不调模型；合并后模型照常运行（仅作证据），人工门槛不变。信息更多、决策权不变，但与本地实现存在调用次数差异（测试已对齐）。
3. **autoFallback 按上游废弃。**
   本地 auto 模式无模型判断时 fallback-regex 会放行非 denyTier 操作；上游 2.7.6 明确修掉了这个行为（有 UI 问人、无 UI 阻断）。采用上游修复；denyTier 无判断阻断作为本地增量保留，机器 reason 为新增的 `deny-tier`（上游对应场景 reason 为 `no-verdict`，两处 MCP/xd 测试已按此改写）。
4. **B8 headless 语义保留在 ApprovalFlow。**
   `autoMode = mode==="auto" || (!hasUI && autoInHeadless)`；interactive 模式的 headless 会话在 autoInHeadless=true 时仍走 auto 路径，与上游「仅 auto 模式」不同——这是本地 DESIGN §7.1 的明确目标。
5. **remembered approval 对 protected 类 bash/eval 操作无效（本地语义）。**
   allow-list 入口被 `!requiresConfirmation` 门控；而 index.ts 直接文件写入路径仍在进入流程前用 allow-list 过滤。这个不对称是本地设计原样保留，未做「顺手统一」。

## 上游增量吸收核对

- [x] git branch -d/-D/-r 删除审查 + rmdir 语义（behaviors.ts 与本地差集仅为上游增量，73 行 diff）
- [x] Eval host-tool / MCP 调用识别、动态分发 fail-closed、object-form tool.write targets、ScrubRegion/f-string/模板处理
- [x] memoryEligible（bash chainUnknown、eval externalSource/shellUnresolved/dynamic-dispatch）与本地 requiresConfirmation 并存
- [x] ApprovalFlow 结构、并行 setStatus 计数、aborted 处理、dialog deny fail-closed、i18n 决策来源文案、autoFallback 弃用警告、status 输出
- [x] 本地 R2–R19 bash/heredoc 解析器与 allowlist/paths 完全保留（paths.ts、allowlist.ts 与原分支 diff 为 0）

## 测试变更统计

- 319 pass / 0 fail（原本地 285+ 与上游新增测试全部通过）
- 14 个测试因语义取舍改写（12 处 gate.test.ts、1 处 index.test.ts、1 处签名修正），改写内容均为「auto/headless 下 protected 类操作由模型自动放行 → 人工必需/no-ui 阻断」与「no-verdict → deny-tier」两类契约更新，无断言削弱型改动。

## 语料整合（cherry-pick 451ac5d，2026-11-23 追加）

- 上述 5 项取舍经 Jay 全部认可，按合并方案定稿。
- 原分支新增语料 commit 451ac5d 已 cherry-pick 为 **c575769**（当前分支 HEAD），无冲突：
  - `test/corpus/bash-corpus.test.ts`：47 组 REVIEW.md R4–R19 bash 对照用例，真实 bash 临时目录跑基线，断言插件 targets/undeterminable/behaviors 一致；`01>&file` 在 bash ≥5.3 注册为 test.skip（基线语义为 5.2.37），dynamic-cd 用例为已记录的安全分歧。
  - `package.json` test 脚本 `bun test` 与 `tsconfig.json` include `test/**/*.ts` 均与上游干净自动合并（上游未改这两处）。
  - IMPLEMENTATION.md 第 26 节（语料位置/方法/轮次覆盖/运行方式）随 commit 一并合入。
- 语料在合并后的 ApprovalFlow 语义下全部通过，证明 rebase 未改变 R4–R19 审查过的 bash 解析行为。
- 整合后验证：**366 pass / 0 fail**（319 + 47 语料，15 个测试文件），typecheck、build 全绿。

## 遗留事项

- 中间 commit 2d5e6dd 树含冲突 marker（最终树已修复）；如需干净的逐 commit 历史需 interactive rebase 修补，未执行以保留已验证的最终树。
- 未 push、未动 npm、未改 ~/.omp/plugins；原分支指向未变。
