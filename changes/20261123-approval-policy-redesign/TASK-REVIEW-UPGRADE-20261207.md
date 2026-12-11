# 审阅单：smart-approve 2.7.6-jay.1 安装前审阅（只读，单轮）

## 目标

Jay 要把 `feat/approval-policy-redesign`（HEAD `4851103`）打包为 `2.7.6-jay.1`，装到自己全部 OMP profile 上，替换现在的 npm 版 2.7.6。重构方案（`DESIGN.md`、`DECISION.md`）已在 11-23 定稿，codex 审到第 19 轮 PASS（见 `REVIEW.md` 和 `4d6a1f0` 的结案记录）。本单只审那之后进入分支的改动，判断能否安装。

## 审阅范围

- 代码差异：`git diff 4d6a1f0..4851103 -- src/`，涵盖 rebase 到上游 2.7.6 时的契约对齐、`453da43` autoAllowBehaviors、`2119ecd` auto 模式模型裁决、`0b5a2ab` 硬禁止回归测试。
- rebase 冲突处理：`REBASE.md` 列出的 gate.ts、approval.ts、eval-tool.ts、eval-analyzer.ts、bash-tool.ts。
- 既定设计，不在本单重判：auto 模式下可审批操作由模型裁决（Jay 当前配置为 `mode=auto`、`autoInHeadless=true`、`autoBlockRisk=high`），curl、ssh、sudo、`python -c`、用户路径 chmod、eval 子进程从硬禁止改为可审批。

## 只认 Blocker

只报下面几类问题，每条给出可复现的输入和代码位置：
1. 硬禁止被绕过：`HARD_BLOCK_BEHAVIORS` 里的行为（如 `rm -rf /`、`curl | sh`、nc、dd 写块设备、写 `/etc/shadow`）有路径被模型裁决、allowlist、`autoAllowBehaviors` 或 eval 包装放行。
2. 无人值守边界失效：没有 UI 时，`requiresConfirmation` 的操作没有被拦下。
3. 相对第 19 轮 PASS 的回归：rebase 或新提交让已通过的分类或审批结果变差。
4. 安装后会让 OMP 无法启动或工具全部失效。

其他意见记成 Nit，不影响结论。

## 交付

写 `REVIEW-UPGRADE-20261207.md`：首行写结论 PASS 或 FAIL；Blocker 逐条列出（输入、位置、为什么成立）；Nit 最多 5 条。只读，不改代码，不提交。可以跑 `bun test` 和只读脚本，不执行任何危险命令本身。单轮完成，预计 30 分钟以内。

## 元信息

独立审阅 | codex | 安全审批核心（G3），实现阶段 codex 单审 | 方案引用：`DESIGN.md`、`DECISION.md`、`REVIEW.md` 第十九轮 | G3 | bbt（Run `run_4ea7f1ce8428`）→ worker_done | 并行=关
