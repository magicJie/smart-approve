FAIL

暂停向 OMP profiles 安装 `2.7.6-jay.1`（`4851103`）。`453da43` 在计算强制规则前过滤了行为标签，造成以下两个 Blocker。两个问题均要求 `autoAllowBehaviors` 含有对应标签，默认空列表没有触发这两例。

## Blocker 1 · 配置可以取消硬禁止

**输入。** 将 `mkfs --help` 作为 Bash 分类器的文本输入，执行目录和会话目录都取仓库根目录。空配置下实测只命中 `disk-format`，`hardBlocked=true`。对照条件是自动放行列表与这一个标签重合。两组输入按验收要求都应保持硬禁止。

**代码路径。** 配置加载接受任意字符串标签。分类器先删除配置命中的标签，再从剩余标签计算 `hardBlocked`。本例因此得到空集合和 `hardBlocked=false`，Bash 的后续路径分析也不会补回该标签。授权入口把空集合直接判为允许，模型风险阈值和人工审批均无介入机会。`4d6a1f0` 从完整命中集合计算硬禁止。见 [配置加载](../../src/config.ts#L111)、[硬禁止表](../../src/behaviors.ts#L1986)、[格式化行为识别](../../src/behaviors.ts#L2167)、[过滤及硬禁止计算](../../src/behaviors.ts#L2215)、[授权入口](../../src/gate.ts#L146)。

## Blocker 2 · 配置可以取消无人值守的强制确认

**输入。** 将 `shutdown --help` 作为分类器文本，目录同上，`hasUI=false`。空配置下实测只命中 `shutdown-reboot`，`requiresConfirmation=true`。对照条件是自动放行列表与这个标签重合。两组输入在无人值守会话都应返回 `no-ui`。

**代码路径。** Bash 分析器从过滤后的标签初始化工作集合，随后才查询其中是否有 `shutdown-reboot` 来决定无人值守操作是否需要确认。本例会得到空集合和 `requiresConfirmation=false`，授权入口直接允许。共享审批流里原有的 `no-ui` 检查仍在，但这个请求已经提前返回。第十九轮基线保留了关机标签，现有回归测试也断言无人值守时模型和原生工具的调用次数均为零。见 [标签识别](../../src/behaviors.ts#L2137)、[工作集合](../../src/behaviors.ts#L2260)、[确认标志计算](../../src/behaviors.ts#L2370)、[提前放行](../../src/gate.ts#L162)、[无人值守检查](../../src/approval.ts#L173)。

**修复验收。** 硬禁止和无人值守确认应从完整的检测结果计算，自动放行只作用于剩余的常规审批项。用上述两份帮助文本覆盖配置重合的情况，在 Bash 授权入口分别断言硬拒绝和 `no-ui`，并保留常规审批项可按配置直通的测试。

## 已核验

- 审阅了 `4d6a1f0..4851103` 的 `src/` 差异，并对照第十九轮记录和 `REBASE.md` 所列五个文件检查了 Bash、Eval 到共享审批流的标志传递。已置位的硬禁止先于记忆和模型返回，已置位的强制确认在无人值守时先于模型返回。见 [Gate](../../src/gate.ts#L144)、[Eval 内层结果合并](../../src/eval-analyzer.ts#L1654)、[审批顺序](../../src/approval.ts#L149)。
- Bun 1.3.14 下 `bun test` 通过 377 项，失败 0 项，覆盖 15 个文件。类型检查通过。新增硬禁止用例覆盖了默认配置，自动放行用例的硬禁止断言没有覆盖配置与强制标签重合的情况。见 [硬禁止用例](../../src/behaviors.test.ts#L29)、[自动放行用例](../../src/behaviors.test.ts#L1579)。
- 安装包 SHA-256 为 `1e60201541fd9c427123de88a1014ebb2148d4fdf1bb6905a093a07d6271c62a`。包内清单与仓库清单一致，清单声明的 `dist/index.js` 与从该提交重新构建到标准输出的内容逐字节一致。Bun 成功导入该入口，默认导出为函数。

## 验证边界

两个输入只作为分类器文本。空配置结果来自实测，配置重合时的授权结果依据对应代码分支核对。真实 OMP profile 的配置、安装和启动未做现场验证。

## 复审

PASS

`4c49ee8` 关闭了原有两个 Blocker，本提交未发现新增 Blocker。配置加载时，`configureAutoAllow` 从可放行集合中排除硬禁止表、deny 档表的全部标签及 `shutdown-reboot`。见 [配置入口](../../src/config.ts#L161)、[排除规则](../../src/behaviors.ts#L2019)。

| 原 Blocker | Bash 授权入口复测结果 |
| --- | --- |
| 1 · 硬禁止 | 自动放行列表含 `disk-format` 时，`mkfs --help` 仍被硬拒绝。模型和原生工具调用均为 0。 |
| 2 · 无人值守确认 | 自动放行列表含 `shutdown-reboot` 时，在 `mode=auto`、`autoInHeadless=true`、`hasUI=false` 下，`shutdown --help` 返回 `no-ui`。模型和原生工具调用均为 0。 |

两项帮助文本均通过 Bash 工具入口及模拟宿主验证。同一列表中的 `git-force-push-protected` 仍保留 deny 档，常规审批项 `privileged-exec` 仍可按配置直通。独立运行 `bun test`，15 个文件共 379 项通过、0 项失败，`bun run typecheck` 通过。见 [Bash 授权入口测试](../../src/gate.test.ts#L1386)、[分类测试](../../src/behaviors.test.ts#L1612)。

本次 PASS 适用于源码提交 `4c49ee8`。前文的安装包摘要属于 `4851103`。
