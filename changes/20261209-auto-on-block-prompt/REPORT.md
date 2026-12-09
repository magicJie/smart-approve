# smart-approve 2.7.6-jay.2 候选报告

日期：2026-12-09  
执行域：`/data/repos/magicjie/smart-approve`，基线 `4c49ee89404c75a022be186bc4f6ce20bddac8c2`  
阶段：S1 候选构建完成；下一门控为 G2（codex 独立审阅）。未安装插件，未修改 `~/.omp`，未 commit / push。

## 变更

- `autoOnBlock: "prompt" | "block"`：默认 `block`；支持配置加载与持久化。前台值守会话选择 `prompt` 时，auto 模式的 model block 与无 verdict deny-tier 进入人工确认。
- 值守态分流：`OMP_UNATTENDED=1`、`OMP_SESSION_ROLE=worker`、非空 `ORCA_DISPATCH_ID` / `ORCA_TASK_ID` 或 `!hasUI` 时，所有需要人工的路径均禁止弹窗，返回 `details.code = "NEEDS_APPROVAL"`，附行为标签、模型证据和编排 ask 五要素批准卡提示；不再引导外部终端粘贴执行。
- 对话框：默认首项为「本次允许 / Allow once」；取消、超时、异常 fail-closed。model block / deny-tier 升级、`requiresConfirmation`、Eval、内联解释器与 privileged-exec 均为 `cacheable=false`，只提供一次允许或拒绝，不读写 AllowList。
- AllowList：键与持久化条目新增 `profile` 维度；运行时由 `OMP_PROFILE` / `PI_PROFILE` / `ORCA_OMP_SOURCE_AGENT_DIR` 推导，缺省 `default`。旧条目按 `default` 处理，不继承到命名 profile。
- 防自提权：独立 `self-privilege-write` 硬拦截覆盖审批配置、AllowList、审批投递/查询脚本、`*approval-ledger*` 和 `~/.orca/**`；直接文件工具、Bash 修改/重定向、Eval 写入均经过 realpath 顺序的 symlink-aware 检查。原 `HARD_BLOCK_BEHAVIORS` 12 条未改。
- README 已同步上述用户可见配置与行为。

## G2 返修（仅批准的 8 项）

- #1：审批、Bash、Eval 统一使用 `canAsk = hasUI && !unattended`；worker 即使有 UI，`autoInHeadless=false` 也在模型调用前返回 `NEEDS_APPROVAL`，shutdown 的确认语义在 Bash/Eval 一致。
- #2：补齐 `truncate`、复制到目录时追加源文件名、`sed` / `perl --in-place` 的目标提取；已知写命令目标缺失或动态时进入复核，不再静默放行。
- #3：仅修直接 Eval 写路径解析，`"reports/" + name` 与模板插值不再保留静态前缀，统一 `dynamic=true`；未扩展新写 API。
- #5：两层路径解析均通过 `lstatSync` + `readlinkSync` 跟踪悬空 symlink（有界递归），首次创建审批状态文件也不能绕过。
- #6：`OMP_PROFILE` / `PI_PROFILE` 显式空串固定为 `default`；标准 `.omp/agent` / `.pi/agent` 为 `default`，profiles 目录映射对应名称。
- #7：永久授权写盘前重读并按 `(profile, tool, key, cwd)` 合并，临时文件 + `renameSync` 原子替换；两个已打开实例顺序保存不丢条目。
- #8：宿主的 `tool_call` 阻断文本在无人值守/无 UI 时以 `[NEEDS_APPROVAL]` 开头；直接 Bash/Eval gate 的结构化 `details.code` 不变，README 已说明。
- #9：`signal` 透传 `ctx.ui.select` / `confirm`，并有本地 abort race 兜底；挂起弹窗立即以 `(aborted)` 收尾，零委托、零记忆。

明确未改 #4 `ast_edit` 宿主目录展开边界，未改 `HARD_BLOCK_BEHAVIORS`。新增回归矩阵 11 项全部通过。

## R2 终修（仅批准的 4 项）

- #2：`cp` / `mv` / `install` 支持 `-t <dir>` 与 `--target-directory[=]<dir>`，按每个源文件名生成真实目标；目录无法确定时进入复核。
- #5：悬空 symlink 的 `readlink` 结果不再先经 `path.resolve` 折叠，目录链接与 `..` 按文件系统顺序逐分量解析，再拼接未创建叶子。
- #6：标准目录身份规则不变，自定义来源目录使用 `dir:<canonicalPath>`，不同完整路径不再共享授权。
- #7：永久授权的读-合并-原子替换纳入 `wx` 锁文件临界区，5ms 退避、>10s 陈旧锁清理、`finally` 释放；两个独立进程并发保存均保留，既有 `0600` 权限不变，新文件默认 `0600`。

#4 与 #9 额外弹窗超时倒计时均按要求未改；未向宿主传 `timeout`。新增 5 项 R2 定向回归全部通过。

## 三轮硬停终修（仅 3 项）

- #5：两条路径解析互调共享 depth 与 visited，重复 filesystem target 立即返回，直接 semantic 递归仍受 40 步上限约束；双链接环测试有界返回，无指数展开。
- #2：`cp` / `mv` / `install` 增加 GNU `-tDIR` 紧连形式，与既有 `-t DIR`、长选项共用目标目录语义。
- #6：命名 profile 仅锚定 `$HOME/.omp/profiles/<name>/agent` 与 `$HOME/.pi/profiles/<name>/agent`，其他包含 `profiles/` 的自定义路径均使用 `dir:<canonicalPath>`。

未进 R4 审阅，未改 #7 的 0640+umask0077 场景。新增循环 symlink、紧连 `-tDIR`、非标准根 profile 回归均通过。

## 验收证据

- 前台 `autoOnBlock=prompt`：model block 与无 verdict deny-tier 均弹出 `Allow once / Deny`；连续两次放行同一命令仍弹两次，AllowList 读写均为零。
- 四种无人值守标记逐项验证：零弹窗、零执行，结构化 `NEEDS_APPROVAL` 含外部粘贴禁令与 orchestration ask 提示；worker + UI + `requiresConfirmation` 在模型调用前阻断。
- `Allow once` 为默认首项；select/confirm 异常均拒绝；inline Python、sudo、ssh 只有一次允许选项。
- 同一 AllowList 实例切换 profile A/B：A 的 session/permanent grant 在 B 均不命中，回到 A 恢复；磁盘条目记录 profile。
- `write` / `edit` / `apply_patch`、Bash 重定向与 chmod、Eval `Bun.write` 对审批控制文件、脚本、账本、`~/.orca` 及 symlink alias 均硬拦截；只读 `cat smart-approve.json` 仍放行。
- 原有 `rm -rf /` 等硬禁止测试保持通过。

最终执行：

```text
bun run typecheck  → 通过
bun test           → 405 pass, 0 fail（15 个测试文件）
bun run build      → 通过，dist/index.js 265,574 bytes
```

## 06:19–06:48Z 误拦根因

只读核查 `~/.omp/logs/smart-approve.log` 得到四次相关记录：06:19 网络/加密工具、06:26 网络/加密工具、06:27 内联解释器、06:48 用户路径权限修改。四次均为 `model verdict=block reason=ai-recommend`，即 native judge 返回了可解析的 `recommend=deny`，随后 `AutoDecisionPolicy` 按既有规则阻断；不是 no-verdict、超时或解析失败。

代码路径核对结果：`NativeDecisionProtocol` 将原始任务上下文、最近计划、行为标签和完整 subject 送入 native judge，只接受精确的 `allow` / `deny` 选项；`OmpNativeJudgeDecisionAdapter` 没有改写 deny；`AutoDecisionPolicy` 明确将 deny 映射为 block。现有 prompt 已写明“行为只是信号不是结论”“中风险本身不等于拒绝”“只有原始用户任务可以作为授权依据”，未发现可实证的映射错误或新的 prompt 过度保守缺陷，因此未修改这些文件，也未以放宽静态策略掩盖模型误判。

日志中的 subject 仅保留前 80 字符，native verdict 只有 risk/recommend，没有模型拒绝理由；因此能确定直接原因是模型的 deny 裁决，不能从现有日志进一步证明其语义误判依据。此次通过 `autoOnBlock=prompt` 将前台 deny 转为一次性人工复核来降噪，无人值守仍 fail-closed。

## 候选产物

- 文件：`dist-artifacts/smart-approve-2.7.6-jay.2.tgz`
- 大小：76.9 kB（npm pack 报告）
- SHA-256：`6bb90d5f262cb68e82ea3073ae17f722b1af56843154f43e3de0b82a4a20b521`
- 包内容：`LICENSE`、`README.md`、`package.json`、`dist/index.js`
