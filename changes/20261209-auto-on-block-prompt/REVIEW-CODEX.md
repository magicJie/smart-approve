# smart-approve 2.7.6-jay.2 独立终审（R3）

**G2 结论：FAIL。** 新包包含本轮修复，404 项测试全部通过。复核仍发现四项阻断问题。最直接的风险是不同自定义来源仍可继承彼此的永久授权，以及 Bash 对有效的复制参数形式会漏掉实际目的地。并发保存丢记录和上一轮链接路径算错的问题，在原复现条件下均已修复。

候选基线为 `4c49ee89404c75a022be186bc4f6ce20bddac8c2` 加工作区变更，新包 SHA-256 为 `7655e2b170787ae80e10a9e812b899862a1dfaa78fdf487e97dfdca0d58fc321`。

## 阻断问题

| 编号 | 已通过的场景 | 仍需修复的行为与验收条件 |
|---|---|---|
| **#6　自定义来源隔离** | 两个不同的普通自定义目录，即使末级都叫 `agent`，也获得不同的 `dir:` 身份。标准默认和命名 profile 的回归均通过。 | 只要自定义路径中出现 `profiles/<名称>`，解析器就直接采用该名称。两个位于不同临时根下、使用相同 `profiles/review/agent` 子布局的目录均得到 `review`。由第一个来源保存普通测试授权后，第二个来源新建的实例实际命中了它。应根据宿主认可的完整标准目录布局识别命名 profile，其余来源按规范化完整路径隔离，并以第二个实例读不到第一个的授权验收。[身份解析](/data/repos/magicjie/smart-approve/src/allowlist.ts:31) · [现有回归](/data/repos/magicjie/smart-approve/src/allowlist.test.ts:100) |
| **#2　Bash 目录目的地** | `cp`、`mv`、`install` 在 `-t DIR`、`--target-directory DIR`、`--target-directory=DIR` 三种形式下，均提取了两个源文件对应的最终目的地。 | GNU 短选项也接受紧连的目录参数。用两个普通文本文件核验，系统 `cp` 正常将二者复制到目标目录；对相同参数，插件的提取器只返回最后一个源文件，并标为已解析。相同形式下，`mv` 和 `install` 也都漏掉最终目的地。应使紧连形式与分开形式得到相同的目标集合，解析失败时进入复核。[选项解析](/data/repos/magicjie/smart-approve/src/behaviors.ts:1629) · [位置参数回退](/data/repos/magicjie/smart-approve/src/behaviors.ts:1655) · [现有回归](/data/repos/magicjie/smart-approve/src/gate.test.ts:645) |
| **#5　链接解析的终止条件** | 对 R2 中“悬空链接、目录链接、`..`、未创建叶子”的组合，两个解析入口的结果均包含内核实际打开的父目录及预期叶子。 | 新代码在两个解析器间递归时，会重新从深度 0 开始。对仅有 1、2、3 层的无环临时链接链，内存计数分别观察到语义解析器进入 3、7、15 次。源码显示，循环链接可反复进入重置深度的分支，原有 40 层上限无法保证审批调用结束。应让一次解析共享访问记录或剩余预算，消除重复遍历，并同时验收正常链解析和循环输入的有界返回。[深度重置入口](/data/repos/magicjie/smart-approve/src/paths.ts:464) · [调用语义解析](/data/repos/magicjie/smart-approve/src/paths.ts:502) · [重新调用公共入口](/data/repos/magicjie/smart-approve/src/paths.ts:544) |
| **#7　保留既有授权表权限** | 两个独立 Bun 进程同步开始、各写一条授权，10 轮均保留两条，锁文件均已清理。新建文件和既有 `0600` 文件在 `umask 0022` 下均为 `0600`。 | 创建临时文件时传入的旧 mode 仍会被进程 umask 过滤。单次正常保存即可观察到：既有 `0640` 遇到 `umask 0077` 后变为 `0600`，既有 `0660` 遇到 `umask 0022` 后变为 `0640`。这会移除原先授予组成员的访问权限。应让替换后的既有文件保留原权限位，新文件继续采用 `0600`，并在不同 umask 下核对两种情况。[临时文件权限与替换](/data/repos/magicjie/smart-approve/src/allowlist.ts:84) · [并发临界区](/data/repos/magicjie/smart-approve/src/allowlist.ts:227) · [权限契约](/data/repos/magicjie/smart-approve/README.md:203) |

## 验证与产物

- Bun 1.3.14，`bun run typecheck` 通过。全量 `bun test` 为 **404 pass、0 fail**，共 15 个测试文件。`git diff --check` 通过。
- 按项目构建参数从源码在内存生成入口，与 `dist/index.js` 逐字节一致。入口为 264,834 字节，SHA-256 为 `c60e48b6fe9dcbe7fd20149f4f3ad152e50ed5cd7322784d4c4a12d6579e8fc7`。
- 候选 tgz 为 76,737 字节，摘要与派单一致。包内四个文件 `LICENSE`、`README.md`、`package.json`、`dist/index.js` 分别与工作区逐字节一致。

**复审边界。** 本轮沿用 #4 裁剪和 #9 已通过的工具取消契约。#5 的路径结果及短链计数经过实测，循环输入的终止性依据源码调用关系判定。文件验证使用临时目录，仓库内仅更新本报告。

<details>
<summary>R2 历史结论与旧候选证据（摘要 01db28bf…，行号对应 R2）</summary>

## smart-approve 2.7.6-jay.2 独立复审（R2）

**G2 结论：FAIL。** 本轮 8 项中，#1、#3、#8 已闭环，#2、#5、#6、#7、#9 仍有阻断问题。直接影响包括审批检查拿到错误的写入目标、不同来源共用永久授权，以及并发保存丢失记录。工作区源码、分发入口和新包已核对一致。

本轮对象为 `feat/approval-policy-redesign` 的 `4c49ee89404c75a022be186bc4f6ce20bddac8c2` 加当前工作区变更，候选包 SHA-256 为 `01db28bff58fe3ac60dc986536400e274d26d709fb80e49f4e651b55d51d39f1`。下列编号沿用 R1。

## 仍需修复的 Blocker

**#2　通过选项指定复制目录时，Bash 检查了源文件。** `truncate`、位置参数形式的目录复制和长形式就地编辑已通过现有回归。另用普通文件名调用同一个写目标提取器，复制到 `out` 时，位置参数形式返回 `out` 和 `out/first.txt`；用标准目标目录选项表达同一操作时，只返回 `first.txt`，且 `unresolved=false`。检查因此看不到实际目录及其子文件。解析器固定将最后一个操作数当作目的地。修复应按选项语义取得目录，并验证等价参数形式返回相同的最终路径；无法判定时进入复核。见 [目标解析](/data/repos/magicjie/smart-approve/src/behaviors.ts:1626)、[目录派生](/data/repos/magicjie/smart-approve/src/behaviors.ts:1641)、[现有回归](/data/repos/magicjie/smart-approve/src/gate.test.ts:645)。

**#5　悬空链接的目标文本包含目录链接和 `..` 时，实际创建位置仍会漏检。** 普通悬空链接的首次创建已修复。在临时目录以普通报表文件核验组合路径时，Linux 内核打开的父目录给出最终位置 `reports/draft.txt`，插件只返回别名和 `draft.txt`。两个解析器都在处理 `readlinkSync` 返回值时先调用 `path.resolve`，提前折叠了应在跟随目录链接后才处理的 `..`。若受保护范围取决于父目录，硬保护判断就会遗漏真实位置。修复应保留链接文本的原始路径分量，按文件系统顺序解析；用内核解析出的现存父目录校验尚未创建的叶子文件。见 [词法路径分支](/data/repos/magicjie/smart-approve/src/paths.ts:497)、[逐分量解析分支](/data/repos/magicjie/smart-approve/src/paths.ts:579)、[现有单层回归](/data/repos/magicjie/smart-approve/src/paths.test.ts:19)。

**#6　同名的自定义 agent 目录仍共用授权身份。** 显式空值、标准默认目录和标准命名 profile 均已修复。两个不同的自定义来源目录 `/example/red/agent` 与 `/example/blue/agent` 仍都映射为 `agent`。在临时授权表中由第一种来源保存普通测试条目，使用第二种来源重新构造实例后，`isAllowed` 返回 `true`。修复应让自定义来源按完整目录获得独立身份，并与显式命名 profile 区分；保留标准默认目录与旧条目的映射。见 [身份回退](/data/repos/magicjie/smart-approve/src/allowlist.ts:27)、[授权读取](/data/repos/magicjie/smart-approve/src/allowlist.ts:108)、[现有身份测试](/data/repos/magicjie/smart-approve/src/allowlist.test.ts:100)。

**#7　顺序保存已修复，并发保存仍会丢永久授权。** 两个已经打开的实例先后保存可保留两条记录。另用两个独立 Bun 进程打开同一临时授权表，各保存一条不同的测试授权，两个进程都正常退出。同步开始的 10 轮中，7 轮重读磁盘只剩 1 条。每个写者都可能读到同一旧版本，临时文件的原子替换只覆盖最后一步。修复应协调完整的读取、合并和替换，以第三个读者能看到两个写者的记录为验收条件。见 [写前读取](/data/repos/magicjie/smart-approve/src/allowlist.ts:191)、[文件替换](/data/repos/magicjie/smart-approve/src/allowlist.ts:81)、[现有顺序测试](/data/repos/magicjie/smart-approve/src/allowlist.test.ts:110)。

同一写盘改动还会改变既有文件权限。子进程设置常见的 `umask 0022`，对权限为 `0600` 的临时授权表执行一次正常保存，替换后的权限为 `0644`。上级目录可遍历时，这会扩大授权记录的可读范围。修复原子替换时应保留原文件的访问权限。见 [临时文件创建](/data/repos/magicjie/smart-approve/src/allowlist.ts:80)。

**#9　工具取消已闭环，R1 要求的弹窗超时收尾仍缺失。** 挂起的 `select` 和 `confirm` 收到工具取消后都能及时结束；宿主主动报告 `TimeoutError` 也会拒绝。在没有外部取消、宿主等待用户输入时，两个弹窗均收到空选项，审批持续等待。20 ms 的观察窗口仅用于记录 pending 状态；缺少截止时间的依据是源码中既没有本地计时器，也没有传入宿主的 `timeout`。本机 OMP 仅在提供正超时值时启动倒计时，到期默认选中当前项。修复应让到期明确产生拒绝，并验证迟到的肯定答复不会执行或写入记忆。见 [弹窗等待](/data/repos/magicjie/smart-approve/src/dialog.ts:24)、[宿主参数类型](/data/repos/magicjie/smart-approve/src/types.ts:148)、[现有取消测试](/data/repos/magicjie/smart-approve/src/gate.test.ts:966)、[OMP 到期行为](/home/jay/.bun/install/global/node_modules/@oh-my-pi/pi-tui/src/overlays/hook-selector.ts:294)。

## 已闭环项目

| 编号 | 独立核验结果 |
|---|---|
| #1 无人值守分流 | 关闭 `autoInHeadless`，四种标记各自配可用 UI，再与无 UI 对照。五种条件都得到 `NEEDS_APPROVAL`，模型和弹窗调用均为零。Bash 和 Eval 内启动进程的强制确认回归均通过。[审批入口](/data/repos/magicjie/smart-approve/src/approval.ts:204) · [两类 gate 回归](/data/repos/magicjie/smart-approve/src/gate.test.ts:482) |
| #3 Eval 字面量前缀 | 单引号、双引号前缀拼接和模板插值均产生 `dynamic=true` 和空静态路径列表。完整字面量仍产生正确的静态路径。[参数边界判断](/data/repos/magicjie/smart-approve/src/eval-analyzer.ts:1286) · [定点回归](/data/repos/magicjie/smart-approve/src/eval-analyzer.test.ts:686) |
| #8 批准码传递 | 从注册的 `tool_call` 回调独立核验回退 Bash、回退 Eval、受保护文件和已跟踪 proc 输入。四者均返回 `block=true`，原因以 `[NEEDS_APPROVAL] ` 开头，弹窗与委托均为零。直接 Bash/Eval gate 的结果保留 `details.code === "NEEDS_APPROVAL"`。[事件转换](/data/repos/magicjie/smart-approve/src/index.ts:46) · [直接 gate 断言](/data/repos/magicjie/smart-approve/src/gate.test.ts:486) |

## 验证与产物

- Bun 1.3.14。独立运行 `bun run typecheck` 通过；`bun test` 为 **402 pass、0 fail**，共 15 个测试文件。`git diff --check` 通过。
- 按包清单相同的入口、target 和 external 在内存中生成 JavaScript，与工作区 `dist/index.js` 逐字节相同。入口大小为 261,839 字节，SHA-256 为 `f7a0f28eb528a5341a5d38c5a3f48be77272b7f02c06720bfccd2a32f62c42fb`。
- tgz 大小为 76,040 字节，摘要与派单一致。包内恰有 `dist/index.js`、`package.json`、`README.md`、`LICENSE` 四个文件，分别与工作区文件逐字节相同。

**复审边界。** 按裁剪口径排除 #4 的宿主目录/glob 展开和 #3 的新增写 API。文件与并发验证使用临时目录，UI 和工具调用使用测试替身。仓库内仅更新本报告。

<details>
<summary>R1 历史结论与旧候选证据（摘要 18769e3e…，源码行号对应 R1）</summary>

## smart-approve 2.7.6-jay.2 首轮独立审阅

**G2 结论：FAIL。** 关闭无人值守自动放行后，带 UI 的 worker 仍能凭模型裁决获得授权。审批控制文件的硬拦截也有缺口。前台一次性确认的主要分支正常，候选包与工作区产物一致。以下 9 项均影响安全、持久化数据或对外契约。

审阅对象为 `feat/approval-policy-redesign` 上的 `4c49ee89404c75a022be186bc4f6ce20bddac8c2` 加 18 个已跟踪文件的工作区变更。宿主接口以本机安装的 `@oh-my-pi/pi-coding-agent` 和 `@oh-my-pi/pi-utils` 18.13.3 源码核对。

## 会错误放行的 Blocker

**1. 带 UI 的无人值守会话越过 `autoInHeadless=false`。** 在 `auto` 模式下，对一个普通待审请求使用空授权表和返回 `allow` 的模拟模型。四种无人值守标记分别搭配 `hasUI=true`，均得到 `allowed=true`，模型各调用一次。仅改为 `hasUI=false` 后，模型调用为零，结果为 `NEEDS_APPROVAL`。分流已经计算了 `canAsk`，自动授权开关仍判断原始 `hasUI`。Bash 及 Eval 内启动的 Bash 也使用原始值判定无人值守专属的强制确认。**修复目标**是让审批流和行为分析共用有效值守状态。关闭开关时，以上五种会话对该请求都应在模型调用前阻断。见 [src/approval.ts:162](/data/repos/magicjie/smart-approve/src/approval.ts:162)、[src/approval.ts:201](/data/repos/magicjie/smart-approve/src/approval.ts:201)、[src/bash-tool.ts:474](/data/repos/magicjie/smart-approve/src/bash-tool.ts:474)、[src/eval-tool.ts:110](/data/repos/magicjie/smart-approve/src/eval-tool.ts:110)、[src/behaviors.ts:2451](/data/repos/magicjie/smart-approve/src/behaviors.ts:2451)。

**2. Bash 会丢失常见修改操作的实际写入目标。** 用普通文件名检查 `truncate` 的目标提取，得到空数组和 `undeterminable=true`。它在写命令表里，但底层文件命令表遗漏了它，自保护分支又只取 `.targets`。同一分支对复制到目录的操作只检查目录参数，漏掉最终子文件；对就地编辑只识别短选项。实际落点属于审批控制文件时，这些情况都可能缺少硬拦截。**修复目标**是让分类器返回实际修改的文件，覆盖目录目的地和等价选项，并将已知写命令的空目标作为待解析状态处理。回归用例应同时断言硬拦截和零委托。见 [src/behaviors.ts:1577](/data/repos/magicjie/smart-approve/src/behaviors.ts:1577)、[src/behaviors.ts:1594](/data/repos/magicjie/smart-approve/src/behaviors.ts:1594)、[src/behaviors.ts:1600](/data/repos/magicjie/smart-approve/src/behaviors.ts:1600)、[src/behaviors.ts:1615](/data/repos/magicjie/smart-approve/src/behaviors.ts:1615)、[src/behaviors.ts:1621](/data/repos/magicjie/smart-approve/src/behaviors.ts:1621)。

**3. Eval 把路径表达式的字符串前缀当成完整文件名。** 只调用目标提取器分析普通报表写入 `write("reports/" + name, summary)`，得到 `paths=["reports/"]`、`dynamic=false`。变量决定的最终文件因此既未进入硬保护检查，也未触发动态目标复核。此外，写调用表只覆盖少数 API，常见的文件追加、重命名目的地没有对应提取规则。**修复目标**是只把完整字面量参数标记为静态，识别支持的写入与替换 API 的目的参数，并在实际写入前对最终路径执行硬保护。见 [src/eval-analyzer.ts:582](/data/repos/magicjie/smart-approve/src/eval-analyzer.ts:582)、[src/eval-analyzer.ts:624](/data/repos/magicjie/smart-approve/src/eval-analyzer.ts:624)、[src/eval-analyzer.ts:1281](/data/repos/magicjie/smart-approve/src/eval-analyzer.ts:1281)、[src/eval-tool.ts:175](/data/repos/magicjie/smart-approve/src/eval-tool.ts:175)。

**4. `ast_edit` 检查输入范围，遗漏范围内实际被改写的文件。** 宿主接受目录和 glob，先生成预览，再在应用阶段执行改写。插件仅把 `paths[]` 的字符串逐个当作文件名。一个普通目录同时含可编辑文件和应保护文件时，只要目录自身未命中，插件就在取得最终改动清单前返回；应用预览时也没有逐文件自保护检查。**修复目标**是在实际应用前对每个最终文件执行相同的硬保护，或在无法验证范围时阻止该批次。验收应覆盖一个混合目录，且受保护文件保持原样。见 [src/index.ts:55](/data/repos/magicjie/smart-approve/src/index.ts:55)、[src/index.ts:296](/data/repos/magicjie/smart-approve/src/index.ts:296)、[src/index.ts:448](/data/repos/magicjie/smart-approve/src/index.ts:448)、[宿主范围定义](/home/jay/.bun/install/global/node_modules/@oh-my-pi/pi-coding-agent/src/tools/ast-edit.ts:48)、[宿主应用预览](/home/jay/.bun/install/global/node_modules/@oh-my-pi/pi-coding-agent/src/tools/ast-edit.ts:443)。

**5. 指向尚未创建文件的符号链接丢失真实目的地。** 在临时目录中，普通别名指向 `reports/missing.txt`，父目录已存在。对相对别名调用 `semanticPathCandidates` 只返回别名本身。原因是 `realpathSync` 遇到缺失目标后退出，解析器没有读取链接文本。对于能创建文件的写入，首次创建授权表等文件时也需要检查这个最终名称。**修复目标**是保留未落盘链接目标的解析位置，并分别验证目标已存在和首次创建两种情况。见 [src/paths.ts:443](/data/repos/magicjie/smart-approve/src/paths.ts:443)、[src/paths.ts:482](/data/repos/magicjie/smart-approve/src/paths.ts:482)、[src/paths.ts:534](/data/repos/magicjie/smart-approve/src/paths.ts:534)。

**6. 部分不同的 profile 会共用授权身份。** 直接检查身份函数时，显式空 `OMP_PROFILE` 配命名的 `PI_PROFILE` 得到了后者，宿主解析同样的输入为默认身份。另一个独立用例中，Orca 传入标准默认来源目录 `…/.omp/agent` 得到 `agent`，与合法的命名 profile `agent` 相同。默认来源会丢失对旧记录的访问，并可命中该命名身份的授权。**修复目标**是按宿主规则区分“未设置”和“显式默认”，把标准默认目录映射到 `default`，并为自定义来源目录保留不冲突的身份。用真实推导函数检查授权读写。见 [src/allowlist.ts:19](/data/repos/magicjie/smart-approve/src/allowlist.ts:19)、[src/allowlist.ts:25](/data/repos/magicjie/smart-approve/src/allowlist.ts:25)、[src/allowlist.ts:97](/data/repos/magicjie/smart-approve/src/allowlist.ts:97)、[宿主身份解析](/home/jay/.bun/install/global/node_modules/@oh-my-pi/pi-utils/src/dirs.ts:91)。

## 数据与对外契约 Blocker

**7. 两个已打开的会话先后保存，前一个永久授权会丢失。** 在同一个空临时文件上先构造 A、B 两个 `AllowList` 实例，再让 A、B 顺序执行 `rememberPermanent`。重读磁盘只剩 B。构造函数只读取一次文件，每次保存都会用该实例的旧数组覆盖整个共享文件，无需两个写操作同时发生。**修复目标**是使共享存储的读、合并、写入能协调多个写者，或者按身份隔离存储并保留旧条目的读取能力。用两个独立实例保存，再由第三个实例验证两条授权。见 [src/config.ts:156](/data/repos/magicjie/smart-approve/src/config.ts:156)、[src/allowlist.ts:53](/data/repos/magicjie/smart-approve/src/allowlist.ts:53)、[src/allowlist.ts:76](/data/repos/magicjie/smart-approve/src/allowlist.ts:76)、[src/allowlist.ts:178](/data/repos/magicjie/smart-approve/src/allowlist.ts:178)。

**8. 宿主事件入口丢弃机器可读的 `NEEDS_APPROVAL`。** 调用插件实际注册的 `tool_call` 回调，在无 UI 上对测试用 `.env` 发起受保护写入，结果只有 `{block, reason}`，`block=true`、`details` 缺失。proc 输入和回退模式的 Bash/Eval 回调采用同样转换。编排方因此拿不到约定的批准码。已安装 OMP 对阻断事件也只转发 `reason`。**修复目标**是通过可保留 `AgentToolResult.details` 的入口，或通过宿主支持的结构化阻断协议，交付这个字段。验收位置应是调用方最终收到的结果。见 [src/index.ts:256](/data/repos/magicjie/smart-approve/src/index.ts:256)、[src/index.ts:262](/data/repos/magicjie/smart-approve/src/index.ts:262)、[src/index.ts:286](/data/repos/magicjie/smart-approve/src/index.ts:286)、[src/index.ts:499](/data/repos/magicjie/smart-approve/src/index.ts:499)、[宿主转发逻辑](/home/jay/.bun/install/global/node_modules/@oh-my-pi/pi-coding-agent/src/session/agent-session.ts:5632)。

**9. 前台弹窗等待期间取消，调用仍会挂起。** 使用等待宿主返回的模拟选择器，在弹窗打开后中止工具调用。选择器只收到两个参数，30 ms 后审批 Promise 仍为 pending，主动结束选择器才返回。插件在弹窗返回后检查取消，既没有把信号传给弹窗，也没有设置弹窗截止时间。此问题阻塞调用；现有代码会拒绝宿主已返回的取消、异常及取消后的迟到放行。**修复目标**是让 `select` 和 `confirm` 感知工具取消与对话框超时，结束时拒绝、零委托、零记忆。宿主已经提供对应参数。见 [src/dialog.ts:45](/data/repos/magicjie/smart-approve/src/dialog.ts:45)、[src/dialog.ts:56](/data/repos/magicjie/smart-approve/src/dialog.ts:56)、[src/approval.ts:397](/data/repos/magicjie/smart-approve/src/approval.ts:397)、[src/approval.ts:422](/data/repos/magicjie/smart-approve/src/approval.ts:422)、[宿主弹窗参数](/home/jay/.bun/install/global/node_modules/@oh-my-pi/pi-coding-agent/src/extensibility/extensions/types.ts:202)。

## 已核验

| 切面 | 结果 |
|---|---|
| 前台一次性确认 | `autoOnBlock="prompt"` 且记忆功能开启时，模拟 model block 和无 verdict 的非强制确认 deny-tier 均各弹一次，选项顺序均为 `Allow once`、`Deny`。选择首项后，AllowList 查询和写入次数均为零。关闭记忆时走二选一 `confirm`，本机 OMP 显示 `Yes / No`。 |
| 无人值守公共审批流 | 空授权表下，模型拒绝、无 verdict 的 deny-tier、普通无 verdict 和强制确认均走拒绝分支。模拟 worker 的四类结果均有 `NEEDS_APPROVAL`，UI 调用均为零。直接工具结果保留此字段，事件入口见第 8 项。 |
| 旧授权与原有硬禁止 | 旧数组和 `{permanent:[…]}` 两种格式均独立验证。无 profile 条目只命中 `default`。原 `HARD_BLOCK_BEHAVIORS` 定义与基线逐字相同，共 12 条，包含 `recursive-force-delete`。既有硬禁止与已存在文件的 symlink 测试全部通过。 |
| 仓库验证 | Bun 1.3.14，`bun run typecheck` 通过。全量 `bun test` 通过 392 项，失败 0 项，覆盖 15 个测试文件。`git diff --check` 通过。 |
| 源码与产物 | 以 `bun build --no-bundle --target=bun` 逐模块转译到标准输出，与现有入口逐声明比较。25 个运行时模块的 263 个产物声明均有源码对应；规范化后 251 个直接匹配，其余 12 个核对为局部绑定改名、Bun 的 `require` 别名或常量表示差异。未发现过期实现。 |
| 候选包 | tgz 大小 74,893 字节，SHA-256 为 `18769e3e86ec613da502a1466540bedb16b3b508f007684878e2d2a4c20e5687`。包内 `dist/index.js`、`package.json`、`README.md`、`LICENSE` 均与工作区逐字节一致。入口文件为 256,663 字节，SHA-256 为 `06810b7e04719a95839d01f00a2532431bb8b1841107f978a10b1a1408b89a1c`。 |

**核验边界。** 分流使用模拟模型、临时文件及插件注册回调核验，宿主行为按本机源码核对。未向真实审批状态写入，未安装、重新打包或执行真实宿主 UI 会话。源码与入口的核验是独立逐模块比较，包内外文件的核验是字节比较。

</details>

</details>
