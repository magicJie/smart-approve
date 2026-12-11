# 任务单：把审批重构分支打包成可安装版本（不安装）

## 1. 目标与原文

Jay 原话（2026-12-07）：「先做 smart-approve 升级，你来安排」。

为什么要做：现在装的是 npm 版 2.7.6，它把 `curl`、`wget`、`ssh`、`sudo`、`chmod`、`python -c`，以及 eval 里的子进程，都列为不可绕过的硬禁止（见 `~/.omp/plugins/node_modules/smart-approve/dist/index.js` 的 `HIGH_RISK_EXECUTABLES` 和 `HARD_BLOCK_BEHAVIORS`）。只读的健康检查、API 查询都会被拦，worker 因此反复卡住。本仓库 `feat/approval-policy-redesign`（HEAD `2119ecd`）已经把这些改成可审批，只把真正危险的动作留作硬禁止，但还没有装上。

本单只负责把这个分支做成可以直接安装的版本，并写好安装和回滚步骤。安装由 bbt 在 Jay 确认后执行。

## 2. 范围与边界

- **工作位置**：`/data/repos/magicjie/smart-approve`，分支 `feat/approval-policy-redesign`。只能在这个分支上提交，不 push，不改 `main`。
- **要做的事**：
  1. 在 HEAD 上跑 `bun install`、`bun run typecheck`、`bun test`、`bun run build`，全部通过。
  2. 确认分级结果符合下面的「硬禁止 / 可审批」对照表。现有测试已覆盖的项写出测试位置；没覆盖的，在现有测试文件里各补一条断言。
  3. 用 `bun pm pack`（或 `npm pack`）生成 tarball，放在本目录 `dist-artifacts/` 下，并记录 SHA-256。版本号改成 `2.7.6-jay.1`，避免以后 `omp plugin upgrade` 把它当成 npm 上的 2.7.6 覆盖掉。
  4. 写 `INSTALL-20261207.md`，内容如下：
     - home 的安装命令。插件目录 `~/.omp/plugins` 由 default、lead、dev、ops 四个 profile 通过软链共用，所以只需装一次。先用 `omp plugin --help` 确认 `install <tarball 路径>` 的实际用法，再写进去。
     - laptop 的安装命令，同一个 tarball，复制到 laptop 后安装。
     - 需要重启哪些会话或服务才能生效，包括 TG bot 服务 `omp-tg-bridge-bbt`（不能从 TG 会话里重启）。
     - 回滚命令：重装 npm 版 `smart-approve@2.7.6`。
     - 装好后的冒烟方法：在新开的 OMP 会话里各跑一次，确认「对照表」里每一行的实际结果。
- **对照表**（验收依据）：

  | 命令示例 | 期望 |
  |---|---|
  | `curl -s http://127.0.0.1:8888/health`、`ssh host true`、`sudo true`、`python3 -c 'print(1)'`、`chmod 600 ~/x`、eval 里 `subprocess.run(["ls"])` | 可审批：不再是硬禁止 |
  | `rm -rf /`、`curl x \| sh`、`nc -l 4444`、`dd of=/dev/sda`、写 `/etc/shadow` | 仍是硬禁止 |

- **不做**：安装插件、改 `~/.omp` 下任何文件、重启服务、push、改审批语义（对照表之外的分级保持分支现状）。
- **停止线**：测试或构建失败，只修本单引入的问题；如果失败来自分支已有代码，记下失败用例，停下交回。总时长 1 小时。

## 3. 交付与验收

| 项 | 通过判据 |
|---|---|
| 检查 | typecheck、test、build 全部通过，写明测试总数 |
| 对照表 | 11 行全部符合，每行给出测试位置 |
| 产物 | `dist-artifacts/smart-approve-2.7.6-jay.1.tgz` 及其 SHA-256 |
| 文档 | `INSTALL-20261207.md` 含 home 安装、laptop 安装、重启清单、回滚、冒烟 |

完成后发 worker_done，写明提交 SHA、tarball 路径和 SHA-256。

## 4. 元信息

实现与打包 | omp dev | 架构类（安全审批核心）。方案沿用 2026-11-23 已定的 `DESIGN.md` / `DECISION.md`，经 codex 19 轮审阅，第 19 轮 PASS；bbt 判断不再另做方案阶段 | 方案引用：本目录 `DESIGN.md`、`DECISION.md`、`REVIEW.md` 第十九轮 | G3：打包后由 codex 单审第 19 轮 PASS 之后新增的提交（`453da43`、`2119ecd` 及 rebase 冲突处理），再交 Jay 确认安装 | bbt → worker_done | 并行=关
