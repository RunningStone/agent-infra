# 通用提交

一份标准 JSON 规格，七种操作。业务方填好规格即可核对、提交与取回产物，无需为单个任务编写调度脚本。程序按规格与站点目录配置自动选择远端节点短通道、远端节点长通道或控制节点本机容器通道。

## 怎么用

都在控制节点（Mac）上运行。下面的 `job` 代表：

```sh
/usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/jobs/code/job.py"
```

| 操作 | 命令 | 说明 |
|---|---|---|
| `check` | `job check 规格.json` | 校验规格、匹配通道并探测当前余量。只读不占位，任何人可用 |
| `submit` | `job submit 规格.json` | 正式接单。同键同字节重复提交幂等返回原单；余量读不到时当场拒收（不消耗业务键） |
| `status` | `job status RUN` | 查询当前状态、排队缺口与截止时刻 |
| `extend` | `job extend RUN --minutes 分钟 --finish-by UTC秒` | 两个参数至少给一个；仅在交付执行端之前可改，且不能超过授权有效期 |
| `cancel` | `job cancel RUN` | 仅撤销尚未起跑的单；确认调度历史零起跑且远端闸门收回后记为 `cancelled` |
| `fetch` | `job fetch RUN` | 查看经 SHA-256 摘要核验通过的产物与本地存放目录 |
| `retention` | `job retention RUN [保留.json]` | 查看或更新该单产物的保留策略，仅登记不执行删除 |

每次调用返回一行 JSON：退出码 `0` 表示受理，退出码 `2` 表示拒绝或规格不支持，原因写在 `reason`、`refused` 或 `gaps` 中。

作业生命周期状态（`state`）：`waiting`（等待余量或错峰条件）、`held` / `queued`（已入队待放行）、`running`（运行中），以及四个终态 `returned`（已取回并核验）、`failed`（失败或超时）、`cancelled`（已撤销）、`withdrawn`（总开关退回测试期时未起跑被撤回）。后台推进器每 30 秒轮询一次，提交后无需人工值守等待。

**余量不足与余量读不到严格区分：**
- `room_now` 为 `false`：成功读到节点实时资源，只是眼下放不下。此时 `submit` 正常收单并消耗业务键，进入 `waiting` 排队，若到 `finish_by` 仍未跑完则记为 `failed`。
- `room_now` 为 `null`：未能完成有效余量测量（例如远端共用预约表过期、SSH 等待机主 Tailscale 确认、网络不可达或占用账读不出）。此时 `submit` 当场拒收（退出 `2`），**业务键未被消耗**，待条件恢复后可用原规格文件原样重交。

## 规格字段要点

参考站点包中的 `jobs/example.json`（如 [config/dual-host-example/resident/jobs/example.json](../config/dual-host-example/resident/jobs/example.json)），顶层字段不能缺也不能多：

- `team` 与 `node`：必须属于站点 `catalog.json` 允许的团队与节点集合（示例：`team-alpha`、`node-b` 或 `Mac` 或 `any`）。
- `key`：业务键，区分大小写，**每个业务键只能被收下一次**；失败、撤销或撤回后重跑必须申请新业务键。
- `run`：本次唯一运行号（8–80 位字母、数字、`_`、`-`，首字符为字母或数字）。
- `requester`：接收回执与到期提醒的会话标识（如 `orca_session_id:…`）。
- `authority`：包含 `request_ref`、`business_ref`（`msg_<12位小写十六进制>` 或 `e<3-12位数字>`）及 UTC 秒级有效期 `not_before`、`not_after`。
- `command`：参数数组（非 shell 拼接字符串），初始工作目录为 `/job/out`，只读输入位于 `/job/in`，临时目录为 `/job/tmp`。
- `inputs`：逐项声明大小、64 位小写 SHA-256 摘要、所在节点与绝对路径；Mac 上的输入在 `submit` 时立即快照复制并校验摘要，远端作业随后自动传输。
- `outputs`：相对 `/job/out` 的路径、是否必需、最大字节数与是否取回控制节点（单件上限 256 MiB、总取回上限 1 GiB，超大产物设 `"return": false` 留在执行端并登记保留策略）。禁止使用软硬链接、仅大小写不同的文件名或互为父子目录的输出路径。
- `resources`：整数 `cpus`、`memory_mib`、`disk_mib`，时长二选一填 `minutes` 或 `seconds`。
- `not_submitted_elsewhere`：必须显式声明为 `true`，防止跨入口并投。

## 三档典型资源上限

具体档位与可选运行环境由站点 `catalog.json` 定义，典型双节点配置如下：

| 档位 | CPU | 内存 | 磁盘 | 最长运行时长 | 示例环境 |
|---|---:|---:|---:|---|---|
| 远端节点短作业 | 4 核 | 24 GiB，独占评分可到 40 GiB | 16 GiB | 1800 秒 | `linux-python3`、`batch-solver`、`score-example` |
| 远端节点长作业 | 4 核 | 15 GiB | 16 GiB | 最多 23 小时（随 `long_ticket.py` `MAX_WALL`） | `linux-python3`、`batch-solver` |
| Mac 本机容器 | 1 核 | 1 GiB | 4 GiB | 240 分钟 | `mac-linux-python3` |

- 三档均无外网、无 GPU、禁用 swap，只能写各自受管作业目录；长作业 `/job/tmp` 位于内存文件系统，上限为申请内存的四分之一。
- 远端短作业超过 24576 MiB 只允许评分环境独占。主锁须持有到进程退出。起跑前须有至少 80 GiB 可用内存和 3 GiB 空闲交换空间，短票、长票、开发位和原入口均无在跑、销账或预约作业。按申报量核对目标盘，外部错峰要求仍生效。
- 1800 秒短票另需预留 160 秒用于开场、停机和归还。批准、凭据、错峰和续期窗口须覆盖全程。磁盘超过 4096 MiB 或时间超过 1260 秒时须在最早可能续期前归还，窗口不够则留在本地队列。示例环境使用合成锁标识，现场按站点清单配置。
- 测试期内远端节点短作业、长作业与开发位共享 `runtime/resident/shared/trial_budget.py` 核算的试点预算；总开关交接后按 `phase-steps.json` 放开。

<a id="测试期"></a>
## 测试期与撤回重交

总开关不在、读不出或格式异常时一律按测试期、空名单处理：仅收 `phase.json`（`allow`）中列出的业务键，其余返回「测试期，请走原入口」；`check` 与 `status` 始终开放。

当总开关从已交接退回测试期时，已入队但尚未放行的远端通用单会被安全撤回并结束在 `withdrawn`（不算失败，占用全额归还）。**被撤回或主动 `cancel` 后若需重交，必须同时更换新的 `key` 和新的 `run`**。

## 回执、提醒与坏单隔离

- 每单到达终态并核实归还后自动生成回执并送达 `requester`，详见[使用回执](usage-receipts.md)。回执原件保存在 `<常驻根目录>/jobs/runs/<run>/receipt.json`。
- 远端长作业在到期前 20–60 分钟发送一次保存检查点提醒（参考 `status` 中的 `save_checkpoint_before`）。
- 若某张在途单的 `job.json` 或 `state.json` 损坏无法读取，推进器仅冻结新单放行并继续推进其余正常在途单收尾，同时将坏单写入 `jobs/attention.json` 并发出 `GenericJobUnreadable` 告警，修复文件后自动恢复，无需重启服务。

## 远端节点共用预约表

共用预约表用于记录节点上其他共存入口已承诺但尚未体现在实时内存/CPU 占用中的预留资源，由后台每 3 分钟在远端节点自动重算一次（有效期 10 分钟）：

- 预约内存按登记峰值扣除该作业已实际占用的不可回收内存；磁盘按登记值扣除（未声明磁盘的按默认保守值双盘预扣）；CPU 仅统计已预约且当前尚未跑满的空闲核。
- 若预约登记不可读、在途票据异常超时、存在未清理的旧版协调残留或网络中断，后台停止覆盖预约表；旧表 10 分钟到期后新单自动拒收（在跑作业不受影响），连续 5 分钟未刷新则触发 warning 告警。
- 值守需要人工接管时，手写未过期的预约表优先级高于自动刷新；也可在远端权威目录放置 `bookings.hold` 暂停自动刷新（暂停满 5 分钟会发出提醒以防遗忘）。

### 退回旧版以后由人出表

若退回到尚未启用后台自动刷新的历史版本，可由值守在控制节点仓库检出目录运行 `runtime/recovery/remote_bookings.py` 手工核算并签发 10 分钟预约表：

```sh
/usr/bin/python3 -IBS runtime/recovery/remote_bookings.py                  # 只读试算并打印各项扣减明细
/usr/bin/python3 -IBS runtime/recovery/remote_bookings.py --go <放行记录号> # 持锁重算并原子写入远端预约表
```

退出 `0` 表示成功或 3 分钟内刚刷新无需重写；退出 `10` 表示触发安全拒写条件；退出 `20` 表示通信或执行异常。

## 大内存票的外部错峰空档证明

当站点启用了可选的外部高内存错峰钩子（`runtime/resident/remote/eval-long/code/external_cfd.py` 参数化插件）时，远端节点申请 16384 MiB 及以上内存（或峰值不可预期）的长短票在核对与起跑前均须具备两项条件：

1. **有效的当次外部空档证明**：覆盖时间从当前时刻一直延续至本票验退归还截止时刻（单次最长不超过 24 小时）；
2. **前序重任务已实退**：长短通道中前序 16 GiB 及以上票据均已生成并验过归还回执 `returned.json`（由 `given_back.py` 统一核验原生队列退场、远端闸门关闭与槽位清空），且外部共存入口无未销账的 16 GiB+ 任务。

缺少空档证明或前序重任务未退时，未提交的 `check` 会提示对应错峰缺口与所需覆盖截止时刻；已锁定入队的票原地等候（不重投、不额外消耗起跑次数）。

对于跨版本升级前遗留或中途异常中断、缺少 `returned.json` 的旧短票，值守可在核清队列历史已结束、闸门关闭且无残留进程/容器后，使用 `runtime/resident/short-lane/give_back.py` 补签归还回执：

```sh
/usr/bin/python3 -IBS runtime/resident/short-lane/give_back.py <票号>                  # 只读核查证据是否齐全
/usr/bin/python3 -IBS runtime/resident/short-lane/give_back.py <票号> --go <放行记录号> # 复核证据后写入人工补签回执
```

在执行跨版本安装前，也可通过只读命令预检远端 16 GiB+ 历史票据的归还状态：

```sh
ssh <远端节点> /usr/bin/python3 -IBS - check --before < runtime/resident/remote/eval-long/code/given_back.py
```

## 部署与核验

统一提交组件随站点包 `install-steps.json` 中 `item05-` 系列步骤安装与倒序退回（涵盖双端文件投递、长短通道通用工作流策略注册、短命令自检、控制节点账本目录初始化与后台推进器加载），装退均不删除既有作业记录、输入快照与产物。

安装后只读自检命令（退出 `0` 即正常）：

```sh
/usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/jobs/code/setup.py" policy-check
/usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/jobs/code/setup.py" worker-check    # 仅控制节点
/usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/jobs/code/setup.py" selftest-check  # 仅远端节点（自检后 1 小时内）
```

## 远端产物

测试期按站点当前名单逐字匹配业务键。远端短票、长票已声明的输出可按[存储清理](storage.md#通用作业产物)回收。要求取回的输出须有本地副本并核准摘要。示例中 `job status`、`job fetch` 和 `job retention` 的 `nodeb_cleanup` 字段给出 UTC 时间、路径、件数和字节数。本地副本仍可取用。
