---
name: agent-infra
description: 帮助各接入团队的执行人员在控制节点（Mac）上为本机容器或远端 Linux 执行节点核对资源、提交作业、查询状态、调整时长、撤销、取回结果和登记保留条件。遇到测试期名单、余量读不到、排队、超时、回执缺失或重试前对账也使用。
---

# Agent-Infra 作业使用说明

统一作业入口按站点总开关 `phase.json` 运行，默认处于**测试期（`trial`）**，只接收当期名单里的完整业务键。撤下的业务键走原入口，已提交的作业沿原运行号查账。

| 谁、做什么 | 测试期能不能用 |
|---|---|
| 任何人用 `check` 核对、用 `status` 查单 | 能 |
| `submit` 已登记在站点 `phase.json`（`allow`）中的试点业务键（示例：`ALPHA#101`、`ALPHA#102`） | 能，须有业务授权 |
| `submit` 未在试点名单中的其他业务键 | 不收，回「测试期，请走原入口」 |
| 远端节点开发位 | 默认关闭，由总开关与席位控制命令管理，本入口不提供开位命令 |

## 先选入口

- 只问能不能跑，用 `check`。它不占位，也不提交。规格里的 `team` 与可选 `node` 由站点 `catalog.json`（`lanes[].teams` 与 `sites`）定义，示例使用 `team-alpha` 与远端节点 `node-b`；未登记的团队名会被拒收，请先向运维管家确认站点目录配置。
- 名单按整串业务键比，区分大小写。名单读不到时按空名单处理，谁都交不进来。
- 由负责执行的人员在控制节点（Mac）上提交。先核实授权、输入、保留条件，并确认其他入口没有重复领取。已经送出但没收到答复，先按原运行号查账。不要并投、另起同一份作业或自行操作调度队列。
- **一个业务键只能交一次。** 收下以后，失败、撤销或没赶上截止，这个键都不能再用。重跑要由业务方批准新键，测试期还要请管家把新键加进名单。交的时候就被拒收的不算用掉。
- 需要 GPU、外网或宿主交互登录的任务，这个入口不支持，先问管家。

## 先试一次核对

复制下面两段到控制节点同一个终端。第一段定义命令（通过 `AGENT_INFRA_RESIDENT_ROOT` 指定站点常驻根目录，缺省为 `$HOME/.agent-infra/resident`），第二段在当前目录新建一份只供核对的规格。若有同名文件，程序会拒绝覆盖。它用虚构的业务键和授权号，不会提交作业。

```sh
agent_infra_job() {
  /usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/jobs/code/job.py" "$@"
}
```

```sh
/usr/bin/python3 -IBS - <<'PY'
import json, os, time
os.umask(0o077)
now = int(time.time())
spec = {
    "schema": "agent-infra.job/1",
    "team": "team-alpha",
    "requester": "orca_session_id:example-only",
    "key": "example-check-only",
    "run": "example-check-01",
    "authority": {"request_ref": "e10000", "business_ref": "e10001",
                  "not_before": now, "not_after": now + 7200},
    "priority": 0,
    "command": ["python3", "-IBS", "-c",
                "open('result.json','x').write('{}')"],
    "variables": {"OMP_NUM_THREADS": "1"},
    "environment": "linux-python3",
    "inputs": [],
    "outputs": [{"path": "result.json", "required": True,
                 "max_bytes": 1048576, "return": True}],
    "resources": {"cpus": 1, "memory_mib": 2048, "disk_mib": 1024, "minutes": 10},
    "node": "node-b",
    "retention": {"policy": "protect"},
    "finish_by": now + 3600,
    "not_submitted_elsewhere": True
}
with open("check-only.json", "x", encoding="utf-8") as out:
    json.dump(spec, out, indent=2)
PY
```

然后核对，再查一个不存在的单：

```sh
agent_infra_job check check-only.json
agent_infra_job status example-check-01
```

示例返回（第一条退出 0，第二条退出 2）：

```json
{"gaps": ["测试期，请走原入口"], "lane": "short", "reserved": false, "room_now": true, "site": "node-b", "state": "supported"}
{"state": "refused", "reason": "no such job here: example-check-01"}
```

`supported` 只说明规格合适、会走远端节点的 `short` 档。能不能交看 `gaps` 里有没有「测试期，请走原入口」，有没有余量看 `room_now`。请勿提交示例。

## `room_now` 怎么看

| 值 | 意思 | 怎么办 |
|---|---|---|
| `true` | 这一刻空闲核和内存够，测试期总量也没满 | 可以按授权提交。前面有别的作业时仍要排队 |
| `false` | 现在放不下 | 看 `gaps`。`idle-physical-cores` 是空闲核不够，「测试期总量不足」是等别的单归还。`gaps` 没写原因就是内存不够。等一等再核对 |
| `null` | **没量到余量**。不等于没有，也不等于有 | 看下面 |
| 没有这一项 | `state` 是 `unsupported`，这份规格跑不了 | 按 `gaps` 改规格 |

返回 `null` 时，原因在 `gaps` 最后一条：

- **`远端节点共用预约表过期或不合格，要等它刷新`**：这张表由后台每 3 分钟自动重算，业务方刷新不了。碰到了过几分钟再 `check`，还是这样就找管家。
- **`远端节点登录在等主人到 Tailscale 点一次`**：等机主完成 Tailscale SSH 二次确认后再交，看管家通知。
- **`remote node cannot be reached`**：控制节点连不上远端节点。过几分钟再 `check`，还是这样就找管家。
- **`测试期总量不足，等待归还：现在的占用读不出`**：不是满了，是算不出。找管家。
- **`not known just now` 或 `another call is at work here`**：控制节点这一刻答不上来。过一会儿再 `check`。
- **别的文字**，例如超时或 `the Mac runner gave no answer`：把整行应答发给管家。

**`null` 时交不进去。** `submit` 会当场拒收，退出 2，`reason` 写明「这一单没有收下，业务键没有用掉」和原因。恢复以后把同一份文件再交一次就行，不用换键，也不用换运行号。

`false` 不一样：量到了，现在放不下。这时 `submit` 照收，业务键随即用掉，排队等余量。来不及在 `finish_by` 前跑完的记为 `failed`，要重跑得换新键。

已经收下的单子不用重交。等的时候遇到余量读不到，会接着等，用 `status` 看 `reason`。

## 正式规格怎么填

另存为 `job.json`，按真实任务替换示例信息。字段不能缺、不能多。保留交出去的原文件和摘要。

- `key` 用项目批准的业务键（如 `ALPHA#101`）。`run` 用本次唯一运行号，8 到 80 个英文字母、数字、下划线或短横线，首字符须为字母或数字。`requester` 填实际收件对话的完整会话标识（如 `orca_session_id:…`），否则收不到回执和提醒。
- `request_ref` 和 `business_ref` 分别填真实申请和业务授权记录号，格式为 `msg_` 后接 12 位小写十六进制字符，或 `e` 后接 3 到 12 位数字。格式通过不代表已获授权。时间均为 UTC Unix 整秒。提交时须在授权期内，`finish_by` 不能晚于 `not_after`。给排队、准备和取回留时间。`priority` 取项目指定的 −100 到 100 的整数。
- `node` 选站点远端节点名（如 `node-b`）、`Mac` 或 `any`。按环境和预算自动选档。资源均用整数，时长只填 `minutes` 或 `seconds` 其中一个。仅在确定没有交给其他入口且不会并投时声明 `not_submitted_elsewhere: true`。
- `command` 是逐个参数的数组，起始目录为 `/job/out`。输入只读，临时文件写到 `/job/tmp`。每个输入形如 `{"path":"main.py","at":"Mac","source":"/绝对路径/main.py","bytes":120,"sha256":"文件的64位小写摘要"}`，用实测大小和摘要替换。程序内读 `/job/in/main.py`。Mac 输入可自动送至远端节点，Mac 容器作业要求输入已在 Mac。
- `outputs` 至少一项，路径相对 `/job/out`。仅声明的文件参与核对。勿用链接、只差大小写的文件名或互为父子路径的文件名。取回上限为每件 256 MiB、合计 1 GiB。大件用 `"return": false` 留在执行端并登记保留条件。

| 档位（参考上限，以站点 `catalog.json` 为准） | 核数 | 内存 | 磁盘 | 运行时长上限 | 示例环境 |
|---|---:|---:|---:|---|---|
| 远端节点短作业 | 4 | 24 GiB，独占评分可到 40 GiB | 16 GiB | 1800 秒 | `linux-python3`、`batch-solver`、`score-example` |
| 远端节点长作业 | 4 | 15 GiB | 16 GiB | 1380 分钟（23 小时） | `linux-python3`、`batch-solver` |
| Mac 容器 | 1 | 1 GiB | 4 GiB | 240 分钟 | `mac-linux-python3`（Linux arm64，仅 Python 标准库） |

- 远端短作业超过 24576 MiB 只允许评分环境独占。主锁须持有到进程退出。起跑前须有至少 80 GiB 可用内存和 3 GiB 空闲交换空间，短票、长票、开发位和原入口均无在跑、销账或预约作业。按申报量核对目标盘，外部错峰要求仍生效。
- 1800 秒短票另需预留 160 秒用于开场、停机和归还。批准、凭据、错峰和续期窗口须覆盖全程。磁盘超过 4096 MiB 或时间超过 1260 秒时须在最早可能续期前归还，窗口不够则留在本地队列。示例环境使用合成锁标识，现场按站点清单配置。
- 测试期的远端节点短作业、长作业和开发位默认共享试点总预算（例如合计最多 4 个物理核、16 GiB，具体以站点策略为准）。总量已满或读不清时，新单等候，在跑任务继续。
- 若站点启用了可选的外部重任务错峰插件（`external-peer-clearance`），远端节点作业申请 16 GiB 或更多内存（或峰值不可预期）时，须先登记覆盖到作业归还时刻的外部空档证明；缺少时 `gaps` 会列出对应错峰项和所需覆盖截止时刻，请联系管家。峰值已实测确认够用时才填 16383 MiB 以内，峰值不明时不得靠少填 1 MiB 绕过。
- 短作业的命令固定晚 3 秒才起，这 3 秒算在申请的时长里，请多申请几秒。
- 长作业的 `/job/tmp` 最多占申请内存的四分之一。三档均禁用交换空间，不提供 GPU 和外网。

## 按需执行一条命令

**远端节点 Tailscale SSH 登录过期、机主尚未二次确认时，发往远端节点的新作业交不进去**，看管家通知。已经收下的原地等，已经在跑的不受影响，Mac 容器作业照常。

先把 `RUN` 设成正式规格中的运行号，例如在同一终端执行 `RUN=$(/usr/bin/python3 -IBS -c 'import json; print(json.load(open("job.json"))["run"])')`。下表是独立操作。仅在已获对应业务授权时执行提交或变更。

| 操作 | 在控制节点上运行 | 如何判断 |
|---|---|---|
| 核对 | `agent_infra_job check job.json` | 查档位、当前余量和限制。咨询不占位。 |
| 提交 | `agent_infra_job submit job.json` | 保存回传的 `key`、`run` 和 `state`。同键同字节再交返回原单，换内容会被拒绝。 |
| 查询 | `agent_infra_job status "$RUN"` | 看 `reason`、`job`、`started_at`、`stops_at` 和 `finish_by`。等空位时看 `waiting`：`gaps` 是缺什么，`at` 是什么时候核的，`cutoff` 是这张票的截止秒；`login` 为 true 是在等登录，这一轮没核到。 |
| 调整 | `agent_infra_job extend "$RUN" --minutes 12` | 将总时长改为 12 分钟。也可用 `--finish-by` 指定新的 UTC 截止秒，两项可合用。交给执行端后即锁定，不能换档或超过授权期。 |
| 撤销 | `agent_infra_job cancel "$RUN"` | 仅限尚未启动、尚未进入启动流程的单。再查到 `cancelled` 才算撤销。长票可能仍占队列至起跑窗结束，最长 15 分钟。 |
| 取回 | `agent_infra_job fetch "$RUN"` | 确认 `state=returned`，按 `outputs` 和 `folder` 验收。远端节点回传文件在该目录的 `files/`，日志为 `job.log`。Mac 作业直接看该目录。 |
| 保留 | `agent_infra_job retention "$RUN"` 或 `agent_infra_job retention "$RUN" retention.json` | 前者查看，后者按单个策略对象登记。核 `registered` 和 `deleted=false`，不会删除文件。 |

保留策略文件可直接写 `{"policy":"protect"}`。另有可回收 `disposable`、实测空间紧张才可回收 `on_pressure` 和限期保留 `{"policy":"after_days","days":7,"starts_at":"business-accepted"}`。天数为 1 到 3650，起算可选业务验收或 `terminal-and-last-write`（终态和最后写入中较晚者）。原始资料、保留条件不明或依赖未解除时继续保护。不同产物条件不同时另附项目清单给管家。

## 进度、回执和异常

- 正常应答为一行 JSON。退出 0 也要核状态。`waiting` 等余量，`held`、`queued` 在排队或确认提交，`running` 才是在跑。`returned`、`failed`、`cancelled`、`withdrawn` 是终态。`withdrawn` 是退回测试期时撤回了还没起跑的单，不算失败，要跑就换新的 `key` 和 `run` 重新提交。提交后后台推进，无需手工启动执行程序。
- **起跑后不能加时长。** 仅远端节点长作业会在进入到期提醒窗口时尝试提醒一次。窗口从到期前 20 至 60 分钟开始，具体提前量随时长变化。短作业和 Mac 容器作业没有这条提醒。按 `status` 给出的 `save_checkpoint_before` 提前保存检查点，勿等消息才保存。未确认变更时沿用原截止。
- 回执和提醒看 `requester` 指向的对话。回执可合并送达。先用 `status` 核用量和结果，缺测记未知。控制节点上可查远端作业回执原件 `${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/jobs/runs/<运行号>/receipt.json`。Mac 容器作业的 `folder` 是个链接，回执原件在它指向的目录的上一级。原件含任务信息，勿粘贴全文。
- 退出 2 先读 `reason`、`refused` 和 `gaps`。应答中断、查不到原单、摘要不符、没有回执或需要重跑，保留原件并交管家核账。不能靠改名绕过查重。
- 在协调对话中联系运维管家时，给出团队、业务键、运行号、已知调度号、UTC 时间、操作、脱敏报错和要保护的产物。咨询用 `question`，已授权办理用 `handoff`。不要发送凭据、原始日志或业务正文。
