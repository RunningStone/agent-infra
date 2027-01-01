# 开发 slot 和 takt

远端执行节点上有开发任务时可开启一个受控开发位，最多三个开发任务步骤同时复用，空闲满 30 分钟自动归还。步骤内的测试和构建命令由 `takt` 按实际余量排队。席位资源由 HTCondor 长票分配，本页说明席位内部的隔离与调度程序（位于 `runtime/dev-slot/switch/` 与 `runtime/dev-slot/smoke/`）。

**装完默认全关：不接单，看门服务不启动，不占核和内存。** 宿主机原有常驻 Runner 不受影响。

测试期仅对站点 `phase.json` 登记的试点工单开放（示例：`ALPHA#101`、`ALPHA#102`），由人工按授权开位。**与批处理作业争抢资源时，开发位优先让路：** 整机可用内存触发阈值时按[回收规则](dev-slot-seat.md#什么时候收)自动停收或收位；若批处理任务只差开发位占用的资源，值守按[让位步骤](dev-slot-seat.md#批处理任务等开发位让位)停收归还。

## 上限

| 范围 | CPU | 内存 | 其他 |
|---|---|---|---|
| 整个开发位 | [按票现挑的四个物理整核](dev-slot-seat.md)，连同胞线程共 8 个逻辑线程 | 16 GiB，无 swap | 2048 个进程，最多 3 个并发步骤 |
| 单条试跑命令 | 4 | 6 GiB，超限只停这一条 | 1024 个进程，最长 1 小时 |
| 全部试跑合起来 | 同整个开发位 | 14 GiB | |
| Agent 与未走试跑的命令合计 | 同整个开发位 | 14 GiB | |

内存上限均由 Linux 内核强制写在各自 cgroup 的 `memory.max` 中，不依赖任务自觉申报。**单条命令硬顶低于 16 GiB（16383 MiB），预留 2 GiB 给开关守护、`takt` 与管理进程后实际为 14336 MiB。** 配置中的单条上限若超过硬顶则拒绝开工。

命令前声明 `DEVSLOT_NEED_MIB=数字` 且超过 6 GiB 时当场拒绝并说明原因，避免跑到一半被杀。

开工前先核两件事，有一项不符即原样退出，不动任何进程和目录：

- 当前运行在指定的 systemd 用户单元内，根组里只有本看守进程，没有残留子组；
- 内存、swap、CPU 和进程数上限均已封死且不大于票面额度。

## 一条测试怎么走

1. Agent 照常执行 `pytest`、`make test` 等命令，钩子在前面注入 `devslot_run.py`，非测试命令保持不变。
2. `devslot_run.py` 在步骤沙箱内向本席位代理请求许可；代理向 `takt` 提交一个仅含固定程序和编号的占位作业（不含 Agent 命令正文）。
3. `takt` 启动占位作业后代理放行，测试仍在原沙箱内执行，代理仅将其进程移入受限子 cgroup。
4. 测试结束后原样返回退出码，并将名额归还给 `takt`。

- **原命令最多执行一次。** 每条测试编号固定，重投前先按编号核查；仅当确认一次都未启动过时才重新排队或退回原沙箱直跑。
- **内存紧张时**，`takt` 收回最晚开始的一条并返回退出码 `75`，写明“没有测试结论，不是测试失败”，不自动重跑，交由 Agent 判断。
- **刚开位时**先等 `takt` 就绪再接任务，最多等 15 秒；等待期间若收到收位指令则立即收位。
- **`takt` 开跑前不可用**或等待满 15 秒仍未就绪时，测试直接在原沙箱内运行（仍受整个开发位总 cgroup 上限约束），并在状态与回执的 `takt_late` 中记录原因；运行途中 `takt` 中断则返回 `75`。
- **被停命令若 10 秒仍未退净**，开发位立即停收，不再放行新命令，也不允许退回直跑。

## 沙箱边界

| 隔离项 | 常规 Runner 步骤 | 开发位内的步骤 |
|---|---|---|
| 步骤外层 `bwrap` 参数 | 平台基础沙箱参数 | 同一套参数，再额外遮蔽三个宿主目录 |
| `/home`、`/run`、`/data` | 只读可见 | **整体遮蔽**，仅只读挂回 `devslot.json` 白名单列出的必需工具与只读裸仓库镜像 |
| Docker 套接字 | 可按配置访问 | **完全不可见** |
| 用户和系统 D-Bus、systemd | 套接字可见 | **完全不可见** |
| cgroup 文件系统 | 只读 | 只读 |
| `takt` 端口与内部状态文件 | 无 | 完全不可见 |

白名单挂载项由站点配置的 `devslot.json`（`runner.mounts`）定义，缺任一项即拒绝开位；宿主凭据、登记文件与其他用户目录均不在挂载名单内。

## 停止与收尾

| 情况 | 做什么 | 退出码 |
|---|---|---|
| `seat.json` 不再是 `OPEN`，或过了 `accept_until` | 立即停收，在跑步骤继续，最晚到 `stop_at` 前 20 秒 | `0`；发生强制切断时为 `3` |
| `seat.json` 超过 30 秒未更新 | 暂停领取新任务，恢复更新后继续 | |
| 收到 `SIGTERM` | 立即切断，12 秒内写完回执退出 | 发生切断时为 `3` |

- **停收只挡新任务领取**，心跳、续租、事件上报、产物上传和回执收尾照常放行。
- **步骤须经平台完整确认才记为结束**；被切断的步骤保留工作区与已有回执，不自动续跑。

## 看门服务

开发位关闭期间，可选的用户服务 `devslot-watch.service` 代专用 Runner 维持心跳，每 30 秒轮询一次平台队列，有待办任务时向控制节点申请开位（只问不领，不占租约）。**该服务仅在总开关进入已交接（`handed-over`）阶段后启用**，测试期由人工开位。

它每轮先读取控制节点同步过来的[总开关副本](../integration/README.md)：非已交接状态或副本超过 15 分钟未刷新时，绝不发起自动开位申请。

## 远端节点目录布局

| 远端节点路径（由站点配置指定根目录 `<DEVSLOT_ROOT>`） | 内容 | 归还开发位时 |
|---|---|---|
| `<DEVSLOT_ROOT>/devslot/switch/` | 开关与代理程序，启动时按 `MANIFEST.sha256` 校验 | 保留 |
| `<DEVSLOT_ROOT>/devslot/takt-0.4.4/` | `takt` 二进制（AGPL-3.0，原样调用不改源码） | 保留 |
| `<DEVSLOT_ROOT>/devslot/runner/` | 专用 Runner 程序（按摘要校验投递，不入代码仓） | 保留 |
| `<DEVSLOT_ROOT>/state/takt-development/` | Runner 登记身份、报到状态与互斥锁 | **保留** |
| `<DEVSLOT_ROOT>/workspaces-takt-development/` | 任务工作区（含未提交改动） | **保留，一律不自动删除** |
| 开发位临时目录 `/tmp/devslot-*` | `takt` 运行态与内部套接字 | 清理 |

专用 Runner 首次登记由运维人工执行一次（绑定令牌从标准输入传入，仅监听本机闸门 `127.0.0.1:18190`）：

```sh
/usr/bin/python3 -IBS <DEVSLOT_ROOT>/devslot/switch/devslot.py register
```

## 核对与退回

| 检查项 | 命令（前缀 `/usr/bin/python3 -IBS <DEVSLOT_ROOT>/devslot/switch/devslot.py`） | 预期结果 |
|---|---|---|
| `takt` 安装核对 | `takt check` | 退出码 `0`，“takt 文件齐全，摘要相符” |
| Runner 二进制核对 | `runner check` | 退出码 `0`，“Runner 程序在，摘要相符” |
| 开位前整包校验 | `check` | 退出码 `0`，“文件齐全，摘要相符” |
| 看门服务状态 | `watcher state` | 测试期退出码 `1`，交接后 `0` |
| 运行中开发位状态 | 查看 `seat/io/status.json` | `phase` 为 `open`，`takt.healthy` 为 `true`，`takt.late` 为空 |

退回步骤：

1. **仅关闭 `takt`**：执行 `takt off`（可随时 `takt on` 恢复）。
2. **停止开位**：执行 `watcher off`，并在席位控制侧设为 `lane OFF`。
3. **卸载脚本**：确认席位单元未在运行后按发布备份还原开关目录，保留登记状态与工作区。卸载脚本不重载用户级 systemd。如果热修换回了席位单元，按[开发位单元更新](hotfix-install.md#开发位单元更新)在维护窗口单独核对。

## 本地沙箱冒烟

`runtime/dev-slot/smoke/` 提供替身平台与替身 Runner，可在 Linux 节点上结合真实 `takt`、`cgroup` 与 `bwrap` 执行完整隔离与并发回收冒烟：

```sh
python3 -BS runtime/dev-slot/smoke/smoke.py <包含 switch、smoke、takt 的目录> <CPU线程表> [all|cap|term] [结果目录名]
```

## 占用核对

试点名单以站点登记为准。开位和登记前重新读取常驻 Runner 的内存上限，全额预留。进程退出、控制组不可读或启用了交换空间时，新票等待，原票仍可续租和归还。最后一张票归还落账且控制组已空时，站点清除占用公告，重启后也会补做清理。

## 钩子识别和留痕

钩子按选项规则识别 env、timeout、taskset 等包装程序。`time` 和 `time -p` 保留 shell 计时，显式路径和 `env time` 按外部程序处理。脚本可以用绝对路径，也可以相对于命令的工作目录查找。钩子跟随符号链接，最多检查三层，每份正文最多 256 KiB。

Python 脚本支持直接调用 pytest 或 unittest，以及由 `subprocess` 或 `os.system` 发起的静态命令。传给 shell 或 Python 的 heredoc 和 here-string 也可识别，标准输入、普通重定向和管道照常保留。安装依赖和用 pip 打 wheel 直接跑，`python -m build` 和 `pytest --collect-only` 排队。

命令替换 `$(...)` 可在内部插入前缀。替换中可能混入标准错误时，保留原命令并记原因。反引号、进程替换、`find -exec`、`source` 和 `eval` 里的测试照原样运行，命令名由变量给出时也一样。已带运行器的命令保留原前缀，已经进试跑的进程再次调用运行器时复用当前试跑。

带有 `$'…'`、算术位运算、`case` 或函数声明的命令可能整条原样运行。`command -p`、带变量展开或复杂转义的 `env -S`、`unittest.TextTestRunner` 仍未覆盖，语法检查和 dry-run 也可能排队。

每次钩子至多发一条 `note` 给代理。发现漏改时优先报告 `missed`，并用同步钩子的 `systemMessage` 向用户显示原因。原始说明仅写入席位目录权限 0600 的 `hook-notes.json`。收位回执记录改写、漏改及实际提交数。钩子报告测试但提交为零时，写入 `seat-takt-bypass` 与 `last-test-audit.json`，告警持续一小时。

改过钩子后用 `python3 -B -m runtime.dev-slot.sync-hook --site-dir "$SITE_DIR" --private "$PRIVATE"` 同步三个角色的正文并更新两处摘要。角色由 站点运维另行发布。

离线回放读取 JSONL 或每行一条命令的文本，只把判定写到标准输出。多行 shell 命令可用 `--whole`，本地复现目录可用 `--cwd`。

```sh
python3 runtime/dev-slot/smoke/replay_hook.py 命令记录.jsonl --cwd 本地工作目录
```

在支持 cgroup v2 的独立 Linux 测试机上，以下嵌套冒烟使用真实代理、运行器和租约程序，模拟调度器立即发放租约。两层调用应复用同一次试跑。

```sh
systemd-run --user --scope --unit="devslot-hook-smoke-$$" -p Delegate=yes \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% -p TasksMax=128 \
  /usr/bin/python3 -B runtime/dev-slot/smoke/hook_nested.py
```
