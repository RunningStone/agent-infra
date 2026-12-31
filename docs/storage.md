# 受管存储预览与回收

## 范围和默认策略

受管存储治理模块（`integration/storage.py`、`integration/storage_inventory.py`、`integration/storage_schedule.py` 与 `runtime/storage/launch.py`）通过各节点独立的 `site.json` 驱动（参考双机示例 [config/dual-host-example/storage/](../config/dual-host-example/storage/node-a.json)）：

- 控制节点（如 `Mac` / `node-a`）默认仅生成只读候选清理清单（`execute_enabled: false`），不自动删除文件。
- 远端执行节点（如 `node-b`）仅在 `site.json` 显式开启 `execute_enabled: true` 且配置了结构完整的 `auto_cleanup_approval` 批准记录时，才允许对本账号受管根下作业已退净、明确标注为 `disposable` 或已满 `after_days` 期限的普通文件执行自动回收。

控制节点的用户级定时任务每 300 秒检查双端目标盘：在首次运行、UTC 日期切换或任一节点磁盘进入空间压力状态时生成一份只读预览报告；开启自动清理的远端节点每个 UTC 日在日常预览成功后至多执行一轮自动清理。预览或清理异常写入 `reports/health.json`，由健康检查触发 `ComputeStoragePreviewFailed` 告警。单端通信故障不阻断另一端预览。也可在对应节点的存储程序目录手工触发事件预览：

```sh
/usr/bin/python3 -B -m integration.storage preview --trigger event
```

默认空间压力阈值：控制节点参考 [deploy/tools.env](../deploy/tools.env) 的最低可用空间（如 20 GiB），远端节点参考 `site.json` 配置的分区使用率上限（如 `used_percent: 75`），均对受管目录就地调用 `statvfs` 实测。扫描严格限制在 `site.json` 的 `roots` 内，绝不跨越符号链接、挂载点或非本账号属主目录，且自动排除 `site.json` 中 `private_exclude_terms` 声明的私有工作区与隐藏敏感目录。

若某些目录因操作系统后台隐私权限（如 macOS 后台任务不可读“文稿”目录）暂不纳入定时任务扫描，可在 `site.json` 的 `uncovered` 中登记路径与原因；每轮报告、`health.json` 与 `launch.py verify` 均会透明列出未覆盖目录。需要人工在终端查看目录元数据分布时，可运行只读盘点工具（不读文件正文，可回收量固定记为零）：

```sh
python3 -B -m integration.storage_inventory <节点名> <已核准受管根路径>
```

## 登记与保留判定

每个作业私有根（`0700`）按 [新项目产物保留规则](RULEs/ARTIFACT_RETENTION_RULE.md) 放置 `retention.json`，由 [retention/v1](../integration/contracts/retention.py) 校验格式、相对路径合法性与重叠冲突；同时结合运维侧汇总的独立运行终态登记 `registry.json`（`0600`），仅当节点、项目、作业号、绝对受管根四者完全一致且作业已达终态、无未解除依赖时才进入候选筛选。无独立登记时日常预览仅输出有界元数据样本（前 30 条），全部文件按保护处理。

示意图式（真实登记文件保存在仓库外运行目录）：

```json
{
  "version": 1,
  "projects": {"demo": {"policy": "after_days", "days": 3}},
  "jobs": [{
    "node": "node-a", "project": "demo", "job_id": "run-1",
    "root": "/srv/agent-infra/outputs/run-1", "worker": "demo-worker",
    "directories": [{"path": "logs", "policy": "after_days", "days": 3}],
    "rule": {"policy": "after_days", "days": 3}, "dedicated_dirs": [],
    "state": "completed", "terminal_utc": "2026-12-01T00:00:00Z",
    "complete": true, "root_verified": true, "fetched": true,
    "in_use": false, "dependencies": [],
    "files": [{
      "path": "logs/run.log", "kind": "log", "in_use": false,
      "anchored": false, "referenced": false, "dependencies": [],
      "other_retention_cleared": true
    }]
  }]
}
```

判定硬规则：

- 仅允许回收 `temporary`、`cache`、`log`、`intermediate`、`rebuildable` 五类文件；源码、个人资料、原始输入、未取回交付物或存在未解除依赖的条目一律保护。
- 遇到策略冲突、缺标、大小写同名别名、软硬链接、路径越界或 `lsof` 检测到仍有打开句柄时一律跳过；只处置本账号普通文件，不递归删除目录。
- `after_days` 从作业终态、文件最后修改时间及可选里程碑时刻的最大值起算（每满 86,400 秒计 1 天）。
- 单个登记根超过 20,000 个入口时整根保护。

## 自动清理与审计回执

开启自动清理的节点通过 `/usr/bin/python3 -B -m integration.storage auto-clean` 当场重新预览后再逐件隔离复核并回收（`on_pressure` 条目不纳入日常自动清理）。单轮上限 20 件、累计上限 10 GiB、总时限 150 秒，并由互斥锁保证同一时刻至多运行一轮。若上一轮中断留下未结案的回执或隔离件，后续自动清理立即停手并报告回执目录名，等待人工核对，严禁自动重放。

- 执行端在 `auto-receipt-*/` 下持久化保存 `preview.json`、`journal.jsonl` 和 `receipt.json`；
- 控制节点在 `reports/<节点>-cleanup-<UTC日期>.json` 与 `reports/health.json` 中记录最近一次清理摘要。需要暂停自动清理时，将该节点 `site.json` 的 `execute_enabled` 设为 `false` 即可。

## 机主签名具名回收

人工执行单次清理清单时，须由机主使用独立维护的 `owner.allowed_signers` 公钥、在 OpenSSH 命名空间 `agent-infra-storage` 下对完整报告摘要（`sha256:<64位十六进制>\n`）生成一次性签名 `<64位摘要>.sig`。仅当原预览清单、摘要、有效签名与节点 `execute_enabled: true` 四者齐备时，才可在该节点存储目录执行：

```sh
python3 -B -m integration.storage execute --plan <原预览清单> --digest <完整摘要>
```

## 部署核验与离线沙箱测试

双端存储治理目录权限为 `0700`、受管文件权限为 `0600`；控制节点另加载 `local.agent-infra.storage-preview.plist` 定时任务。只读核验命令：

1. 双端在各自存储目录执行 `/usr/bin/python3 -B -m integration.storage check`，核对节点配置与开关合法性；
2. 控制节点在存储目录执行 `/usr/bin/python3 -B -m integration.storage_schedule check`，并在引擎仓库根目录执行 `/usr/bin/python3 -B runtime/storage/launch.py verify` 核实定时任务加载状态与最近 15 分钟执行结果（更新配置后可先执行 `launch.py apply` 触发一轮即时预览；卸载退回执行 `launch.py undo` 与 `restored`）。

离线沙箱全流程回归（纯本地临时目录、合成 Ed25519 测试密钥与替身命令，无网络与宿主机副作用）：

```sh
/bin/sh tests/storage-sandbox.sh -v
```

## 通用作业产物

两端随存储程序安装 `integration/storage_jobs.py`。自动清理必须在批准的节点执行，批准编号和日期须分别匹配 `AUTO_CLEANUP_ITEM` 和 `AUTO_CLEANUP_DATE`。站点变量 `STORAGE_NODE` 与 `STORAGE_JOB_NODE` 分别指定清理节点和调度节点，`JOB_CLEANUP_ITEM` 与 `JOB_CLEANUP_DATE` 锁定本次批准。执行端的 `generic_cleanup_approval` 还须精确匹配 `declared-command`、长短两档、`declared-outputs` 和两种策略。控制端保持只读。先暂停自动清理，更新两端程序与配置，核对 `integration.storage check`、试运行和回执，再恢复原开关。

每日从签发件、提交件和终态归还回执确认身份，核对容器、进程和占用账。只处理已声明且没有打开的普通文件。运行记录、未声明文件、链接和任何证据不全的文件都保留。旧登记不得与通用作业根重叠。短票从运行目录的 `stage/out/job` 读产物，长票按工作目录定位。清理前沿现有 SSH 会话询问控制端，采用最新保留条件，取回项还要核对回执、两端大小和摘要。

`disposable` 可按以上条件回收。`after_days` 从终态和末次写入中较晚的时刻算整天。按业务验收起算但缺少验收时刻的文件继续保留。`protect` 和 `on_pressure` 不参加日常清理。

许可问答最多 10 秒，执行端自发起起保留 15 秒，控制端发出许可后保护 20 秒。逐件隔离，复核身份、占用和开关。许可过期或核对不通过时仅在原路径空闲且内容未变的情况下放回。否则保留隔离件并停下待核。失联后从原回执补记结果，不重放清理。

离线回归可运行 `sh tests/remote-storage-sandbox.sh`。脚本只在临时目录创建合成文件，使用本机 `lsof` 和调度、容器及 SSH 替身。
