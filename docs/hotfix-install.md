# 热修安装：只换两个标签之间不同的文件

双节点常驻程序的日常版本升级与热修统一通过 `integration.hotfix` 执行（版本规范见 [RELEASING.md](RELEASING.md)）。只在控制节点（Mac）上运行一条命令，远端执行节点那一半由控制节点自动投递、事务化执行并等待核验结果。所有待换文件与 SHA-256 摘要均从新旧两个不可变 Git 标签离线渲染比对得出，绝不手工抄写。

涉及新增执行容器定义、基础续期封签树或底层策略结构变更时，`prepare` 会在预检阶段直接拒绝并列出具体文件，不会改动线上任何字节。

| 模块 | 职责 |
|---|---|
| `integration/hotfix.py` | 离线渲染新旧标签组合并比对差异表，暂停收单，编排双端停服与替换先后，负责控制节点文件替换与回退 |
| `runtime/hotfix/remote_apply.py` | 远端执行节点事务化文件替换与服务启停执行器，由 `integration.hotfix` 自动投递调用，不单独手工运行 |

## 标准步骤

`SITE_DIR` 是外部私有站点配置包目录（其上层 `ENGINE.lock` 锁定当前引擎标签），`PRIVATE` 是仓库外权限为 `0600` 的私有变量文件，`OLD` 是线上正在运行的旧标签（使用独立私有配置仓时可用 `--ops-from <旧站点标签>`），`OUT` 是仓库外尚未存在的新安装包输出路径。

```bash
hot=(python3 -B -m integration.hotfix --site-dir "$SITE_DIR")
"${hot[@]}" prepare --private "$PRIVATE" --from "$OLD" --out "$OUT"
"${hot[@]}" check   --private "$PRIVATE" --out "$OUT"
"${hot[@]}" apply   --private "$PRIVATE" --out "$OUT"
```

- **一键退回**：`"${hot[@]}" back --private "$PRIVATE" --out "$OUT"`。
- 末行输出「两端都装好了」且退出码为 `0` 才算完成；其他情况末行会明确打印控制节点当前版本、远端节点执行进度以及收单是否已重新放开。
- `OUT` 目录含本次差分表与替换前逐件备份，必须保留到下一版稳定运行后再归档清理；删掉 `OUT` 将无法执行自动 `back`。
- 装完后再执行一次双端全量逐字节只读核对：

  ```bash
  python3 -B -m integration.resident check \
    --site-dir "$SITE_DIR" \
    --private "$PRIVATE" \
    --against release \
    --place "renewal=<现行续期目录>"
  ```

  现行续期目录可从控制节点的续期 LaunchAgent `ProgramArguments` 自动读取：

  ```bash
  /usr/bin/python3 -IBSc 'import pathlib, plistlib; p = next(x for x in sorted((pathlib.Path.home()/"Library/LaunchAgents").glob("*.production-identity-window.plist")) if x.name[0] != "."); print(pathlib.Path(next(a for a in plistlib.loads(p.read_bytes())["ProgramArguments"] if a.endswith("/release/continuity/window-rotation.py"))).parents[1])'
  ```

## 开发位单元更新

从 2.2.5 升到 2.2.8 时，先暂停收单并确认没有开着的开发位。双仓在 `prepare` 时同时传入 `--from "$OLD" --ops-from "$OLD_OPS_TAG"`。清单的 `seat_unit_place` 指向安装 `lf-dev-seat.service` 的位置。热修只为该文件开放单元更新，限额片段和站点服务单元仍需另行审查。

1. 按标准步骤安装。站点程序会更新行令中的 `box_unit_sha256`。开发位单元尚待重载时，只有确认席位空闲、站点服务单元已读入，才能启动站点服务。热修程序不会自动重载用户级 systemd。
2. 在远端管理用户会话运行 `systemctl --user show lf-dev-seat.service --property=NeedDaemonReload`。若为 `yes`，维护人员须在获批窗口执行 `systemctl --user daemon-reload`。此操作也会重读其他用户单元，须核对常驻进程及其资源限制。
3. 从新标签只读核对远端。将 `REMOTE` 设为清单中席位单元所在的节点名。命令同时核对文件、权限、加载路径、重载状态和 CPU 绑定设置。

```sh
python3 -B -m integration.resident check --site-dir "$SITE_DIR" --private "$PRIVATE" \
  --against release --host "$REMOTE" --seat-unit --place "renewal=$RENEWAL"
```

回退也要先收完开发位，用原 `OUT` 执行 `back`。重新检查单元是否待重载，按需在维护窗口重载，再从旧标签执行原有的 `check --against release`。旧单元可能带固定核号，不能套用新版无固定绑定的验收条件。

## 常用装后运维动作

### 调整测试期试点业务键名单

线上已存在的总开关状态文件 `phase.json` 不会被新版安装覆盖。若需增删测试期允许进入统一作业入口的试点业务键，在控制节点运行：

```bash
python3 -B -m integration.phase --site-dir "$SITE_DIR" show
python3 -B -m integration.phase --site-dir "$SITE_DIR" drop 'ALPHA#100'
python3 -B -m integration.phase --site-dir "$SITE_DIR" allow 'ALPHA#101'
python3 -B -m integration.phase --site-dir "$SITE_DIR" show
```

- `drop` 会在共享提交锁内核查该业务键无任何未收尾在途票据后才移除（退出 `0`）；若仍有在途单则退出 `2` 并列出票号，名单原样不变，严禁手工编辑 `phase.json`。

### 开本机网页端口

需要更新或启用只绑定 `127.0.0.1` 的本机网页代理端口（默认 `18760` Grafana 与告警入口、`18761` Akmatori 只读浏览与网页登录）时，在控制节点从当前标签检出运行：

```bash
python3 -B runtime/proxy/recreate.py --site-dir "$SITE_DIR" apply
```

`recreate.py` 会在重建前后强制校验容器内 `/auth/users` 凭据摘要与外部 `web-auth` 凭据卷绑定 100% 不变（绝不重置既有自定义账号与口令），并依次核验以下三项，全部通过才退出 `0`（失败时自动按备份定义回退并报告）：

1. `proxy` 容器健康，`18760->8080` 和 `18761->8081` 仅绑定在 `127.0.0.1`；
2. `http://127.0.0.1:18760/ops/` 与 `http://127.0.0.1:18761/` 无凭据访问均返回 `401`（带 Basic 认证头），错误 `Host` 或跨源 `Origin` 返回 `403`，`18761` 的 `/webhook`、`/mcp`、`/setup`、`/auth/setup` 及 `/api/` 写方法均返回 `403`；
3. 容器内 `8099` 指标端口的 `/healthz`、`/resident`、`/pool`、`/scratch` 均返回 `200`。

需要回退代理容器定义时执行 `python3 -B runtime/proxy/recreate.py --site-dir "$SITE_DIR" back`。

### 核销每日运维容器额度账

重建 `proxy`、`akmatori-api` 或宿主机重启后，受每日重启额度账跟踪的容器实例 ID 可能变化。可在控制节点先只读查看再按放行记录号核销：

```bash
python3 -B runtime/recovery/akmatori_budget_settle.py --site-dir "$SITE_DIR" look
python3 -B runtime/recovery/akmatori_budget_settle.py --site-dir "$SITE_DIR" settle --go "$GO" --reason "重建 proxy"
```

## 执行先后与故障自愈

1. **停住收单**：当变更涉及需停服目录时，先停通用提交后台轮询、开发位驱动与统一监督器，锁住接单入口（续期程序照常运行）；若仅变更无需停服的监控规则或静态配置，则不停收单直接热换。
2. **复核无在途作业**：队列、长短票、通用作业、全部执行槽位与开发位均为空，且距下次凭据续期大于 20 分钟；否则立即照原样放开收单并退出。
3. **先装远端节点，再装控制节点**（退回 `back` 时严格相反：先退控制节点，再退远端节点）。
4. **恢复服务并统一放开收单**，输出各步耗时与总停收时长。

| 异常情形 | 脚本自动处置 |
|---|---|
| 停收前任意预检不通过 | 不停服、不改任何文件，直接拒绝 |
| 停收后任一步失败或收到 `SIGTERM`/`SIGINT` | 自动按原备份退回双端并放开收单，退出 `1` |
| 远端节点 SSH 中途断线 | 远端半部在独立单元内继续执行完；控制节点最多等 3 分钟，超时则先恢复本机并提示待登录恢复后重跑 `apply` 或 `back` 对齐 |
| 停收超过耗时硬顶 | 总窗口上限 15 分钟；满 10 分钟不再推进新步骤，预留剩余时间完成自动退回与放开 |
| 进程被 `SIGKILL` 强杀 | 备份目录留有唯一停收标记 `held.json`；立即重跑原 `apply` 或 `back` 均可识别该标记并接着完成或安全退回放开 |

## 各目录替换时的停服粒度

| 变更目标 | 停服与重载方式 |
|---|---|
| 控制节点监督器目录（含开发位驱动）与短通道代码 | 暂停收单，换完重启对应常驻进程 |
| `rules.yml`、`overview.json` | 原地原子改写，容器不重启；Prometheus 热重载一次，Grafana 自动重读 |
| `proxy.conf` | 原地原子改写，容器不重启；`nginx -t` 校验通过后平滑 `reload` |
| 控制节点存储预览 | 不停收单，换完通过 `runtime/storage/launch.py` 复核最近一轮结果 |
| 远端节点站点服务、席位与长短通道代码 | 暂停收单；远端先停站点服务，换完重算本地封签文件后再拉起 |
| 远端执行容器只读挂载脚本（不含启动期配置 `ep.conf`） | 容器不重启；仅在全部槽位空闲时原子替换 |
| 远端开发位开关目录 `devslot/switch` | 若看门服务原处于开启状态则先停、换完恢复开启；原关闭则保持关闭 |

若需要退回到不具备后台预约表自动刷新的早期版本，退回前须先确认无未收尾短票、无限时预算放开状态，并在退回完成后按 [通用提交](generic-submit.md#退回旧版以后由人出表) 手工签发远端共用预约表。

## 2.3.3 双仓升级

从上一对已安装标签生成差异。先按站点记录收回开发位和在途作业，保留旧标签渲染所需的私有变量。使用标准步骤换件，重启开发位驱动与监督器，重载监控规则。角色文件只允许按清单更新 `agents.json`、`platform-cutover.py` 和 `routing.json`。平台角色由站点另行发布。重建容器无需列入本次升级。

虚拟机转发由独立脚本管理。设置 `AGENT_INFRA_SITE_DIR` 指向已锁定站点，再依次运行以下命令。准备阶段校验旧版摘要、网络和调查状态，安装后核对服务、监听及代理端健康。未就绪时限时重试，错误状态码立即失败。失败时先检查退回读数和完整错误输出，再决定是否复用原备份。

```sh
python3 -B runtime/akmatori-relay/install.py prepare
python3 -B runtime/akmatori-relay/install.py check --before
python3 -B runtime/akmatori-relay/install.py apply
python3 -B runtime/akmatori-relay/install.py check
```

装完核对两端文件、健康状态、试点名单和总开关。交接另需一次性授权。退回前先完成 `back-to-trial`，用原安装包退回。转发单独运行 `install.py back`。回退到不能自动换记席位令的版本时，从已恢复和激活的安装重新计算摘要。使用新版工具，先以 `--from` 指定退回前的摘要，只读核对，再按授权换记。核对队列和席位可用性后才恢复接单。

```sh
python3 -IBS runtime/recovery/seat_order_identity.py --site-dir "$SITE_DIR" --from "$FROM"
python3 -IBS runtime/recovery/seat_order_identity.py --site-dir "$SITE_DIR" --from "$FROM" --go "$GO"
```

## v2.3.4 从 v2.3.3 装

把 `OLD` 设为 `v2.3.3`，双仓另传 `--ops-from "$OLD_OPS_TAG"`，沿用同一份私有值文件。装退都要停收单。等两端已进原生队列的作业归还、开发位收完，再按下文执行 `prepare`、`check`、`apply`。只在 Mac 侧排队的旧票可以留下，恢复接单后按原号继续。Mac 在原 Submit 队列空闲时重载并读回 HOLD 上限 1960 秒（1800 秒加 160 秒）。

Mac 重启统一监督器和开发位驱动，恢复通用提交后重载告警与探针。远端重启站点服务并重写封签，同时更新开关包、席位令与两端摘要，管理账保留计数。执行容器和原生槽位沿用原配置。新增销账超时和测试绕过运行器告警，转发名单不变。

平台角色由站点另行发布，热修更新本地角色和路由。

新短票进队列前须比整段占用多留 60 秒。余量不足时，`check` 和 `submit` 都报最晚提交时刻并返回 `waiting`，业务键可继续使用。60 秒余量只用于新票提交。

点名短票申报磁盘超过 4096 MiB 或时长超过 1260 秒时，整段占用须在最早可能续期前 300 秒结束。新票在这条截止前仍需留出 60 秒提交余量。等待时以入口报出的最晚提交时刻为准。若从未放行的 Held 票已来不及在截止前完成，入口会在续期前按原号撤回并留下零启动凭据。

v2.3.4 装好后，`integration.cutover` 的整版切换仍按旧 HOLD 上限验 `idle` 和 `original_gates`，因此会拒绝。热修和交接照常使用各自的检查。

已独立安装评分票册时照常运行 `prepare`、`check`、`apply` 和 `back`。两端以现用策略为底，只换 `declared-command` 的模块摘要并重算策略校验和。评分工作流、票册、重跑表和 kit 由评分票册工具核对。装后运行 `resident check` 时，远端评分模块的 内容差异由[评分票册核对](score-tickets.md)确认。

退回前让超过旧短档上限的排队票完成或取消。旧短档上限为 24576 MiB 内存、4096 MiB 磁盘、1040 秒。远端节点已签发但未开场的 16 GiB 及以上票须先结束，或等起跑权限到期。收完作业后用原 `OUT` 执行 `back`，再核两端健康、HOLD 上限 1200 秒及原有告警。通用作业摘要回到 v2.3.3，评分票册继续用原来的版本。若原入口还有等销账的登记，按退回后的预约核对结果处理。

两端按标签生成的表逐项核对。核对旧基线时仅允许由[评分票册](score-tickets.md)独立管理的模块在同一目标上出现内容变化，缺件、权限或其他差异均拒绝。换件前后都要读回通用作业策略和时限，保留现行评分摘要。现场文件名、封存目录和两端的具体数量见站点包。
