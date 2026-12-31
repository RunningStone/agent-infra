# 契约

别的系统和 Agent-Infra 打交道，只依赖这里登记的内容。契约有自己的版本，和仓库版本互不影响：加字段不升版本，改含义或删字段要升。

| 契约 | 版本 | 谁写 | 谁读 | 校验 |
|---|---|---|---|---|
| 分配账 | allocation/v1 | 预算脚本 | 接单、预算巡检 | [allocation.py](contracts/allocation.py) |
| 节点与指标 | metrics/v1 | 提交端的 `collect.py` | Prometheus、看板、告警规则 | [metrics.py](contracts/metrics.py) |
| 告警事件 | alerts/v1 | Alertmanager | Akmatori | [alerts.py](contracts/alerts.py) |
| 保留清单 | retention/v1 | 每个项目的 worker | 清理预览 | [retention.py](contracts/retention.py) |
| 总开关 | agent-infra.phase/1 | 只有 `integration.phase` 这条命令 | 统一入口、开发位、开发平台停领 | [phase.py](phase.py) |

字段、单位和含义写在各文件开头。正反样例在 [contracts/samples/](contracts/samples/)。校验一个文件：

```sh
python3 -m integration.contracts.allocation 文件.json
```

校验只回答格式和算术对不对。它不改账，不发告警，也不删任何东西。

分配账和申请分别使用 `agent-infra-node-allocation/v1` 和 `agent-infra-pending-workload/v1`。远端常驻指标使用 `ci_remote_*`。校验器也识别旧版带编号的 CI 命名空间和节点指标名。

## 站点选择与离线渲染

`cli/agent-infra` 默认读取部署目录的 `local.env`，没有指定站点时使用内置 `single-host`。双节点命令优先查找旧版内置双机包，拆分后回退到 `config/dual-host-example`。两类命令都接受 `--site-dir`，它的优先级高于 `AGENT_INFRA_SITE_DIR`。目录名必须和 `local.env` 中的 `SITE` 一致。

```sh
cli/agent-infra render --home "$HOME_DIR" --out "$OUT/single"
cli/agent-infra --site-dir "$SITE_DIR" render --home "$HOME_DIR" --out "$OUT/site" monitoring proxy
python3 -B -m integration.resident render --site-dir "$SITE_DIR" --private "$PRIVATE" --out "$OUT/resident"
```

输出目录需要是新目录。容器渲染会写入所有 `FILE_*` 挂载文件、选中模块的宿主文件及 `RENDER_MANIFEST.json`。本机安装了 Compose 时还会离线合成 `compose.json`。渲染不会初始化卷或写入部署目录。输出可能含现场值，请保存在仓库外。外部 `web-auth` 或 `admin` 卷沿用原有凭据，宿主机的 `state/access` 不属于安装清单。

- 配置依次读取镜像锁、工具版本、单机默认、站点 `site.env`、部署目录 `local.env`。宿主文件在 `HOST_FILES_<模块大写>` 中用空格分隔，可用 `@engine/runtime/...` 或 `@site/...` 指定来源。
- 外部站点上层的 `ENGINE.lock` 必须包含 `SITE_SCHEMA=agent-infra.site-package/1`、`ENGINE_REPO`、`ENGINE_TAG`、`ENGINE_COMMIT` 和 `DEFAULT_SITE`。线上命令和设置了 `REQUIRE_TAG=yes` 的离线渲染都核对两个干净工作区、引擎精确标签与 40 位提交，以及配置仓的 `ops-v*` 标签。未锁定的示例仅用于离线渲染。发布清单记录两仓来源，来源字段不参与配置指纹计算。
- `resident/manifest.json` 的 `places.*.from` 指向目录，`files` 把目标文件映射到单个来源。`@engine/` 从引擎仓根定位，`@site/` 与不带前缀的路径从站点目录定位，找不到时再查配置仓根。两仓分别用 Git 跟踪清单核对。共享源也可用这两种前缀。`INSTALL.json` 沿用 `agent-infra.resident/1`，锁定的外部包还记录 `ops_tag` 和 `ops_commit`。
- 用 `"node_homes": {"node-a":"A_HOME", "node-b":"B_HOME"}` 指定节点与家目录变量，`local_node`、`remote_node` 可显式指定两端。默认按映射顺序取本机和远端。登录变量默认以 `_SSH` 替换家目录变量的 `_HOME` 后缀，也可用 `remote_ssh_key` 声明。
- `site-vars.env` 只放非机密常量。`--private` 指向外部权限为 `0600` 的文件。二者都使用逐行 `KEY=VALUE`，同名拒绝。每个 `POOL_*` 值用 Python 的 `re.escape` 派生相应的 `_REGEX` 值，显式值优先。随后计算 `PLACE_*` 目标目录与 `PIN_*` 内容摘要。
- 双机模板从 `site-vars.env` 读取批次、作业号、团队和求解器参数。渲染后，`*_EPOCH` 为非负整数秒。若原有私有文件保留旧版策略摘要键，可将 `SHORT_POLICY_CONFIG_SHA_KEY` 设为该键名，私有文件本身无需改名或复制摘要。
- `resident check --against release` 会读取实际设备。它和热修、整套切换均可能使用 SSH，请在对应站点的维护窗口内执行。

## 运维配置

| 位置 | 字段与作用 |
|---|---|
| `site-vars.env` 或 `site.env` | `RESIDENT_REL_ROOT`（或 `RESIDENT_DOTDIR` 和 `GENERATION`）、`NAMESPACE`、`REMOTE_MACHINE`、`REMOTE_IDENTITY`、`REMOTE_METRIC_PREFIX`（默认 `ci_remote_`，旧版按节点型号推断）、`GATE_MOUNT`、`TOOL_PATH`、`ORCA_BIN`、`DOCKER_BIN`、`DOCKER_CONTEXT`、`COMPOSE_PROJECT` 或 `PROJECT`、`CONTAINER_PREFIX`、`ITEM07_JOURNAL`、`PHASE_STATE`。独立宿主程序可用 `AGENT_INFRA_GATE_MOUNT` 和 `ORCA_CLI_COMMAND` 覆盖默认值 |
| `resident/manifest.json` | `resident_rel_root` 相对节点家目录。`hotfix_services` 按节点、安装目录映射到队列、监控、网页代理、存储预览、site、作业启动、开发位开关或 JSON null。`hotfix_plain_files` 按节点列出可单独替换的文件。`remote_apply_name` 指定远端脚本名 |
| `phase-steps.json` | `dev_slot_key_prefixes` 为需要核对开发位票账的业务键前缀列表，例如 `["ALPHA#"]` |
| 存储节点的 `site.json` | 本机 `node`、`expected_hostname`、`private_exclude_terms` 和受管 `roots`。调度端另配 `peer`、`peer_node`、`remote_storage_dir`。自动清理端必须启用执行并提供 `auto_cleanup_approval`，包括正整数 `item`、ISO 日期 `date` 和两类策略 `disposable`、`after_days`。可用 `--site-dir` 指向安装目录，或配合 `AGENT_INFRA_NODE` 读取站点的 `storage/<节点小写>.json` |
| `cutover-site.json` | `runner_unit`、`protected_services`、`runner_label`、`containers`（角色到容器名）、`admission_dir`、`admission_tool`、`admission_units`。远端投递和身份核对使用 `placement`、`machine`、`identity`、`attribute_prefix`、`stages`、`remote_docker`、`ep_native`、`ep_config`、`broker_lock` |

切换前把原始批准记录中的固定证据写到 `cutover-site.json` 的 `evidence` 对象。缺少证据时切换会停止。

- 原始门禁与回退记录使用 `hold_sha256`、`gate_sha256`、`gate_path`、`short_sha256`、`rollback_batch`、`rollback_sha256`。
- 退役记录使用 `retired_key`、`retired_node_key`、`retired_files`（文件名到带 `sha256:` 前缀的摘要）、`retired_run`、`retired_job`、`node_return_sha256`。
- 试验记录使用 `trial_sha256`、`trial_output`、`trial_output_sha256`、`trial_count`、`trial_exception`、`node_trial_sha256`、`review_sha256`。传输记录 `transfer` 包含 `run`、`window_utc`（开始与结束 Unix 秒）、`count` 和 `bytes`。

双仓热修用 `python3 -B -m integration.hotfix prepare --site-dir "$SITE_DIR" --ops-from "$OLD_OPS_TAG" --private "$PRIVATE" --out "$OUT"`。先在临时目录按两个配置标签各自的锁渲染，再只读核对旧版线上文件。单仓沿用 `--from`。

## 总开关：测试期，还是已经交接

状态只有一份，在 Mac 上：`${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/phase.json`。**文件不在、读不出、格式不对，读的人一律当测试期，名单当空的。** 用 Python 的可以直接调 `phase.read()`，别的照 `phase.valid()` 的规则写。

| `phase` | 意思 | 谁能派新作业 |
|---|---|---|
| `trial` | 测试期 | 名单里的业务键 |
| `handed-over` | 已交接 | 全部 |
| `returning` | 正在退回 | 谁都不行，名单里的也不行 |

**这一版开放了交接，装上以后还是测试期。** 要有一份主人的同意记录，跑 `hand-over` 才会交接。锁是 `phase.py` 里的常量 `HAND_OVER_OPEN`，改回 `False` 就又一律拒绝，已经交接的照样退得回。三条保证：

1. **批准能核对。** `--go` 要对上一份单独的主人同意记录，写明原话、版本、范围和有效期，只能用一次。格式和它防不了什么，见站点交接手册。
2. **打断以后没有人自己接活。** 远端节点的看门程序每一轮先看总开关的副本，不是已交接就不报到、不申请开位；Mac 上出席位票的程序、放行通用单的程序自己也看总开关。
3. **退回时先等资源还回来。** 先停新派工，等 Mac 上的通用作业和远端节点上自动开的席位归还，再放开开发平台。

```sh
python3 -m integration.phase show
python3 -m integration.phase allow 业务键
python3 -m integration.phase drop 业务键
python3 -m integration.phase back-to-trial
```

- 安装时用 `init`：没有状态文件才放一份测试期的，有就不动。重启和重装都不改它。
- `show` 在文件不在或读不出时照样按测试期报，但退出码是 1，安装核对用的就是它。正在退回时，它会写出在等哪个作业、哪个席位，最晚几点、约还要多久，远端节点有没有收到。开发位的程序还没在这次退回以后看过，就写「尚未核实」，附上最后一次续关和它的报错，不说没有在等。被总开关挡住、还在撤回途中的通用单也列出来。
- **测试期里也别随手跑 `back-to-trial`。** 它不会先看是不是已经在测试期：照样先写「正在退回」，这时新作业一律不派，再把每一步退一遍，都成了才写回测试期。名单不变，版本号变大。有一步不成，或 远端节点 连不上，就停在「正在退回」，处理好再跑一次。
- `drop` 从名单里撤下一个业务键，写法和 `allow` 一样：只改名单，不换期，版本号不变。Mac 上的程序每次现读，远端节点的副本里没有名单，所以改完不用另外通知谁。名单里本来没有，就什么都不动，退出 0。

### 撤名单时什么算在途

有一张没收尾，或哪一处的账读不出，`drop` 就退出 2，写明票号或原因，名单不改。

| 看哪里 | 什么算没收尾 |
|---|---|
| 统一入口 `jobs/` | 登记了还没收完，或状态不是四个终态。Mac 的还要账上那一行已经去掉 |
| 原来的短票、长票入口 | 签了这个键，还没有 `finished.json`、`unstarted.json`（长票是 `retired.json`），没交的也算 |
| 远端节点开发位的票账 | 有席位没归还，或单元备好了还没有票。按 `dev_slot_key_prefixes` 选择业务键 |

- **开发位只能按席位拦。** 票账不记席位里跑的是哪张单，所以有席位没归还就一律拒绝。任务还在开发平台上排队、席位没开的，这里看不到。平台放哪张单进开发位也不看这份名单，要停得在平台那边停。
- **不会漏进新票。** 通用提交从核名单到写完登记一直拿着 `jobs/submit.lock`，`drop` 从核在途到改完名单拿的是同一把。正有单在交，`drop` 马上退出 2，等它交完再跑；`drop` 正在做，新单等它做完再核名单，于是被拒。

### 交接

`hand-over --go 记录号 --private 私有文件`：

- 交接要连带做的事登记在 `<site-dir>/phase-steps.json`，每一步写 `id`、`host`（清单中的节点名）、`order`，以及 `hand_over`、`back`、`verify` 三条命令。命令是字符串数组，在仓库根目录执行，最多 120 秒，可以带 `@@名字@@`。
- 先核同意记录，再只读比对两端线上装的是不是这一版，有一处不同或读不到就拒绝。文件对了还要核在跑的程序：常驻的那几个登记在 `phase-steps.json` 的 `running` 里，要在自己的文件写下以后才起来，早了、同一秒、该在跑却没跑、看不清，都拒绝，重启它再来。可以停着的（远端节点的看门程序）要系统明确说停着才放过，Mac 上的 launchd 说没有载入也行，但退出 113 之外还要原话点名是这个服务、这个用户的域；查询失败、答的是别的服务、前后矛盾、进程号看着看着没了、回答不明，都算看不清。Mac 的通用提交和 `mac_seat.py` 每次都是新进程，不用核。然后把总开关现在的状态送给远端节点，它收下后就忘掉以前留下的开位请求；送不到也拒绝。到这里同意记录都还没用掉。
- 记下同意用掉了，然后按 `order` 从小到大做，每一步做完就核，全部成了才写状态。任何一步不成，或中途被叫停，就倒着退回做过的，状态还是测试期。
- 被强行杀掉时来不及自己退，状态还是测试期。看门程序可能已经在跑，但它看不到「已交接」，不会接活。跑一次 `back-to-trial` 退干净。
- 状态写成以后才送副本给远端节点。没送到就先不自动开开发位，Mac 开发位的程序会接着送。

### 退回

`back-to-trial --private 私有文件`，不要同意记录，可以重复跑：

1. 先写「正在退回」，从这一刻起不再派任何新作业，也不开新席位。已经起跑的都跑完。远端节点上排好了队、还没放行的通用单会被撤回，结束在 `withdrawn`，不算失败，[重交要用新的业务键和 Run](../docs/generic-submit.md#测试期)；原有通道的票不受影响。
2. 告诉远端节点，再倒着退每一步。一步退不回也接着退后面的，最后都报出来。远端节点没确认收到，就还是「正在退回」，Mac 开发位的程序每 20 秒补送。远端节点自动开的席位从这时起不领新任务，在跑的跑完就归还；只备好单元、还没有票的，等它收回；没归还以前也还是「正在退回」，最晚到它开位后约 5 小时。重复跑退回不改这个时刻。
3. 如果 Mac 上的开发平台已暂停领取任务，而通用作业还没归还，就继续关着。命令退出 1，报出在等谁、约还要多久，最长约 4 小时。
4. 归还以后开发平台在 20 秒内自己恢复领取，不用等人。**再跑一次 `back-to-trial` 才写成测试期**，名单里的作业从那时起才重新能派。

归还看的是 Mac 的账和容器：容器删掉以后那一行才去掉，过了该停的时刻也不算归还。账本不在、读不出，或看不清容器，都按没归还算，并报警。

**有一种情况挡不住。** 平台上的关门每次最多管 300 秒，靠每 20 秒续一次。续关的程序停了、Mac 睡了，或平台连不上，最多 300 秒后门自己开，开发平台会和还没跑完的通用作业同时用 Mac。这时 Mac 如果持续超过 80%，**通用作业会被要求提前收尾，最多损失这一次运行，要重跑**。超过 60 秒没续上就会站点告警手册。

**撤回只撤能证明没起跑的。** 短票要没有放行记录、原生作业还是原来那张 Held，才撤，几秒内让出通道，后面的原有通道票接着走。远端节点正在答复时开始退回，也先让远端节点关上刚开的门、把那一场收走，再撤；没收走的话，后面 16 GiB 的票会一直等它。远端节点登录在等主人时，撤回也跟着等。撤不干净或看不清，就不动，3 分钟后报警。定为撤回以后，哪怕又交接了也不再放行它。长票挡下后不再放行，起跑窗过去、远端节点交回证明才离开队列，最多 15 分钟。

**撤销令发出去不算撤完。** 队列收下了撤销令、人写了撤销意向，都不结案，也不让后面的票越过它。要同一个作业号的历史写着已移除、零次起跑，远端节点最近一次开的门也收了，才写下凭据 `unstarted.json`，统一入口和原有通道的推进程序都只认它。凭据里有作业号和是第几次开门，上一次的收场记录顶不了这一次。没写下以前每一轮按原号接着撤，短票通道仍算占着，从撤销时算 3 分钟后报警，放行过、还没起跑的也一样；真的起跑了的不走这条。签批清单里的票这样撤掉以后，原有通道的推进程序停在它这里回 `paused`，不再提交，也不往下发，等原有通道决定。

### 退回和放行撞在一起

放行方最后做两件事：再看一次总开关，把放行意向写到盘上。这两件事拿着同一把锁 `phase.lock` 做，`phase.py` 换状态文件时也拿它。所以只有两种先后：先写了「正在退回」，那张单就不放行；意向先落盘，就算已经放行，按在跑的算，照样跑完、归还。

- **锁只拿一小会儿。** 里面只有看一眼和写一个小文件，不问远端节点、Docker 和队列。退回碰上一次放行就等一下，不会失败；等满 30 秒是有程序卡住了，什么都不改，退出 2。放行方最多等 10 秒，等不到就不放行。
- **和整条命令的锁是两把。** `phase.py` 从头到尾拿着状态目录的锁，只防两条命令同时改；放行方不碰它，交接做几分钟也不挡放行。
- **拿锁的先后固定，从外到里：** `jobs/worker.lock` → `drive.lock` → 队列锁（Mac 执行端是它自己的锁，开发位的驱动是它的 `admission.lock`）→ `phase.lock` → 席位的票账锁。拿着 `phase.lock` 不再去拿前面的任何一把。

| 放行的地方 | 算已放行的标志 | 程序 |
|---|---|---|
| 长票 | `release-intent.json` | [long_supervisor.py](../runtime/resident/supervisor/long_supervisor.py) |
| 短票 | `release-intent.json` | [lane.py](../runtime/resident/short-lane/lane.py) |
| Mac 通用作业 | 起跑令 `start.json` | [node.py](../runtime/resident/jobs/mac/node.py) |
| 远端节点自动开发位 | 票账里的 `MATCHING` | [lf_control_v1.py](../runtime/dev-slot/control/lf_control_v1.py) |

这几处不拿这把锁：

- 原有通道自己的短票和长票。总开关不管它们，它们从来不看。
- 放行以后的事：短票的起跑、席位进场时的再次核对。意向已经在盘上，那时已经按在跑的算。
- Mac 开发位暂停平台领取任务。它不放行作业，看错了下一轮 20 秒内改回来，退回那一步自己也会核。
- 远端节点的看门程序。它只提申请，放不放由 Mac 决定。

### 给远端节点的副本

远端节点看不到 Mac 的文件，所以由 `mac_seat.py` 送一份副本，放在远端节点的 `${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/phase-copy.json`。里面是状态、版本号和写入时刻。

- **版本号**就是状态文件的 `changed_at`，每换一次状态都变大，只改名单不变。席位票也认它：换过一次状态，以前出的、还没提交的席位票就作废。远端节点不收比手上更旧的，晚到的「已交接」盖不掉后来的「正在退回」。版本号相同时只许同一个状态来刷新时刻，状态不同就不收，Mac 会一直报没送到，跑一次 `back-to-trial` 版本号就变大。
- **时限 15 分钟。** 交接以后每 5 分钟送一次，状态一变马上送。超过 15 分钟没更新就按没交接算，不申请开位，在用的开发位不受它影响。
- 这时看门程序仍替专用 Runner 报到。按平台的规则，停了报到，两分钟后排队的任务会判失败；这一条没有实测过。
- 从没交接过的测试期不送。交接开始时送一次；从交接退回来的，补送到远端节点收下为止。每次送之前先在 Mac 上记一笔，收下了再改成已送到，中间断了也知道要补。

## 待生产方确认

这些含义从代码和样本里定不下来。确认之前，不要依赖它们。

| 契约 | 字段 | 不清楚的地方 |
|---|---|---|
| 指标 | `ci_scratch_count`、`ci_executor_sample_seconds` | 线上的规则 `ComputeStaleScratch` 和两张图还在用，但已经没有程序在写。这条规则永远不会响。单元 10 处理：补上写指标的程序，或删掉规则 |
| 指标 | `ci_production_slot_last_heard_seconds` 是 0 | 现在表示“没有查到”，和“1970 年”分不开。建议以后查不到就不写 |
| 告警 | `job` 标签 | 独立健康检查填的是 `agent-infra-resident-health`，不是抓取任务名。预算脚本不填 `job`，用 `node` 和 `service` |

## 证据缺失时的处理

- 分配账按回执摘要查重，同一事项的不同回执仍需人工辨认。
- 旧版清单不合格式、路径经过链接、目录读不到或登记内容冲突时，保留对应文件。
- 指标缺失时保留缺测状态。采集器不能把未知值写成零。
