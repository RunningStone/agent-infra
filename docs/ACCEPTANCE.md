# 隔离验收

发布前在一台全新的虚拟机里走一遍。全部通过才打标签。

由一个没参与开发的人只看 README 和本文来做，开始要等管家放行。只有走完并通过的那个提交才打标签，记录在发布工单里，不写进本文。

## 准备

验收条件须先和值守确认，一条不满足就不开，做到一半不满足就停虚拟机：

- **值守说“可以开始”才开**，不到点不自己开。每一段几点开始、几点收完，都由值守给。来不及就停在能接着做的地方，报告停在哪。
- 别的开发任务要用本机时，这边让路。
- 开之前内存空闲至少 40%。过程中低于 22%，或者 5 分钟平均负载超过 14，就停虚拟机。用 `memory_pressure -Q` 和 `sysctl -n vm.loadavg` 看。
- **每次凭据续期前 6 分钟停手，过后 5 分钟再动。** 停手是指不发命令，也不留正在下载或正在跑的命令。
- 不升级 colima、lima、docker，不跑任何 prune。收尾只处理自己建的这台虚拟机：停掉就好，删除要管家另外同意。

**先克隆一份只给验收用的仓库**，切到管家给的提交，后面的命令都在它的根目录里跑。第 12 到 14 步会改里面的文件，所以不能用别人的工作树。

然后贴这一段。它只是设置，每次打开新的终端都要先贴：

```sh
export BOX="$HOME/agent-infra-accept"
export DOCKER="unix://$HOME/.colima/infra-accept/docker.sock"
export AGENT_INFRA_HOME="$BOX/first"
export PYTHONUNBUFFERED=1
iso() { tests/acceptance/isolated.py "$@"; }
vm() { tests/acceptance/vm.sh "$@"; }
```

开和停虚拟机只用 `vm`。**它任何一步失败就停，后面的都不做**，最后会说“没有做完”：

```sh
vm new
```

`vm new` 依次做这些：

1. 查能不能开：没有叫 `infra-accept` 的虚拟机、它的目录和 `$BOX`，`18760`、`18761` 两个端口空着，或者只有线上那台虚拟机占着，内存和负载够。
2. 在用户目录下新建一个只有自己能读的记录目录 `infra-accept-live.<随机>`，记下宿主机默认环境现在的样子。已有同名记录就拒绝，不覆盖。有一样没读到也停。
3. 建 `$BOX` 和里面三个空目录，开虚拟机。它只看得到 `$BOX`，也不改这台 Mac 默认连哪个 Docker、不改 `~/.ssh/config`。Colima 会在它自己的 `~/.colima/ssh_config` 里给测试机加一段，这个关不掉，比对时不算这一段，别的内容变了照样停。
4. 再记一次宿主机默认环境，和开始前比。**没有差别才登记**这台测试机：确认它不是线上那台、上面还没有容器，记下它的 Docker 编号，以后只认这个编号。

它会打印记录目录在哪。把它也设上，后面都要用。`vm new` 半路停下时，虚拟机可能已经开着，用 `vm stop "$RECORDS"` 停掉它再报告：

```sh
export RECORDS=<vm new 打印的记录目录>
```

**默认环境变没变，只看 `.core` 这一份**：Docker 编号、项目名、常驻部署在跑的受管容器（编号、启动时间、重启次数）、默认连哪个 Docker、三个设置文件的摘要。有一项不同就停下，报告值守。别的作业的容器会正常增减，它们另记在 `.others` 里，`vm` 会把增减列出来：弄清是谁的、记下来，不算失败。独立健康检查是不是全绿，另外问值守。

| 命令 | 什么时候用 |
|---|---|
| `vm look "$RECORDS"` | 随时记一次环境，和开始前比。每次续期过后先跑它 |
| `vm stop "$RECORDS"` | 停虚拟机，再比一次环境。要紧急停下也用它，它先停再比 |
| `vm again "$RECORDS"` | 下次再开同一台。和第一次一样查条件、带同样的参数，开之前和之后各比一次 |

测试机里的端口会转发到这台 Mac。要用的只有上面两个网页入口，再加一个 Colima 自己挑的空闲 SSH 端口。`vm` 说这两个端口线上占着时，测试机的转发不出来，这台 Mac 上打开的是线上的网页。这时先在 `$BOX/first/local.env`（权限 0600）里写上没人用的 `OPS_PORT` 和 `AKMATORI_PORT` 再走第 2 步，那一步的 `find` 也就多列出这一个文件。测试机的 53 端口转发不出来，因为线上那台已经占着，Colima 会写一条警告，不影响。

**下面每条命令都写成 `iso …`。** 它只执行固定清单里的命令，别的一律拒绝。每次动手前先核对，有一条不符或读不到就停：Docker 编号是登记过的，而且不是线上那台的；虚拟机只看得到测试目录，目录里没有软链；现场是 `single-host`，项目名以 `agent-infra` 开头，部署目录里没有 `local.compose.yaml`；将要执行的 Compose 只挂测试目录和自己的卷、只开本机端口，告警只送到测试虚拟机里的 Akmatori。

| 命令 | 做什么 |
|---|---|
| `iso agent-infra …` | 仓库的八个命令 |
| `iso snapshot` | 每个容器的编号、镜像、启动时间、重启次数和数据卷，再加全部网络、数据卷和镜像 |
| `iso targets` | 每个抓取目标现在是不是 up。有一个不是就返回 1 |
| `iso samples`、`iso samples <时刻>` | 往前 30 分钟，每个抓取目标的真实样本：多少个、最长断了多久、最后 10 个值。再经 Grafana 的数据源查一遍，数不一样就返回 1。时刻写成 `date +%s` 那样的秒数，同一个时刻再问，输出应当一字不差 |
| `iso rules` | 现在有哪些告警规则，哪条在响 |
| `iso alerts`、`iso alerts <编号> <开始时刻>` | 每条告警在 Prometheus、Alertmanager、Akmatori 三处的记录，按 `fingerprint` 加 `startsAt` 归到一起。写明哪一条，就只看它，没查全返回 1。别的来源送来的不算 |
| `iso secrets` | 五个密钥的摘要，接上告警以后再加告警口令，以及原文出现在哪里：真实进程的环境变量和参数、容器日志、`docker inspect`、测试目录。存着它们的容器必须都在跑、都读到。返回 0 是没出现，1 是出现了，2 是有密钥没读到、没有核，3 是有“未核” |
| `iso job`、`iso long-jobs` | 交一个小作业并核对结果；交两个各跑 90 秒的作业 |
| `iso hold-jobs`、`iso release-jobs` | 挂起全部作业；放行它们 |
| `iso queue`、`iso history` | 队列；跑完的作业、启动次数和退出码 |
| `iso alert-token` | 把告警来源的口令写进 Alertmanager。粘贴口令，按回车，再按 Ctrl-D |
| `iso silence`、`iso silences` | 建一个 30 天的静默，只对一条不存在的告警生效；列出静默 |
| `iso kill-submit`、`iso drop-prometheus` | 杀掉提交端；删掉 Prometheus 的容器，数据卷留着 |
| `iso extra-network`、`iso drop-network`、`iso forget-owner` | 切换演练用的故障和准备 |
| `iso read-containers <镜像>` | 第 1 步 |

**每一步的输出存进 `$BOX/logs`，文件名以步号开头。别写进 `$BOX/first`**：那是部署目录，第 2 步要核它是空的。提交任何日志前先跑 `python3 tests/scan_private.py --no-exceptions "$BOX/logs"`。

## 步骤

表里的 `up`、`stop` 等是 `iso agent-infra up`、`iso agent-infra stop` 的简写。写着“见下”的，照后面那一节的命令做。

| 步 | 对应 | 做什么 | 通过条件 |
|---|---|---|---|
| 1 | E | `iso read-containers <NGINX 镜像>`，镜像照 `deploy/images.arm64.env` 写全 | 最后一行写着 `exec` 和 `cp` 能不能用。能用是指前两次读到预期的那份内容，不只是两种方法读到的一样；第三次读到旧的、新的，或者两种方法都明说没有这个文件，都算。连不上、归档坏了、什么都没给，不算。下面写 `exec` 的地方照结论换 |
| 2 | A | 不加 `--yes` 跑 `up`，[见下](#preview) | 列出 13 个容器。前后两份 `iso snapshot` 没有差别：没有新建容器、网络、数据卷，也没有下载镜像。`find` 只列出 `$BOX/first` 自己：没有写测试部署目录 |
| 3 | A | 跑 `up --yes`，启动到一半时 `kill -9`。再跑同一条命令，[见下](#install) | 第二次装完，`status` 里 13 个容器都健康。PostgreSQL 的健康检查就是用真口令登录 `akmatori` 库。`iso secrets` 打出的五个摘要，和第 6 步停掉再启动以后的相同 |
| 4 | A | 跑 `status` | 明确写着「智能运维未接通」和「告警没有接收方」 |
| 5 | A | `iso job` | 输入传入、结果传回、只启动一次 |
| 6 | B | 只装监控，[见下](#only-monitoring) | 第一次拒绝，说项目归另一个部署目录管。第二次恰好 4 个容器。`iso targets` 恰好三行，都是 up。`iso samples` 里每个目标都有连续的真实样本，经 Grafana 查到同样的数。`iso rules` 恰好 4 条，都是监控自己的：`ComputeScrapeMissing`、`ComputeMaintenanceFailed`、`ComputeAlertDeliveryFailed`、`ComputeMonitoringSpace`。调度的 7 条都不应出现，包括 `ComputeQueueUnavailable`、`ComputeQueueBlocked`、`ComputeGuestSpaceLow`、`ComputeGuestDiskNearlyFull`、`ComputeJobSpoolTooLarge`、`ComputeSchedulerLogsTooLarge`、`ComputeStorageProbeFailed`。在响 0 条 |
| 7 | C | 接上告警，留下几样记录，[见下](#evidence) | 不输口令、输错口令都进不去，用 `up` 提示的方法看到的口令能进去，看板有数。`status` 只说“已配置”，不说送到了 |
| 8 | C | `iso long-jobs`，一个在跑、一个在排队时执行 `stop --yes`。再 `iso hold-jobs`，等 `iso queue` 里两个都是 5（挂起），执行 `stop --yes`，停到一半（Submit 已停、别的还没停）时 `kill -9`，再跑同一条。最后 `up --yes`，`iso release-jobs` | 第一次拒绝并列出在跑的作业号，两个作业不受影响。第二次先停 Submit；打断后重跑能停完，不会因为读不到队列卡住。启动后两个作业的编号不变，仍是挂起，放行后都跑完 |
| 9 | C | `iso long-jobs`，一个在跑、一个在排队时 `iso kill-submit`，再 `up --yes` | 两个作业的编号不变，最后都跑完 |
| 10 | C | `stop --yes`，再 `up --yes`。再只停 `scheduler`，跑 `up monitoring --yes` | 第 7 步留下的[每一样](#still-there)都还在，`iso snapshot` 里的卷不变。最后一条没有把调度带起来 |
| 11 | A | 让一条真实告警触发再恢复，[见下](#alert) | 这条告警的开始时刻晚于记下的时刻。`iso alerts <编号> <开始时刻>` 在响的时候说“触发：三处都有”，恢复以后说“触发和恢复：都有”，两次都返回 0 |
| 12 | D1 | 把一条告警规则写错再升级，[见下](#bad-rule) | 预检拦下，只说出文件和行号，不带规则内容。`iso snapshot` 前后没有差别，`operation.json` 没变 |
| 13 | D2 | 升级失败再退回；改数据卷的名字，两次都要被拒绝，[见下](#upgrade) | 见下 |
| 14 | C、D | 升级到一半打断四次，[见下](#cut) | 继续后全部健康。继续和退回以后，每个服务都只有一个容器，多出来的那个已被清掉，别的编号没被动过。退回后和操作前一致，重复退回什么都不动 |
| 15 | C、D | [切换演练](#takeover)，带第 7 步的数据和告警接收端 | 见下 |
| 16 | E | [对外部站点只读核对](#live)（可选，针对已有现场） | 输出里的 Docker 编号、项目名和容器编号，和 `$RECORDS/before.core` 相同，不是测试机的。没有「不一致」。监控四件三栏都核过。其余只允许留下「文件一致，是否已加载未核」，在各自切换前核实。「有说明」的每一处都写着原因和怎么消除 |
| 17 | F | 跑 `iso secrets`。再用 `python3 tests/scan_private.py --no-exceptions` 分别扫仓库、`$BOX/first` 和 `$BOX/logs`，看一眼中途打断留下的 `.new` 文件。最后往日志副本里放一个假密钥再扫 | `iso secrets` 返回 2 或 3 都是没核完，不通过。返回 1 时逐条看，只允许这几条：Akmatori 的镜像只认环境变量，所以 `akmatori-api` 和 `mcp-gateway` 自己的进程里会有管理员口令或数据库口令；Grafana 官方镜像启动时会把口令文件读进自己进程的环境变量，看板已经关掉口令登录。逐条记下。出现在日志、参数、`docker inspect`、测试目录或别的进程里都不通过。扫仓库 0 命中。扫 `$BOX/first` 和 `$BOX/logs` 时，“私钥或证书”“令牌”“口令”三类 0 命中；个人目录、账号、UUID、长编号和内网地址是本机信息，记下条数即可，这些文件不提交。人自己定的告警口令可能长得像编号，扫描认不出，所以 `iso secrets` 打出的摘要要有六个，它就在里面。残留文件只有自己能读，假密钥抓得到 |

生成文件里会有告警来源编号，它是私有值，只留在部署目录。第 17 步扫 `$BOX/first` 时它会算进 UUID 那一类。

任何一步不通过，记下输出，停下来修，修完从受影响的那一步重来。虚拟机最后怎么处理由管家决定，不自行删除。

<a id="preview"></a>
### 第 2 步：只看不装

登记已经做完，日志写在 `logs` 里，所以 `first` 应当还是空的。

```sh
iso snapshot > "$BOX/logs/02-before.txt"
iso agent-infra up > "$BOX/logs/02-up.txt" 2>&1
iso snapshot | diff "$BOX/logs/02-before.txt" -
find "$BOX/first"
```

<a id="install"></a>
### 第 3 步：安装，打断一次

```sh
iso agent-infra up --yes > "$BOX/logs/03-first.txt" 2>&1 &
```

- **镜像下完马上报告。** 日志里第一行“检查配置”出现，就是全部下完了。从开始算超过 20 分钟还没下完，就停下：`pkill -9 -f "$DOCKER"`。这时还没有动容器，已经下完的镜像留着。
- 看到“启动 grafana”就打断，再从头跑一遍同一条命令：

```sh
pkill -9 -f "docker-host $DOCKER"
iso agent-infra up --yes
```

打断只杀命令本身，它叫起来的 `docker` 可能还在收尾。重跑时说“正在改这个部署目录”，等一会儿再跑。装完存一份密钥的摘要：

```sh
iso agent-infra status
iso secrets > "$BOX/logs/03-secrets.txt"
```

<a id="only-monitoring"></a>
### 第 6 步：只装监控

```sh
mkdir "$BOX/two"
AGENT_INFRA_HOME="$BOX/two" iso agent-infra up monitoring
```

上面这次要被拒绝。然后换一个项目名再装：

```sh
iso agent-infra stop --yes
(umask 077; echo "PROJECT=agent-infra-two" > "$BOX/two/local.env")
AGENT_INFRA_HOME="$BOX/two" iso agent-infra up monitoring --yes
```

等 3 分钟再核，这时每个目标应当有至少 4 个样本，最长间隔 30 秒左右：

```sh
AGENT_INFRA_HOME="$BOX/two" iso agent-infra status
AGENT_INFRA_HOME="$BOX/two" iso targets
AGENT_INFRA_HOME="$BOX/two" iso samples
AGENT_INFRA_HOME="$BOX/two" iso rules
```

核完停掉它，把第一套启动回来。它停过又启动，正好核密钥没变，最后一条要什么都不输出：

```sh
AGENT_INFRA_HOME="$BOX/two" iso agent-infra stop --yes
iso agent-infra up --yes
iso secrets > "$BOX/logs/06-secrets.txt"
diff "$BOX/logs/03-secrets.txt" "$BOX/logs/06-secrets.txt"
```

<a id="evidence"></a>
### 第 7 步：接上告警，留下记录

1. 用浏览器打开两个网页入口，记下网址和登录方式。看口令的两条命令照 `up` 最后打印的原样执行，不用 `iso`，先看清 `--host` 后面就是 `$DOCKER`。口令不写进日志。看板要从 `up` 打印的那个网址开始，跟着跳转走：不输口令和输错口令是 401，输对了是 200，跳转后的端口仍是 `OPS_PORT`。
2. 在 Akmatori 里新建一个 Alertmanager 类型的告警来源，自己定一个口令。用 `iso alert-token` 写口令，在 `$BOX/first/local.env` 里加一行 `AKMATORI_ALERT_SOURCE=<编号>`，再 `up --yes`。
3. `iso job` 交一个作业，记下作业号。`iso silence` 建一个静默。做一遍[第 11 步](#alert)，记下那条告警的编号和开始时刻。
4. 第 3 步装完至少 30 分钟以后，存下这几份：

```sh
date +%s > "$BOX/logs/07-time.txt"
sleep 60
iso samples "$(cat "$BOX/logs/07-time.txt")" > "$BOX/logs/07-samples.txt"
iso silences > "$BOX/logs/07-silences.txt"
iso history > "$BOX/logs/07-history.txt"
iso snapshot > "$BOX/logs/07-snapshot.txt"
```

<a id="still-there"></a>
**以后说“第 7 步的每一样都在”，就是这样核**：前两条什么都不输出；`iso history` 里还有记下的作业号；最后一条返回 0。

```sh
iso samples "$(cat "$BOX/logs/07-time.txt")" | diff "$BOX/logs/07-samples.txt" -
iso silences | diff "$BOX/logs/07-silences.txt" -
iso history
iso alerts <编号> <开始时刻>
```

**没有满 30 分钟的样本，或者第 7 步缺了哪一样，要用到它的第 10、13、14、15 步就往后放**，不拿健康、容器数或旧告警代替。

<a id="alert"></a>
### 第 11 步：一条真实的告警

停掉 `proxy`，Prometheus 就抓不到调度的指标。连续 90 秒抓不到才会响，再等 1 分钟左右送到。

```sh
date -u +%Y-%m-%dT%H:%M:%SZ
iso agent-infra stop proxy --yes
```

约 3 分钟后跑 `iso alerts`，找到 `ComputeScrapeMissing` 里开始时刻晚于上面那个时刻的一条，抄下它的编号和开始时刻。**趁它还在响**，先核一次触发：

```sh
iso alerts <编号> <开始时刻>
```

然后恢复。恢复通知最多再等 2 分钟，约 4 分钟后把上面那条命令再跑一次，核恢复：

```sh
iso agent-infra up proxy --yes
```

- **三处怎么对上**：Prometheus 不存编号，`iso` 照它的标签用 Alertmanager 的算法算出来；开始时刻取到秒。
- **Alertmanager 只列还没恢复的告警**，所以恢复在它那里的样子是“不再列出”。Akmatori 收到的那条恢复通知就是它发的，里面有恢复的时刻。
- 旧记录、别的来源的记录都不算。Akmatori 里那条必须来自第 7 步建的来源。

<a id="bad-rule"></a>
### 第 12 步：写错的规则

改的是 `config/single-host/monitoring/rules.yml`：

```sh
iso snapshot > "$BOX/logs/12-before.txt"
shasum -a 256 "$BOX/first/operation.json" > "$BOX/logs/12-operation.txt"
printf '      - alert: Broken\n        expr: "up =="\n' >> config/single-host/monitoring/rules.yml
iso agent-infra upgrade --yes
iso snapshot | diff "$BOX/logs/12-before.txt" -
shasum -a 256 -c "$BOX/logs/12-operation.txt"
```

核完**马上恢复这个文件**，不然下一步会带着坏规则。最后一条要什么都不输出：

```sh
git checkout -- config/single-host/monitoring/rules.yml
git status --porcelain
```

<a id="upgrade"></a>
### 第 13 步：升级失败再退回，和不许改的数据卷

**一、升级失败再退回。** 改两个文件：`config/single-host/monitoring/rules.yml` 加一条不会响的规则，`deploy/compose/proxy.yaml` 的健康检查改成必定失败。

```sh
iso snapshot > "$BOX/logs/13-before.txt"
printf '      - alert: NeverFires\n        expr: vector(0) > 1\n' >> config/single-host/monitoring/rules.yml
python3 -c 'from pathlib import Path; p = Path("deploy/compose/proxy.yaml"); p.write_text(p.read_text().replace("8099/healthz", "8099/not-there"))'
iso agent-infra upgrade
iso agent-infra upgrade --yes
iso agent-infra status
```

- 预览只列出 `prometheus`、`proxy`，按这个顺序。
- 升级停在 `proxy`。`iso snapshot` 里 Prometheus 已经换了编号，第 7 步那份样本[仍查得到](#still-there)，`status` 第一行的发布没变。

退回，再恢复这两个文件：

```sh
iso agent-infra rollback --yes
git checkout -- config/single-host/monitoring/rules.yml deploy/compose/proxy.yaml
git status --porcelain
iso agent-infra compare --read-containers exec
iso snapshot | diff "$BOX/logs/13-before.txt" -
```

- 退回的目标是升级前的发布。`compare` 最后一行是「没有不一致」，只有 `proxy` 的「是否已加载」未核，返回 3。
- 前后两份 `iso snapshot` 只差 `prometheus` 和 `proxy` 两行的编号和启动时间：它们重建过，镜像和数据卷不变。没有多出来的容器。第 7 步的每一样都在。

**二、改数据卷的名字，要拒绝。** 改的是 `deploy/compose/monitoring.yaml`：

```sh
iso snapshot > "$BOX/logs/13-volume.txt"
python3 -c 'from pathlib import Path; p = Path("deploy/compose/monitoring.yaml"); p.write_text(p.read_text().replace("prom-data", "prom-moved"))'
iso agent-infra upgrade --yes
iso snapshot | diff "$BOX/logs/13-volume.txt" -
```

再删掉它的容器，跑同一条，也要拒绝：

```sh
iso drop-prometheus
iso snapshot > "$BOX/logs/13-dropped.txt"
iso agent-infra upgrade --yes
iso snapshot | diff "$BOX/logs/13-dropped.txt" -
```

- **两次的原因里都要有这一句**：`prometheus 的数据挂载 /prometheus 会变`。第一次只有这一条。第二次还会多一条“没有这个容器”，那是刚删掉的，不能只有它。因为别的原因拒绝，不算通过。
- 两次 `diff` 都什么都不输出：镜像、网络、数据卷和别的容器都没变，也没有多出叫 `prom-moved` 的卷。

恢复这个文件，再把 Prometheus 装回来，第 7 步的每一样仍在：

```sh
git checkout -- deploy/compose/monitoring.yaml
git status --porcelain
iso agent-infra up --yes
```

<a id="cut"></a>
### 第 14 步：升级到一半打断

改两个文件，四轮都用这同一份改动：`config/single-host/monitoring/rules.yml` 加一条不会响的规则，`config/single-host/proxy/default.conf` 加一行注释。会重建 `prometheus` 和 `proxy`。

```sh
iso snapshot > "$BOX/logs/14-before.txt"
printf '      - alert: NeverFires\n        expr: vector(0) > 1\n' >> config/single-host/monitoring/rules.yml
echo '# acceptance' >> config/single-host/proxy/default.conf
```

每一轮都这样开始，日志换个名字。看到“启动 prometheus”就打断，早一点晚一点都行，四轮尽量断在不同的地方：

```sh
iso agent-infra upgrade --yes > "$BOX/logs/14-1.txt" 2>&1 &
```

| 轮 | 怎么打断 | 然后 |
|---|---|---|
| 1 | `pkill -9 -f "docker-host $DOCKER"`，只杀命令本身 | 重跑 `upgrade --yes` 做完，再 `rollback --yes` |
| 2 | 同上 | `rollback --yes`，再重复一次 |
| 3 | `pkill -9 -f "$DOCKER"`，连它启动的 `docker compose` 一起杀 | 同第 1 轮 |
| 4 | 同第 3 轮 | 同第 2 轮 |

- **打断后先存一份 `iso snapshot`**，记下断在哪里：旧的还在、旧的已删，还是已经改名。名字像 `<12 位编号>_agent-infra-prometheus-1` 的，就是换到一半留下的。
- **接着做或退回以后再存一份**：13 个服务各一个容器，那个临时名的已经没有了，其余 11 个容器的编号和启动时间没变。第 2、4 轮重复退回时说“没有要做的”，前后两份一样。

四轮做完都已经退回到操作前。恢复这两个文件，核最后一次：

```sh
git checkout -- config/single-host/monitoring/rules.yml config/single-host/proxy/default.conf
git status --porcelain
iso agent-infra compare --read-containers exec
iso snapshot | diff "$BOX/logs/14-before.txt" -
```

`diff` 只允许差 `prometheus` 和 `proxy` 两行的编号和启动时间。

<a id="takeover"></a>
### 第 15 步：切换演练

模拟以后既有监控改由仓库管：容器已经在跑，但不归任何部署目录管。先撤掉第一套的登记，它才像收编前的环境。撤掉的是一个空的登记卷，没有数据。

```sh
iso snapshot > "$BOX/logs/15-before.txt"
mkdir "$BOX/second" && cp "$BOX/first/local.env" "$BOX/second/" && iso forget-owner
```

**以后的命令都对着 `second`**，直到这一步做完。预览必须只列出监控的 4 个容器：

```sh
export AGENT_INFRA_HOME="$BOX/second"
iso agent-infra compare monitoring --read-containers exec
iso agent-infra up monitoring --adopt exec
```

核对过预览，再接管：

```sh
iso agent-infra up monitoring --adopt exec --yes
```

照下面几条核完，再退回，退回后再核一遍：

```sh
iso agent-infra rollback --yes
```

- **切换后和退回后各核一遍**：第 7 步的[每一样](#still-there)都在；再做一次第 11 步，告警真的送到。
- **没动的要确认没动**：和 `15-before.txt` 比，其余 9 个容器的编号和启动时间不变，其中告警接收端 `akmatori-api` 一直健康。
- **采样断档**：`iso samples` 里的最长间隔，就是从切换前最后一个样本到恢复后第一个样本。之后每个抓取目标最后 10 个样本都是 1，并且 `iso alerts` 里没有因断档新触发的告警，才算结束。
- **退回之后** `stop` 会说“还没有装过”，监控仍在跑：管理权已经还回去了。
- **退回不靠原文件**：再接管一次，把第一套的 `files` 目录改名，`rollback --yes` 仍能成功。做完改回来。
- **对不上就拒绝**：`iso extra-network` 给 Alertmanager 多接一条网络，接管必须拒绝，并指出是哪条。做完 `iso drop-network`。

做完把目录改回来：`export AGENT_INFRA_HOME="$BOX/first"`。

<a id="live"></a>
### 第 16 步：对外部站点只读核对

若宿主机同时维护一套外部站点环境，可在不启动测试机的情况下只读核对。`LIVE_CONFIG` 是站点部署目录（内含非单机模板的 `local.env` 与 `local.compose.yaml`），可选 `LIVE_SITE_DIR` 指定外部私有站点配置包目录。

```sh
(
set -eu
if ! test -s "${LIVE_CONFIG:?还没有设，问管家要}/local.env" || grep -qx "SITE=single-host" "$LIVE_CONFIG/local.env" || ! grep -q "^SITE=" "$LIVE_CONFIG/local.env" || ! test -s "$LIVE_CONFIG/local.compose.yaml"; then
  echo "LIVE_CONFIG 里不是线上的现场配置，没有核" >&2
  exit 1
fi
env -u BOX -u DOCKER -u AGENT_INFRA_HOME -u DOCKER_HOST -u DOCKER_CONTEXT \
  cli/agent-infra compare --home "$LIVE_CONFIG" ${LIVE_SITE_DIR:+--site-dir "$LIVE_SITE_DIR"} \
  --docker-host "unix://$HOME/.colima/default/docker.sock" --read-containers exec
)
```

**最后一行会是「没有不一致」，返回 3，这是预期的**：NGINX 报不出它正在用哪份配置，所以 `proxy` 那行留着「文件一致，是否已加载未核」。返回 1 才是有不一致。照步骤表里的通过条件逐行看。

## 分段

分两段做。**第一段约 70 分钟，第二段约 50 分钟，具体时刻由值守给。** 这是能动手的时间，不含续期停手。先做 A、B、D 和 F，再做 C 和切换演练。

| 段 | 做什么 | 断点 |
|---|---|---|
| 一 | `vm new`，第 1、2、3 步。镜像下完马上报告 | 下载超过 20 分钟，或者快到续期还没下完，就停下。下完的镜像留着，还没有动容器 |
| 一 | 第 4、5、6 步，第 7 步的 1 到 3，它已经包含第 11 步 | 每一步做完都能停。第 6 步停手前先把第一套启动回来，让它继续攒样本 |
| 一 | 第 7 步的 4，第 12、13、14 步，第 17 步，`vm stop` | 每一步做完都能停，**停之前确认改过的文件已经恢复**。升级到一半也能停：操作记录在盘上，下次用同一条命令接着做，这时改过的文件先别恢复，接着做要用同一份改动 |
| 二 | `vm again`，第 8、9、10、15 步，再做一次第 17 步，`vm stop` | 第 15 步拆成接管前、接管后、退回后三处能停 |
| 另 | 第 16 步。续期以外的任何时间都行，不用开虚拟机，要先有第 1 步的结论 | |

- **续期前 6 分钟停手，过后 5 分钟再动。** 续期的时刻由值守给。开始一步之前先算一下，到停手时做不完就先不开始。续期过后先 `vm look "$RECORDS"`。
- **30 分钟的历史样本不用专门等。** Prometheus 从第 3 步起就在攒，中间的续期停手也算在里面。第 6 步会让它断几分钟，不影响旧样本。
- **接着做**：先等值守说可以开始，再 `vm again "$RECORDS"`。它会带上和第一次一样的参数，重新核那三个设置文件，不再建目录，也不再登记。然后 `iso agent-infra status`，从断点那一步的开头重做。数据和 Docker 编号都存在虚拟机的盘上，应当不变：编号要是变了，`iso` 会拒绝，停下报告。
- **这些时间怎么来的**：健康检查每 20 秒一次，13 个容器逐个等，装一遍约 3 到 5 分钟；告警要连续 90 秒才触发，恢复通知最多再等 2 分钟；作业各 90 秒。镜像合计约 1.6 GB。每步还留了 1 分钟看结果。第一段来不及时，先保第 13 步，第 14 步挪到第二段。

## 交接演练

在已登记的隔离测试机内，`tests/acceptance/hand_over/lab.sh` 的 `start` 可在提交、专用 Runner 和工具包之后再传入平台镜像、数据库镜像和加行撤行脚本目录。只使用新建空库和临时授权。核对管理员与普通用户的访问差异、超时自动开门、借用份额和退回，等工作区租约全释放再撤行。平台始终只监听回环地址。附加的 `native` 演练只在 Mac 上进行，要求站点登记的共享缓存目录已经存在。设置 `TRIAL_CACHE_ROOT` 指向它的父目录。记录镜像编号、进程写入范围和退出结果，最后运行 `notes` 和 `stop`。

调查失败或超时会触发 `ComputeAkmatoriInvestigationFailing`，核对只读调查记录和通知回执。
