# agent-infra

在一台 Mac 上装好一套给 Agent 用的基础设施：作业调度（HTCondor）、监控告警（Prometheus、Alertmanager、Grafana）、智能运维（Akmatori），以及一个只对本机开放的网页入口；同时提供可复用的双节点常驻运行时框架（24 小时凭据轮换、冷启动与重启恢复、统一作业提交、开发槽隔离与受管存储治理），支持通过 `--site-dir` 挂载外部私有站点配置包。

线上安装只使用打了不可变标签的提交，不使用未打标的中间提交。单机模板已在一台隔离虚拟机里按 [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) 完成全新安装、停启、升级、退回、作业恢复和告警闭环验证。

## 单机快速上手

单机默认模板支持 **Apple 芯片的 Mac 加 Colima**。虚拟机至少 4 核、6 GiB 内存、20 GiB 空闲磁盘。

```sh
brew install colima docker docker-compose
mkdir -p ~/.docker/cli-plugins
ln -sfn "$(brew --prefix)/opt/docker-compose/bin/docker-compose" ~/.docker/cli-plugins/docker-compose
colima start --cpu 4 --memory 6 --disk 40

cli/agent-infra check        # 检查这台机器，什么都不改
cli/agent-infra up           # 看会装什么，什么都不改
cli/agent-infra up --yes     # 真的安装，第一次要下载约 1.6 GB 镜像
cli/agent-infra status       # 看哪些健康、哪些还没接通
```

中途断了，把 `up --yes` 再跑一次，会接着装，已有的密钥和外部凭据卷不变。虚拟机里已经有别的容器时，用 `--docker-host` 写明地址。

`check` 有一项“不行”或“未知”就不能装。`brew` 装到的版本比验证过的新时也会这样，它会提示如何在 `local.env` 里写明新版本。

装完以后还差两步，`status` 会提醒：接一个模型，智能运维才会工作；建一个告警来源，告警才有人收。做法见[安装后的两步](docs/AFTER_INSTALL.md)。

## 日常使用

不加 `--yes` 都只是预览。

| 想做什么 | 命令 |
|---|---|
| 只装一部分 | `cli/agent-infra up monitoring --yes` |
| 停下来，数据都留着 | `cli/agent-infra stop --yes` |
| 再启动 | `cli/agent-infra up --yes` |
| 换到仓库现在的版本 | `cli/agent-infra upgrade --yes` |
| 退回到上一次操作之前 | `cli/agent-infra rollback --yes` |
| 看线上和发布有没有出入 | `cli/agent-infra compare --read-containers exec`。返回 0 是都核过、差异都有登记，1 是不通过（有不一致，或者没有可核的服务），3 是没有不一致、但有没核到的 |

模块有 `scheduler`、`monitoring`、`operations`、`proxy` 四个，可以单独装。`proxy` 是网页入口，也替监控取调度指标：没装它，网页打不开，调度告警会一直响。写了模块名，就只动那几个，已经停下的别的模块不会被带起来。

没有任何命令会删除数据卷，升级或切换安装源也不会重置既有网页与运维凭据卷。要动调度时先看队列：有作业在跑或在传文件，或者读不到队列，就拒绝。排队和挂起的作业不受影响，队列存在数据卷里，重启后接着排。

看完队列到停下之间有很短的一瞬间，如果刚好有作业开始，它重启后会**从头跑一遍**。不能重跑的作业，请先停止提交，等队列里没有它们再动调度。

要改端口、作业大小等设置，写进 `~/Library/Application Support/AgentInfra/local.env`，再跑一次 `up`。每一项的说明在 [config/single-host/site.env](config/single-host/site.env)。

## 外部私有站点包（`--site-dir`）

双节点或多环境现场不把私有拓扑、真实内网地址与业务策略放进本仓库，而是存放在独立的私有站点配置仓中（顶层通过 `ENGINE.lock` 锁定本仓库的发布标签与 40 位提交哈希），通过 `--site-dir`（或环境变量 `AGENT_INFRA_SITE_DIR`）驱动渲染、对比、升级与热修：

```sh
# 使用外部站点包核对容器配置或执行升级
cli/agent-infra compare --site-dir /path/to/site-repo/sites/my-site --read-containers exec
cli/agent-infra upgrade --site-dir /path/to/site-repo/sites/my-site --yes

# 使用仓库内置的干净双机参考站点包做离线常驻文件渲染（无需 Docker 守护进程）
cp config/dual-host-example/fixture.private.env /tmp/fixture.private.env
chmod 600 /tmp/fixture.private.env
python3 -B -m integration.resident render \
  --site-dir config/dual-host-example \
  --private /tmp/fixture.private.env \
  --out /tmp/render-out
```

本仓库内置的 [config/dual-host-example/](config/dual-host-example/README.md) 使用合成节点 `node-a` 与 `node-b` 以及 RFC 5737 示例网段 `192.0.2.x`，演示 `@engine/runtime/...` 与 `@site/...` 的完整双机组装方式。

## 离线测试、冒烟与隐私门禁

本仓库仅依赖 Python 3.9+ 标准库（零第三方 PyPI 包依赖），全部单元测试、9 路并行离线冒烟与隐私门禁均可在无网（`--network none`）、非特权、无 Docker 守护进程的沙箱环境中运行：

```sh
# 1. 全量离线单元测试
python3 -B -m unittest discover -s tests -v

# 2. 九路并行离线发布冒烟（单/双节点作业、跨换证、回写、优先级与撤销、压力分流、告警、保留清理、故障通知、三槽兼容）
python3 -B -m tests.acceptance.smoke --output-dir /tmp/smoke-out

# 3. 零豁免隐私与敏感信息扫描（工作树、全量 Git 历史及产物目录）
python3 -B tests/scan_private.py --no-exceptions
python3 -B tests/scan_private.py --no-exceptions --history
python3 -B tests/scan_private.py --no-exceptions /tmp/smoke-out
```

需要结合隔离验收虚拟机跑实跑档冒烟时，按 [隔离验收的准备](docs/ACCEPTANCE.md#准备) 设置 `BOX`、`DOCKER`、`AGENT_INFRA_HOME` 和 `RECORDS`，再执行 `python3 -m tests.acceptance.smoke --vm-records "$RECORDS"`。每轮冒烟自动生成 `result.json`、`stdout.txt` 和 `SHA256SUMS`。

## 仓库目录结构

| 目录 | 内容 |
|---|---|
| `cli/` | 统一命令行入口（纯 Python 标准库） |
| `deploy/` | 官方镜像摘要锁、四个 Compose 模块、首次密钥初始化脚本 |
| `integration/` | 部署、离线渲染、对比、总开关、热修、存储治理及[对外契约](integration/README.md) |
| `runtime/` | 可复用双节点常驻运行时模块（凭据轮换、监督器、统一作业、开发槽、恢复与健康检查） |
| `config/` | `single-host` 默认单机模板；`dual-host-example` 合成双机参考站点包 |
| `skills/` | 通用统一作业提交与查询说明 Skill |
| `docs/` | [文档目录](docs/README.md)；版本规范与热修流程见 [RELEASING.md](docs/RELEASING.md) |
| `tests/` | 离线单元测试、9 路并行冒烟夹具与 `scan_private.py` 隐私门禁 |
