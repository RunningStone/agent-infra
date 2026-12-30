# 更新记录

每个版本写四件事：改了什么、会重建哪些容器、怎么验证的、怎么退。流程见 [docs/RELEASING.md](docs/RELEASING.md)。

## 2.2.5 · 2026-12-30

- 远端节点的开发位、短票和长票只分配物理核 0–9。核 10、11 及其同胞线程留给常驻程序。两端版本不一致时，开发位等待更新。
- 更新不重建容器。用离线调度测试验证忙核、保留核和版本不齐时的等待行为。回退时使用上一版成对的引擎和站点包。

## 2.2.4 · 2026-12-30

公开通用代码仓初始发布版本。将通用编排引擎、双节点可复用常驻运行时框架与外部站点配置包解耦，内置单机默认模板与双机合成参考站点包。

- **改了什么**
  - **单机编排与外部站点接口**：提供 `scheduler`、`monitoring`、`operations`、`proxy` 四模块编排、预检、只读对比、接管与事务化回退，支持通过 `--site-dir`（及 `ENGINE.lock` 版本锁）加载外部站点配置包。
  - **本机网页代理与凭据保护**：`127.0.0.1:18760`（Grafana 与告警入口）和 `127.0.0.1:18761`（Akmatori 只读浏览与同源网页登录）默认仅绑定本机回环地址，硬性拦截 `/webhook`、`/mcp`、`/setup`、`/ws` 及 `/api/` 写方法；`deploy/init/initialize.sh` 与代理重建工具支持持久保留外部凭据卷中的自定义账号与哈希口令，升级或切换安装源时不重置既有凭据。
  - **双节点可复用运行时（`runtime/`）**：包含 24 小时节点凭据自动续期、冷启动与整机重启恢复、七操作统一作业入口、按核绑定与 `takt` 排队的开发槽控制、使用回执与受管存储预览回收，以及 `config/dual-host-example/` 合成双机参考站点包。
  - **离线门禁与隐私扫描**：全仓库零第三方 Python 包依赖，提供离线单元测试、9 路并行离线发布冒烟以及支持 `--no-exceptions`、`--history`、`--extra-terms-file` 与外部产物目录扫描的 `tests/scan_private.py`。
- **重建哪些容器**　全新单机安装由 `cli/agent-infra up --yes` 拉起 13 个受管容器；已有环境按 `cli/agent-infra upgrade` 预览列出的受影响服务按序更新，或按 [热修安装](docs/hotfix-install.md) 原地热换常驻文件与重载代理。数据卷与既有凭据保持不变。
- **怎么验证的**　离线单元测试全量通过，9 路并行合成冒烟夹具通过，`config/dual-host-example` 双机离线渲染核验通过，导出文件树经 `python3 -B tests/scan_private.py --no-exceptions` 扫描均为 0 命中。
- **怎么退**　单机或容器发布执行 `cli/agent-infra rollback --yes` 退回上一封存发布；双节点常驻热修使用原安装包目录执行 `python3 -B -m integration.hotfix back --site-dir "$SITE_DIR" --private "$PRIVATE" --out "$OUT"`（若单独重建过本机代理或 API 容器，先用对应 `recreate` 工具执行 `back`）。
