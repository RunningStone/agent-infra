# 双机合成参考站点包（`dual-host-example`）

本目录提供一套完全脱敏的双节点参考站点配置包，使用合成控制节点 `node-a`（macOS + Colima 容器编排与常驻控制面）与远端执行节点 `node-b`（Linux x86_64 批处理与开发槽执行面）、RFC 5737 文档保留网段 `192.0.2.0/24` 以及合成业务团队 `team-alpha`，供离线单元测试、双机常驻渲染验证与无网沙箱冒烟使用。

真实生产环境的站点拓扑不应提交到本仓库，应放置在独立私有配置仓中（顶层通过 `ENGINE.lock` 锁定本仓库的发布标签与 40 位提交哈希），通过 `--site-dir` 挂载执行。

## 目录内容

| 文件 / 目录 | 说明 |
|---|---|
| `site.env` | 容器编排层站点默认参数覆盖（`PROJECT=agent-infra-dual-example` 等） |
| `site-vars.env` | 非机密双机常驻模板常量（命名空间、世代标识、节点标识、工具路径等，与 `private.env` 键集合互不重叠） |
| `local.env.example` / `local.compose.yaml.example` | 容器部署目录 `local.env` 与固定内网 IP 覆盖模板（全部采用 `192.0.2.x`） |
| `compose.yaml` / `compose/scheduler.yaml` | 双机模式容器编排定义（外部持久凭据卷 `external: true`、无 `init-proxy`/`init-operations` 覆盖风险） |
| `monitoring/`、`proxy/`、`scheduler/` | 站点监控告警规则、只绑定 `127.0.0.1` 的网页代理配置与调度中心/提交端模板 |
| `storage/node-a.json`、`storage/node-b.json` | 双节点受管存储只读预览与按批准策略自动清理配置示例 |
| `recovery/`、`reboot/`、`dev-slot/` | 冷启动 `starts.json`、开机恢复清单、席位行令与开发槽配置示例 |
| `resident/manifest.json` | 演示通过 `@engine/runtime/...` 与 `@site/...` 组合渲染双节点常驻部署树 |
| `resident/private.env.example` | 仓库外 `0600` 私有变量文件空键模板 |
| `fixture.private.env`（及 `resident/fixture.private.env`） | 离线测试与沙箱渲染专用的合成假值夹具（使用时复制到临时目录并 `chmod 600`） |
| `install-steps.json`、`phase-steps.json`、`cutover-site.json` | 安装步骤、交接总开关联动步骤与共存保护声明示例 |

## 离线渲染示例

```sh
cp config/dual-host-example/fixture.private.env /tmp/fixture.private.env
chmod 600 /tmp/fixture.private.env
python3 -B -m integration.resident render \
  --site-dir config/dual-host-example \
  --private /tmp/fixture.private.env \
  --out /tmp/render-out
```
