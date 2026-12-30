# 文档目录

本目录收录 `agent-infra` 单机编排引擎与双节点常驻运行时框架的通用安装、发版、验收、恢复、作业提交、开发槽与存储治理说明。现场专属拓扑通过 `--site-dir` 由外部站点配置包提供，双机合成参考示例见 [config/dual-host-example/](../config/dual-host-example/README.md)。

| 文档 | 内容 |
|---|---|
| [AFTER_INSTALL.md](AFTER_INSTALL.md) | 单机安装完成后的两步：接入智能运维模型与接入告警来源 |
| [RELEASING.md](RELEASING.md) | 版本号规则、热修复流程、紧急改动回补仓库与接管既有容器服务 |
| [ACCEPTANCE.md](ACCEPTANCE.md) | 隔离虚拟机全流程发布验收步骤（安装、打断恢复、告警、升级与退回） |
| [hotfix-install.md](hotfix-install.md) | 双节点常驻程序增量热修：按两个发布标签自动比对、备份、替换与退回 |
| [IDENTITY_24H.md](IDENTITY_24H.md) | 双节点 24 小时短期凭据：自动轮换窗口、状态核对与安装绑定 |
| [COLD_START.md](COLD_START.md) | 冷启动恢复：错过自动续期窗口后重新签发双节点身份并恢复统一入口 |
| [REBOOT.md](REBOOT.md) | 整机重启与本机 Colima 虚拟机异常停止后的自动看护与恢复机制 |
| [generic-submit.md](generic-submit.md) | 统一作业提交：一份规格与七项操作、远端共用预约表与大内存错峰门禁 |
| [mac-jobs.md](mac-jobs.md) | 统一提交的本机容器执行端：资源上限、避让阈值与生命周期 |
| [usage-receipts.md](usage-receipts.md) | 作业使用回执、长票到期提醒与严重告警统一入队转发机制 |
| [dev-slot.md](dev-slot.md) | 远端节点开发槽与 `takt` 测试排队：cgroup 硬顶、bwrap 沙箱隔离与冒烟 |
| [dev-slot-control.md](dev-slot-control.md) | 双节点开发槽控制器部署、验收、退回与 Tailscale 登录等待处理 |
| [dev-slot-seat.md](dev-slot-seat.md) | 开发槽席位管理：动态挑核、人工/自动开位、让位与回收条件 |
| [storage.md](storage.md) | 受管存储只读预览、签名授权回收与按批准策略自动清理 |
| [对外契约](../integration/README.md) | 分配账、监控指标、告警事件、产物保留清单与交接总开关契约 |
| [RULEs/ARTIFACT_RETENTION_RULE.md](RULEs/ARTIFACT_RETENTION_RULE.md) | 新项目产物保留标注与交付验收规则 |
