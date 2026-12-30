# 安装后的两步

`up` 装完，智能运维还没有模型，告警也没有人收。这两步要用你自己的账号，仓库不代办。

## 接模型

1. 在 `local.env` 里写 `MODEL_EGRESS=yes`，`up` 做完时会说这个文件在哪。然后跑 `cli/agent-infra up --yes`。只有 Akmatori Agent 这一个容器会因此能访问外网。
2. 打开 Akmatori，用 `up` 做完时给的命令看口令。在设置里填模型和密钥，启用它。
3. 跑 `cli/agent-infra status`，「智能运维未接通」不再出现。这只说明配置有了，再让它做一次真实调查才算接通。

## 接告警

1. 在 Akmatori 里新建一个 Alertmanager 类型的告警来源，自己定一个口令，记下它的编号。
2. 把口令写进 Alertmanager 的数据卷。`up` 做完时会给出这条命令，地址和名字都已填好。执行后粘贴口令，按回车，再按 Ctrl-D。
3. 在 `local.env` 里写 `AKMATORI_ALERT_SOURCE=<编号>`，跑 `cli/agent-infra up --yes`。
4. 停掉任意一个监控目标两分钟再启动，确认 Akmatori 里同一条告警先触发、后恢复。`status` 只看得出配置了没有，看不出有没有真的送到。
