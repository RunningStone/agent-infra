# 使用回执

每张作业到达终态并核实资源归还后，使用回执模块（`runtime/resident/receipts/usage_receipt.py`）自动为提交方生成一份资源使用摘要与下次申请额度建议；失败、撤销和退回测试期撤回的作业同样生成回执。

## 数据来源

| 来源 | 何时判定已归还 | 收集方式 |
|---|---|---|
| 统一作业提交（`jobs`） | 提交后台核实归还完成时 | 直接调用 `usage_receipt.py record`，从标准输入传入一行 JSON |
| 短作业通道 | 票目录出现 `finished.json`（远端闸门已关、槽位已空、产物已取回） | 定时任务每分钟只读扫描一次 |
| 长作业通道 | 票目录出现 `retired.json`（写端已退、传输已完成、槽位已空） | 同上 |
| 短通道起跑前撤销的单 | 调度历史确认已移除且起跑次数为零 | 仅在存在待确认撤销单时按号核查历史 |

长作业到期提醒与严重常驻告警也复用同一条本地队列（见下文「入队与转发」）。

## 核算与建议规则

- **未采集到的指标一律记为 `null`（文本显示「未知」）**，绝不用 `0` 冒充实测值。长作业在执行单元退出前读取一次 CPU、内存峰值（含单元内文件缓存）与磁盘峰值。
- **实际释放空间仅记录真实删除前后的实测差值**；归还阶段保留作业目录不删时记为「未知」。
- **下次申请建议**仅统计同工作流且同业务键前缀的历史正常完成单，取历史最大实测值后为内存和存储各留四分之一余量、为时长留一半余量。
- **服务启用前已结束的历史作业**仅用于计算额度建议基线，不补发历史回执。
- **摘要首行优先给出可读结论**，内部错误码附在括号内（例如：`case-1 没跑完：远端节点当时发生内存换出，被保护规则停下（代码：host-swapping-out）`）。

## 入队与转发

回执、到期提醒和严重告警共用同一本地持久化队列；采集与业务进程只负责无网落盘入队，不直接联网发信，也不借用其他会话身份：

1. 各业务模块离线入队：回执调 `record`（或由每分钟 `sweep` 收集），到期提醒调 `notice`，告警调 `alert`。
2. 运维管家配置的每分钟自动任务先只读运行 `usage_receipt.py pending`：队列为空时退出 `1`，当轮立即跳过，零模型调用开销。
3. 有待送记录时，在管家固定会话内运行 `usage_receipt.py forward`：严重告警直接输出给管家处置（如远端节点 Tailscale 登录待确认提醒由管家转告机主），使用回执与到期提醒由管家会话按 `requester` 转发并回写送达状态。

每单只投递一次；投递应答不明时先按批号幂等核查信箱避免重发。同一请求方在 3 分钟内连续结束的多张正常单自动合并为一封发送（失败单不延迟合并）。若回执/提醒超过 20 分钟未送达、告警超过 5 分钟无人取走或队列存在损坏记录，监控触发 `ComputeUsageReceiptUndelivered` 告警，恢复后自动解除。

### 告警入队格式

   打印出来的是入队那一刻的事。要说它现在还响不响，先核对：

   - 普通的严重告警去 Alertmanager 核。
   - `ComputeMacGuestStopped` 和 `ComputeMacGuestNotRestarted` 响的时候，Docker 连不上是正常的，用 `mac_guest.py` 核，[命令在这里](REBOOT.md)。打印 `up` 才是已经起来。打印 `dead`、`away`、`coming`，或者退出 1，都当还没好。
   - `ComputeAlertDeliveryUnavailable` 说的就是 Alertmanager 读不到，还读不到就算还在响。
   - 远端节点 登录的两条直接提醒主人，不用核。

从标准输入传入单行严格 JSON（不接受未定义字段或自由文本）：

```json
{"name": "ComputeIdentityExpiring", "site": "node-b", "started_at": 1767225600, "state": "firing", "remaining_seconds": 900}
```

`state` 取 `firing` 或 `resolved`，`remaining_seconds` 未知时填 `null`。同一事件、站点、开始时刻与状态仅首条入队（返回 `{"recorded": true}`，重复提交返回 `{"recorded": false}` 且退出 `0`）。

## 部署、核验与退回

- **安装**：`runtime/resident/receipts/usage_receipt.py` 与站点 `settings.json`，配合控制节点每分钟运行一次的 LaunchAgent（安装步骤 `item06-receipts-init` 与 `item06-receipts-service`），不停收单、不重启其他服务。
- **核对**：执行 `usage_receipt.py service running` 退出 `0`，1–2 分钟后 `last.json` 中 `problems` 为空。
- **退回**：先停用管家侧自动转发任务，再卸载定时 LaunchAgent 并还原文件；既有 `records/` 回执账本保留不删。

注意：失败原因与提醒文本按原样转发，提交方请勿将凭据或私有地址拼入自定义报错消息。
