# 重启后自动恢复

控制节点（Mac）或远端执行节点重启以后，统一入口可自动恢复：拉起容器和中继，签发一批新身份，核对队列和账本，全部一致后才开门接单。做不到就保持关门并发出告警。

自动恢复默认按站点 `authority.json` 授权运行。它不会打开开发槽，不会改变外部平台领取状态，也不会执行存储清理——这三项完全由交接阶段文件 `phase.json` 决定，重启不会修改 `phase.json`。

核心安全约束有六条：

1. 每次开机编号变化后最多尝试 2 次，且必须在 `authority.json` 载明的授权有效期内。
2. 队列空了才恢复。作业不重投，在跑的不动。
3. 有别人立的暂停或停止标记、换批断在半路、有票没收尾、账本少东西，一律不恢复，告警交人。
4. 远端节点 Tailscale SSH 登录需要机主二次确认时只告警，不绕过。
5. 不改 `phase.json`，不打开开发位，不清理任何文件。
6. 重启前入口是关的，恢复后仍然关着。

此外，当本机未整机重启但 [Mac 的 Colima 虚拟机异常停止](#mac-的虚拟机停了)时，看护程序可在满足多重停机证据的前提下自动拉起虚拟机（24 小时内最多两次），虚拟机仍在运行时绝不触碰。

## 组件与部署位置

通用恢复程序位于 `runtime/recovery/`，站点启动项与授权文件由外部站点包的 `reboot/` 目录提供（通过 `--site-dir` 渲染）：

| 位置 | 内容 |
|---|---|
| Mac `<常驻根目录>/reboot/` | `reboot_watch.py`（主看护程序，与 `cold_renewal.py`、`cold_host.py`、`starts.json` 同目录）、`authority.json`（恢复次数与有效期授权）、`after-boot.json`（恢复后顺带拉起的服务清单） |
| Mac `~/Library/LaunchAgents/local.agent-infra.<命名空间>.reboot-watch.plist` | 用户图形登录后运行，每 5 分钟巡检一次 |
| 远端节点 `<常驻根目录>/reboot/` | `reboot_host.py` 与 `boot-units.json`（顺带启动的用户单元清单） |
| 远端节点 `~/.config/systemd/user/<命名空间>-boot.service` | 开机时拉起中继容器、执行容器和网关，闸门全关。每次开机最多试 2 次，不碰身份、broker 和票。根据 `installed-boot.json` 判断开机编号是否变化 |
| 远端节点 `~/.config/systemd/user/<共享容器服务>.service` | 可选的 rootless Docker 开机单元（例如等待数据盘挂载就绪后再启动守护进程） |

手工停用与卸载命令（可重复执行）：

```sh
# Mac：卸载每 5 分钟巡检一次的 LaunchAgent（退出 0 即停用）
/usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/reboot/reboot_watch.py" agent off
# 远端节点：移除 default.target.wants 下的开机启动符号链接
/usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/reboot/reboot_host.py" unlink
```

安装和退回都不停任何在跑容器、中继、broker 和作业，也不执行 `systemctl --user daemon-reload`（开机单元通过在 `default.target.wants` 中放置符号链接在下次开机时生效，避免重载影响现役其他用户服务的运行期内存限额）。

## 平时它做什么

每 5 分钟巡检一次。先看 Mac 的虚拟机，停着就按[下一节](#mac-的虚拟机停了)拉起来。一切正常就记下：两台机器的开机编号、队列、历史、运行目录、入口开没开。远端节点的开机编号每天问一次。

看到不正常，先比开机编号。没变就是别的故障，它不管，由健康检查告警。读回是空的算没应答，不算变了。变了才是重启过，按以下顺序执行：

1. 先核三样，都过了才动手关门：
   1. 授权还没到期，次数没用完；
   2. 现场的暂停和停止标记都是这次重启留下的；
   3. 没有正在进行的签发和换批（使用续期程序自己的锁判断）。

   然后立 `ROTATION-PAUSE`，撤下续期程序。暂停里写着放行号和这次的开机编号，原文先存进自己的记录，以后只按原字节认。核不过就什么都不动；别人立的暂停和停止标记马上告警交人。
2. 等 Mac 的 Docker、队列和远端节点都能应答。
3. 队列里还有作业就不恢复。只把容器和中继起来，让另一台机器上还活着的作业能报结果，马上告警。**作业不会重投**，等它自己结束或由人处理。
4. 队列空了才恢复：
   1. 拿着队列锁和派工锁，核实没有作业，短票、长票、开发票都收尾了，两站里没有作业进程，历史和运行目录跟重启前比一样都不少；远端节点闸门全关，两端中继没有停止标记，容器起得来，应答的队列是登记的那个，启动项换得到新编号，两端 broker 和闸门文件跟登记的一字不差；
   2. 停监督器，关原生入口，登记队列的新地址，再核一遍账本；
   3. 两端起容器和网关；
   4. 签一批新身份，起 TLS 中继，两站认新身份；
   5. 核两站都关着、空闲；
   6. 两端起 broker，登记期限，换上下一代续期程序；
   7. 监督器读到两站，续期程序接手；
   8. 撤暂停，七项健康全绿，再比一次账本。重启前入口是关的，就不打开。
5. 已经动过手又不成的，重新关门，隔 5 分钟再试，一共最多 2 次。

备好了、从没送出去的长票不算没收尾，判定标准见[冷启动](COLD_START.md#它做什么)第 1 步。

**身份没过期也会另签一批。** 重启以后 broker 和它的期限都要重来，统一走签新批单一路径更稳健。

恢复以后，如果重启的是远端节点，再按 `after-boot.json` 顺带拉起：

- 开发槽的站点服务（装了才起，记住执行容器本次启动时间，起来不等于开位）；
- 开发槽的看门程序（仅当 `phase.json` 为已交接状态时才起；测试期一律不起）。

正开着的开发槽席位不自动恢复。这两项没起来只告警，不影响已经恢复的统一入口。

## Mac 的虚拟机停了

虚拟机自己崩了、Mac 没重启时，launchd 仍可能显示启动项为 running（前台包装进程未退出）。由于调度队列、监控和 Akmatori 都在虚拟机里，告警系统自身无法外发，因此停机判定和通知都在宿主机侧完成。

**怎样才算停了。** Docker 不应答，并且下面三样都对上：

- `colima list` 写着 `Stopped`；
- 没有对应的 `limactl hostagent` 进程；
- 虚拟机的两个磁盘文件没有任何程序打开。

有一样读不出或对不上，就不当成停了；有人正在起停它，3 分钟内也不算。只读检测脚本 `mac_guest.py` 可手工运行：

```sh
# 打印 up 在跑，coming 正在起停，dead 停了，away 停了而且启动项没加载。说不清时写原因，退出 1
/usr/bin/python3 -IBS "${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/health/mac_guest.py"
```

**谁通知。** `resident_notice.py` 每 10 秒跑一次，读不到 Alertmanager 时顺手检查虚拟机。连续两次确认为停机才报，在桌面弹窗并写入待转发清单：

| 告警名 | 意思 | 怎么办 |
|---|---|---|
| `ComputeMacGuestStopped` | 虚拟机停了 | 先等看护拉起；若是人工用 `bootout` 停的，照下一节启动 |
| `ComputeMacGuestNotRestarted` | 停了 15 分钟还没起来 | 人工介入，查看 `reboot/watch.log`，按下一节拉起后执行恢复 |
| `ComputeAlertDeliveryUnavailable` | 读不到 Alertmanager，但未查实虚拟机停机 | Docker 应答时检查 Alertmanager 容器；Docker 不应答时等待 3 分钟复核 |

**谁拉起。** 看护每 5 分钟看一次，隔 30 秒复核仍为停机后执行 `launchctl kickstart -k`（24 小时内最多两次）。拉起当轮到此为止，下一轮再按开机编号变化恢复统一入口。

## 停和起 Mac 的虚拟机

人工维护时只用 `launchctl bootout` 停，等到查不到该服务后再 `bootstrap` 起，**不要直接用 `colima stop` 或 `colima restart`**（否则 launchd 状态与实际虚拟机脱节，看护会误判为崩溃自动拉起）：

```sh
P=$(ls ~/Library/LaunchAgents/*.colima-default.plist); U=gui/$(id -u); S=$U/$(basename "$P" .plist)
launchctl bootout "$S"
until launchctl print "$S" 2>&1 | grep -q "Could not find service"; do sleep 2; done
colima list   # 确认 default 为 Stopped 后再继续
launchctl bootstrap "$U" "$P"
```

停机前确保统一入口无在途作业、需要优雅停机的数据库容器已提前 `docker stop`，并将停机窗口控制在 15 分钟以内，不要手工立 `ROTATION-PAUSE`。

## 告警和人工处理

告警名是 `ComputeRebootNotRecovered`。人工介入命令：

```sh
cd /private/tmp
W="${AGENT_INFRA_RESIDENT_ROOT:-$HOME/.agent-infra/resident}/reboot/reboot_watch.py"
/usr/bin/python3 -IBS "$W" check                    # 只看，什么都不改
/usr/bin/python3 -IBS "$W" recover --go <放行记录号> # 手工恢复一次（0 做完，1 没做，3 停在半路且门关着）
/usr/bin/python3 -IBS "$W" forget                   # 标记本次重启已处理完
```

手工 `recover` 同样校验开机编号确实变化且两端均能应答；非重启故障请走[冷启动](COLD_START.md)。

## 离线回归验证

修改恢复代码后，在控制节点运行以下离线验证（不碰线上服务，不连远端节点）：

```sh
python3 -m unittest tests.test_reboot_watch tests.test_mac_guest tests.test_cold_start
/usr/bin/python3 -IBS runtime/recovery/try_reboot_host.py   # 最后一行应为 ALL PASS
/usr/bin/python3 -IBS runtime/recovery/try_reboot.py        # 全链路断点恢复演练，最后一行应为 ALL PASS
```

## 重启后的每日额度核销

Mac 或其虚拟机重启并恢复成功后，看护按站点的 `after-boot.json` 调用一次 `akmatori_budget_settle.py auto`。仅执行节点重启时不核销。脚本读取看护授权，等待续账锁最多 90 秒，核对六个组件的健康、实例、启动时刻、额度、策略和告警。相同开机编号不会重复记账。核对失败时检查 `cases.log`，可用 `look` 复核，再按独立授权执行 `settle`。回退程序时保留额度账和回执。

常驻 Runner 每次以控制组的实际内存上限计入预算。重启后先核对单元状态、控制组、内存上限及禁用交换空间，再接受新开发位。

### 虚拟机异常退出

进程管理器仍显示运行时，仍要核对虚拟机进程和队列心跳。自动拉起后核实服务状态和待转发通知。崩溃恢复演练限于独立测试虚拟机。
