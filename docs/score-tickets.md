# 换评分票册

从 Mac 的引擎仓库执行。先设置 `AGENT_INFRA_SITE_DIR` 指向配对的私有站点包。站点须提供封存的评分模块、守护脚本和策略。公开示例只演示配置结构。变量名以站点的 `SCORE_TICKETS_KEY` 和 `SCORE_RERUNS_KEY` 为准。 `PACKAGE` 是私有票包目录，`SEAL` 是独审交来的
`SHA256SUMS` 文件本身的 SHA-256。 `PRIVATE` 是现场的 0600 发布配置，
`OUT` 是仓库外还没有的目录，`GO` 是本轮放行的消息编号，形如
`msg_xxxxxxxxxxxx`，后十二位为十六进制。装和退各用当次的放行编号。

私有配置沿用发布用的两端目录和 远端节点 SSH。`SCORE_RERUNS_SHA` 未填时用
原重跑清单的摘要。装过更新后的重跑清单时，把 `prepare` 打印的新值写进正式发布配置，
供 `integration.resident check --against release` 使用。
`SELFTEST` 是 远端节点 私有暂存目录中本包 `score/selftest.json` 的物理绝对路径，
仅在 `prepare --selftest` 传入。先在另有许可的暂存目录用票包的
`site/` 作 `code/`，依次跑 `score_site.py kit`、`locks`、`inputs`
和 `selftest`，每步都要通过。新自检凭据须是本包模块、票册、守护程序及重跑清单所得，
权限 0400，入口账号及其组所有，单链接。自检六小时内可用。

```sh
python3 -B -m integration.score_tickets prepare --package "$PACKAGE" --seal "$SEAL" --private "$PRIVATE" --selftest "$SELFTEST" --out "$OUT"
python3 -B -m integration.score_tickets check --out "$OUT"
python3 -B -m integration.score_tickets apply --out "$OUT" --go "$GO"
python3 -B -m integration.score_tickets verify --out "$OUT"
python3 -B -m integration.score_tickets back --out "$OUT" --go "$GO"
```

按前四条安装和验收。需要退回时用第五条，仍用原 `OUT`。
成功时 `apply`、`verify`、`back` 都打印当前入口接受的票数和自检结果。
验收通过后将 `prepare` 打印的两项评分摘要用于下次正式发布配置，
并将发布清单中 评分模块 的基线摘要对齐到生成的后像。

## 票包和预备

文件表使用站点的命名空间，示例为 `agentinfra.score-files/1`。 `SHA256SUMS` 要逐件覆盖交付文件。
`files.json` 列出两端目标、后像来源和长度加摘要。 `before/` 带票册、模块和策略
两件的前像，`after/` 带策略两件的后像，`site/` 带站点代码和后像票册。
只换重跑清单的包也带两份相同的票册，由文件表把它列为未换文件。
换重跑清单的包带 `before/reruns.json`，保留已有继任条目和签过的票。
预备和安装前在 远端节点 逐个用 `getfacl -R -s -p` 核可收票的 `cp -a` 来源，
读不全或有附加 ACL 就拒绝。
从票册的 `kit` 前后差异得出要换的 `kit/known/` 文件。新加的前像用
`null`，删除的 `after` 和 `from` 用 `null`。自检凭据由预备命令
直接从 远端节点 读取。保留私有配置及原 `OUT`，里面有两端的前后像和旧自检凭据。

预备按仓库模板和新票册摘要生成模块，用两端现行策略各生成自己的后像。
两类生成结果都要和封签后像逐字节相同。策略文件只换评分模块摘要的字节。
预备核对旧票条目和输入清单摘要，拒绝时列出受影响的票键。
装前还会读一次两端签发记录。

`check` 打印每件的 `before`、`after` 或 `other`，同时核权限、属主属组和
链接数。有 `other` 或有一端读不到，它以非零退出。装退遇到同样情况会在变更前拒绝。
`verify` 通过现场入口自己的 `authority.policy()` 和
`load_workflow()` 验收可收票，并重新生成模块以核对 远端节点 的实际字节。

## 窗口和中断

工具先查两端评分、已放行短票、统一入口和开发位，再在原队列锁下查一次和停收。
Mac 上缺少 `finished.json` 的旧短票，可凭 远端节点 终态和统一队列读回确认结束。
两端的运行号、契约和作业号须一致，作业已从队列消失。停收前后都重新核对。
Mac 的队列锁是 `<常驻根目录>/supervisor/queue-mutation.lock`。
远端节点 换件时持有短票与长票的站点锁。续期有效期、批次、活动中继、阶段原件和启用记录
都要相符。离续期前后五分钟、续期在推迟或失败，或已有续期暂停标记时，等条件恢复再跑。
窗口须容得下本轮换件和预留的退回时间。

工具自己建两端评分入口的 `STOP`，换文件和入口验收后，只撤当次建立的标记。
安装先 远端节点 后 Mac，退回先 Mac 后 远端节点。文件每次整件替换，读回核对后才往下走。
评分尝试、签发和结果记录留在原处。

命令中断就用原 `OUT` 重跑同一条命令，或跑 `back`。每次重新读取两端，
装前取过的读回不能用于退回。通过初检后发生的错误会尝试用新的读回自动收尾。
停收按首次建立标记计时，重跑不会续长原时限。十五分钟内为换件、退回和放开分配时间，
两端各有监护在时限内按各自的确认记录收尾。连不上 远端节点 时，从新发起的操作不会停住 Mac。

若两端在最后确认时失联，各自可能先回到不同的完整版本。连通后用原 `OUT` 执行
`check`，再以 `back` 收齐旧版或以 `apply` 收齐新版。两端监护均留有本轮收尾回执时，
工具认得这类中断。若主机或监护停机、文件遭外部修改、磁盘无法写入，十五分钟内放开
需要主机和文件重新可用。保留原 `OUT` 和评分入口下的 `.score-ticket-change/`，
交给 Home 查当次记录，尤其是存在时的 `watch-error`。

## 离线回归

用 `python3 -B -m unittest tests.test_score_tickets` 核对独立读回程序、文件权限、重跑摘要与续期记录。配对站点另用合成票包和两端临时目录验证多次中断、恢复、装退顺序和已签票保护。
