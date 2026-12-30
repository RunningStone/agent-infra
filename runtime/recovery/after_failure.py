#!/usr/bin/python3 -IBS
"""续期程序自己记了失败以后，先认是哪一种；失败发生在换证以前的，把失败留下的标记移开，好让冷启动接着做。

after_failure.py look                    只读：认是哪一种
after_failure.py clear --go msg_<放行号>  只清「换证以前就失败」这一种，做完再跑 cold_renewal.py run，用另一个放行号

续期程序记失败时留下三样：FAILED.json，入口的 STOP，关着的原生提交门。冷启动见到任何一样都拒绝。clear 做的事：
先立冷启动自己的那种暂停，再把原生门恢复成平时的样子，再把 STOP 和 FAILED.json 移开留底。每一刻都至少有一样挡着入口。
不签东西，不碰两端、broker、监督器、队列和作业。不是这个续期程序立的标记一律不碰，有一项核不清就什么都不动。

look 的退出码：0 可以 clear。2 没有失败标记，不用清，直接看冷启动的 check。1 不能清，照它写的做；写着「换到一半」的，现场保持关着，马上找管家。
clear 的退出码：0 清好了，暂停还在，接着跑冷启动。1 什么都没动。3 做到一半，暂停还在，入口关着，换一个放行号再跑 clear，它接着做剩下的。"""
import contextlib
import json
import os
import re
import runpy
import sys
import time
import types
from pathlib import Path

SPACE = runpy.run_path(str(Path(__file__).resolve().with_name("cold_renewal.py")), run_name="after_failure_base")["main"].__globals__
WITHIN = 180            # the marks of one failure are made within this many seconds


class Cold:
    """cold_renewal.py's own functions, and the places that it finds. Nothing of it is changed."""
    def __getattr__(self, name):
        return SPACE[name]


cold = Cold()


def need(good, words):
    if not good:
        raise cold.Stop(words)


def row(path):
    return json.loads(cold.read(path))


def tried(last):
    """{batch: whether it was taken back} of every switch-over begun since the batch in force."""
    found = {}
    for path in cold.BATCHES.glob("b*/a2-hot-attempt.json"):
        if json.loads(path.read_bytes())["at"] >= last["activated_at"] and not os.path.lexists(path.with_name("activation.json")):
            found[path.parent.name] = os.path.lexists(path.with_name("a2-hot-rollback-verified.json"))
    return found


def question():
    """Everything that has to hold, and not one change."""
    cold.locate(); order, w, hot, _, contract, fence = found = cold.program()
    s = types.SimpleNamespace(found=found, order=order, w=w, hot=hot, last=cold.newest(), failure=None, stop=None)
    scope = cold.OLD/"release/continuity"/("window-"+order["go"])
    s.raw = cold.leftover(s.last)                           # a pause of somebody else ends it here
    begun = tried(s.last); torn = sorted(batch for batch, back in begun.items() if not back)
    need(not torn, "换到一半，没有收尾："+"、".join(torn)+"。现场保持关着，不要重启任何一件，不要跑冷启动，马上找管家")
    failures = [path for path in cold.RETRY.glob("a2-controller-r*/release/continuity/window-*/FAILED.json") if json.loads(path.read_bytes())["at"] >= s.last["activated_at"]]
    stops = [path for path in cold.FENCES if os.path.lexists(path)]; entry = fence.ENTRY/"STOP"
    if failures:
        need(failures == [scope/"FAILED.json"], "失败不是现在这个续期程序记的，找管家")
        s.failure = scope/"FAILED.json"; s.why = why = row(s.failure)
        need(set(why) == {"generation", "go", "batch", "reason", "at"} and (why["generation"], why["go"], why["batch"]) == (contract.GENERATION, order["go"], s.last["batch"]),
             "失败记录说的不是现行这一批，找管家")
        need(why["reason"] != "resident lifecycle completion is missing" and not begun, "换证已经动过，不是换证以前的失败，找管家")
    need(stops in ([], [entry]), "还立着别的停止标记："+"、".join(path.parent.name+"/"+path.name for path in stops if path != entry)+"。谁立的谁来撤")
    if stops:
        need(s.failure, "没有失败记录，却立着入口的 STOP，不是这次失败留下的。谁立的谁来撤")
        mark = row(entry)
        need(set(mark) == {"generation", "authority", "closed_at", "reason"} and (mark["generation"], mark["authority"], mark["reason"]) == (contract.GENERATION, order["go"], why["reason"])
             and 0 <= mark["closed_at"]-why["at"] <= WITHIN, "入口的 STOP 不是这个续期程序这次立的，没有动它。谁立的谁来撤")
        s.stop = entry
    now = cold.agent()
    if now is not None and now[0]:
        raise cold.Later("续期程序还在跑，进程 %d。等它自己停下" % now[0])
    s.loaded = now is not None
    _, s.prod = cold.production(w, {"go": order["go"], "not_after": int(time.time())+120, "ep_containers": order["ep_containers"]}, s.last["batch"], {}, cold.BATCHES, int(time.time())+1800)
    cold.empty(s.prod.supervisor)
    s.gate = fence.NativeGate(s.prod, int(time.time())+90); s.open = s.gate.entry["N"].OPEN; there = s.gate.path.read_bytes()
    s.shut = there != s.open
    if s.shut:
        before = scope/"native-gate-before.conf"            # the renewal program keeps what it replaces, and only if it was the usual one
        need(s.failure and there == s.gate.closed and os.path.lexists(before) and cold.read(before) == s.open, "原生提交门关着，但不是这次失败关的，没有动它。找管家")
    if not (s.failure or s.shut):
        return s
    law = cold.relays(order, json.loads(cold.read(cold.RUNTIME))); cold.lineage(order, law, contract)
    seen = cold.ends("look", {"end": int(time.time())+90, "code": law["code"], "return_by": law["locator_until"], "gateway_pids": law["gateway_pids"], "tls_pids": law["tls_pids"], "runs": cold.RUNS}, contract)
    for site, end in seen.items():                          # the batch before stays on record beside this one until the next renewal; a newer one must not be there
        need(end["pointer"]["active"] == end["loaded"]["active"] == max(end["pointer"]["epochs"], key=lambda epoch: epoch["issued_at"])["batch"] == s.last["batch"],
             site+" 的中继用的不是现行这一批，或已经登记了更新的一批，换证已经动过。现场保持关着，找管家")
    cold.untaken(cold.unswitched(s.last), seen)
    return s


def words(s):
    left = [name for name, there in (("FAILED.json", s.failure), ("入口的 STOP", s.stop), ("关着的原生门", s.shut)) if there]
    return "现行批次 %s，到期 %s。%s" % (s.last["batch"], cold.clock(s.last["common_not_after"]), "要清的：" + "、".join(left) if left else "没有续期失败留下的标记")


def aside(path, to):
    """Moved within one disk, never deleted, and never over anything."""
    os.link(path, to); os.unlink(path)
    cold.synced(to.parent); cold.synced(path.parent)


def clear(go):
    began, at, doing = int(time.time()), 1, "核对"
    try:
        s = question(); room = cold.RETRY/("a2-cold-"+go)
        need(not os.path.lexists(room), "放行号 %s 用过了，换一个新的" % go)
        if not (s.failure or s.shut):
            print(words(s)+"，不用清"); return 0
        if s.loaded:                                        # it has ended by itself and only its registration is left
            cold.agent_off()
        with contextlib.ExitStack() as held:
            until = time.monotonic()+12
            for path in cold.LOCKS:
                held.callback(os.close, cold.lock(path, until))
            with s.w["single_operator"]("rotation-window"):
                s = question(); need(not s.loaded, "续期程序又被人拉起来了")
                doing = "立暂停"; room.mkdir(mode=0o700)
                raw = s.raw or cold.encode({"schema": cold.SCHEMA, "reason": "after-failure", "go": go, "anchor": s.last["batch"], "at": began})
                cold.swap(room/"pause.json", raw)
                if not s.raw:
                    cold.claim(raw)
                at = 3; cold.still(raw)
                if s.shut:
                    doing = "恢复原生提交门"; s.hot.reopen_native(s.gate, s.open)
                cold.still(raw)
                if s.stop:
                    doing = "移开入口的 STOP"; aside(s.stop, room/"entry-STOP.json")
                if s.failure:                               # the last one: as long as it is there, a second run knows what this is about
                    doing = "移开 FAILED.json"; cold.swap(room/"failed-renewal.json", cold.read(s.failure)); aside(s.failure, s.failure.with_name("FAILED-cleared-"+go+".json"))
                doing = "读回"; cold.fences(); cold.untorn(s.last); cold.open_gate(s.prod, s.found[5]); cold.still(raw)
        print("清好了，留底在 %s。暂停还在，入口关着。接着跑 cold_renewal.py check，退出 0 再用另一个放行号跑 run" % room.name)
        return 0
    except (Exception, KeyboardInterrupt) as error:
        print("%s停在「%s」：%s" % ({1: "什么都没动。", 3: "做到一半，暂停还在，入口关着。换一个放行号再跑 clear。"}[at], doing, cold.safe(error)), file=sys.stderr)
        return at


def main(args):
    if args == ["look"]:
        try:
            s = question()
        except Exception as error:
            print(("现在不是时候：" if isinstance(error, cold.Later) else "不能清：")+cold.safe(error)); return 1
        print(words(s)); return 0 if s.failure or s.shut else 2
    if len(args) == 3 and args[:2] == ["clear", "--go"] and re.fullmatch("msg_[0-9a-f]{12}", args[2]):
        return clear(args[2])
    print(__doc__, file=sys.stderr); return 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
