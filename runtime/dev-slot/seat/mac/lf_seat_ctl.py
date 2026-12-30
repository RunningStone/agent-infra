"""Hand entry for the development seat, on the Mac.
  lf_seat_ctl.py status                              read only: lane, tickets, orders, why it is not open.
                                                     prepared: a unit on @@REMOTE_NODE@@ without a ticket
  lf_seat_ctl.py open MINUTES --go ORDER             one seat, now or as soon as the machine has room; 1 to 60 minutes
  lf_seat_ctl.py close --go ORDER                    stop taking tasks, ten minutes to finish, then stop and return
  lf_seat_ctl.py lane SEAT|OFF --go ORDER            SEAT: open by itself whenever there is work (after the hand-over);
                                                     OFF, as installed: only by hand. OFF also closes an open seat
                                                     and gives back a prepared unit that has no ticket yet
  lf_seat_ctl.py back --go ORDER                     the way back to the trial: lane OFF and no new seat. An open one takes no new task and is
                                                     returned as soon as its running tasks have ended, at the latest when it would have ended
                                                     anyway. Exit 1 and for whom, as long as one is there. A seat that was opened by hand
                                                     belongs to the trial as well: it is neither waited for nor touched
  lf_seat_ctl.py left                                read only: the seat that the way back waits for and until when, or nothing
It writes the control ledger only. The driver acts on it; nothing here sends, removes or signals anything."""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lf_seat_desk as desk
from lf_protocol import need, valid


def report(db, now, asked=None):
    s = db.get("seat") or desk.seat({})
    rows = [dict(run=k, state=r["state"], reason=r.get("reason"), start=r.get("start"), alarm=r.get("alarm"),
                 outcome=(r.get("release") or {}).get("outcome")) for k, r in db["allocations"].items()]
    return dict(at=now, lane=s["lane"], opened=s["n"], hand=s["hand"], close=s["close"], failed=s["failed"],
                wait_s=max(0, s["not_before"]-now), log=s.get("log", [])[-5:],
                open=[r for r in rows if r["state"] not in desk.DONE], last=rows[-3:],
                prepared=desk.prepared(db, asked, now))


def automatic(db):
    """(ticket, its record) of the seat that opened by itself and is not returned yet, else None."""
    by_hand = ((db.get("seat") or {}).get("hand") or {}).get("used")
    return next(((run, r) for run, r in db["allocations"].items() if r["state"] not in desk.DONE and r["contract"]["offer"]["run_id"] != by_hand), None)


def left(db, now, asked=None):
    """What is still to be returned, in words for the owner; "" when there is nothing, or only a seat that was opened by hand. asked: see desk.prepared."""
    mine = automatic(db)
    if not mine:
        unit = desk.prepared(db, asked, now)
        return "@@REMOTE_NODE@@ 上替席位 %s 准备的单元还没收回；它没有票，不会起跑，连得上 @@REMOTE_NODE@@ 就收" % unit["run"] if unit and unit["returning"] else ""
    run, r = mine
    until = r.get("term_at") or r["contract"]["cutoff"]            # without a start it leaves the queue when its start window is over
    when = "最晚 %s UTC 停，约还要 %d 分钟，停后再收尾" % (time.strftime("%m-%d %H:%M", time.gmtime(until)), -(-(until-now)//60)) if until > now else "已经到时，正在收尾；几分钟后还在就要人看"
    return "@@REMOTE_NODE@@ 的席位 %s 还没归还%s，%s" % (run, "（不领新任务，在跑的跑完就还）" if r.get("term_at") else "（还没起来，不会再放行）", when)+("；票账有告警 "+str(r["alarm"])+"，要人看" if r.get("alarm") else "")


def change(db, words, go, now):
    s, verb = desk.seat(db), words[0]
    live = [k for k, r in db["allocations"].items() if r["state"] not in desk.DONE]
    ordered = s["close"] if s["close"] and not s["close"].get("back") else None             # one of the way back gives way to one by hand
    if verb == "lane":
        need(len(words) == 2 and words[1] in ("SEAT", "OFF"), "lane SEAT|OFF")
        s["lane"] = words[1]
        if words[1] == "OFF":
            s["hand"] = None
            s["close"] = ordered or (dict(run=live[0], why=go, at=now) if live else None)
    elif verb == "back":
        need(words == ["back"], "back")
        s["lane"], mine = "OFF", automatic(db)
        s["close"] = s["close"] or (dict(run=mine[0], why=go, at=now, back=True) if mine else None)
    elif verb == "open":
        need(len(words) == 2 and words[1].isdigit() and 1 <= int(words[1]) <= 60, "open 1..60 minutes")
        need(not live, "a seat is open or on its way")
        s["hand"], s["not_before"] = dict(until=now+60*int(words[1]), go=go, at=now, used=""), 0
    else:
        need(words == ["close"], "close")
        s["hand"] = None
        need(live, "no seat is open")
        s["close"] = ordered or dict(run=live[0], why=go, at=now)
    s["log"] = [*s.get("log", [])[-49:], dict(at=now, go=go, words=words)]


def main(argv):
    from lf_home_files import operator, state
    operator()
    store, now = state("control"), int(time.time())
    asked = lambda: state("management").snapshot().get("offer_intent")
    if argv == ["left"]:
        return print(left(store.snapshot(), now, asked()))
    if argv[:1] != ["status"]:
        need(len(argv) >= 3 and argv[-2] == "--go" and valid(argv[-1]), "an order number is required")
        with store.transaction() as db:
            change(db, argv[:-2], argv[-1], now)
    print(json.dumps(report(store.snapshot(), now, asked()), ensure_ascii=False, indent=1, sort_keys=True))
    if argv[:1] == ["back"]:
        sys.exit(left(store.snapshot(), now, asked()) or 0)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
