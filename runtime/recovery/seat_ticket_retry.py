#!/usr/bin/python3 -IBS
"""开发位的票停在 RECONCILE、又没有人用过时，由人把它放回去收掉。在 Mac 的仓库目录里跑：

    /usr/bin/python3 -IBS runtime/recovery/seat_ticket_retry.py --site-dir SITE                 只看：有没有这样的票，能不能放
    /usr/bin/python3 -IBS runtime/recovery/seat_ticket_retry.py --site-dir SITE --go msg_x      放

只管两种票：
  一、没登记成、没交给调度器、没起跑，登记的时限也已经过了。放回去以后它起不来，在跑的驱动会先问远端节点有没有登记过，
      没有就记下「不许再登记」、拆掉空单元，写成 REJECTED；登记过就照平常归还。
  二、放行以后查不到调度器，作业自己起来、没等到人领、自己结束了。要调度器的历史里有这一行，号码、合同、机器、起跑次数和退出码
      全对得上才放。补上它的起跑时刻，由驱动照空票归还，写成 RELEASED。
这里只读调度器，不碰远端节点，也不替驱动下结论。

退出码：0 没有这样的票，或已经放了；10 有，现在还不能放，或只是看；20 没跑成。"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

BEGUN = ("armed_revision", "send_intent", "held", "release_at", "start", "lease", "exit", "history", "site_release", "release", "cancel")


def stuck(db):
    return [r for r in db["allocations"].values() if r["state"] == "RECONCILE"]


def ended_unclaimed(r, row, now):
    """When it started, if its own row in the history proves that it started once, found nobody and ended by itself."""
    from lf_protocol import fields, isint, native_ad, projection
    c, F = r["contract"], r["release_at"]
    row = projection(row)
    T = row.get("jobcurrentstartdate")
    good = fields(row, dict(projection(native_ad(c)), globaljobid=r["held"]["GlobalJobId"], clusterid=r["held"]["ClusterId"], procid=0, jobstatus=4,
                            numjobstarts=1, exitbysignal=False, exitcode=65, lastremotehost=c["slot"]))
    return T if good and isint(T, F, F+44) and isint(row.get("completiondate"), T, now) else None


def refusal(db, now, history=None):
    """Why this one is not put back, or None."""
    rows = stuck(db)
    if len(rows) != 1:
        return "卡住的票有 %d 张，这里一次只管一张" % len(rows)
    r = rows[0]
    begun = [k for k in BEGUN if r.get(k) not in (None, False)]
    if r.get("resume") == "MATCHING" and r.get("release_at") and r.get("held") and not set(begun) & {"start", "lease", "exit", "history", "site_release", "release", "cancel"}:
        if now <= r["release_at"]+90:
            return "它放行还不到一分半，再等等"
        if history is None or ended_unclaimed(r, history, now) is None:
            return "调度器的历史证明不了它起来过一次、没人领、自己结束了，找管家"
    elif r.get("resume") != "PENDING" or begun:
        return "这张票已经走过登记（停在 %s%s），不归这里管" % (r.get("resume"), "，有 "+"、".join(begun) if begun else "")
    end = r["contract"]["cutoff"] - 45
    if r["resume"] == "PENDING" and now <= end:
        return "它登记的时限还没过，%s UTC 以后再跑" % time.strftime("%H:%M:%S", time.gmtime(end))
    hand = (db.get("seat") or {}).get("hand")
    if hand and now < hand["until"]:
        return "开位令还有效，放了会马上再出一张新票。%s UTC 以后再跑" % time.strftime("%H:%M:%S", time.gmtime(hand["until"]))
    return None


def put_back(db, now, go, history=None):
    r, = stuck(db)
    if r["resume"] == "PENDING":
        r.update(state="PENDING", alarm=None)
    else:
        r.update(state="DRAINING", reason="EMPTY", start=ended_unclaimed(r, history, now), alarm=None)
    r["events"].append(dict(at=now, state=r["state"], reason="put back by hand: "+go))
    return r["key"]["allocation_id"]


def asked(db, values):
    """The one row of this ticket in the scheduler's history, read only."""
    from lf_resident import EVAL_FIELDS, NATIVE_FIELDS
    rows = stuck(db)
    if len(rows) != 1 or rows[0].get("resume") != "MATCHING":
        return None
    names = (NATIVE_FIELDS+EVAL_FIELDS+" ExitCode ExitBySignal CompletionDate").replace(" ", ",")
    where = "CIRunId =?= "+json.dumps(rows[0]["key"]["allocation_id"])
    tool = [values["DOCKER_BIN"], "--context", values["DOCKER_CONTEXT"], "exec", values["SUBMIT_CONTAINER"]]
    done = [subprocess.run([*tool, *words, "-constraint", where, "-json", "-attributes", names], stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=30, check=True).stdout for words in (("condor_q", "-allusers", "-nobatch"), ("condor_history",))]
    queued, ended = (json.loads(raw) if raw.strip() else [] for raw in done)
    return ended[0] if not queued and len(ended) == 1 else None


def main(argv):
    from integration import sites
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site-dir", type=Path, required=True)
    parser.add_argument("--go", help="批准记录号")
    options = parser.parse_args(argv)
    site = sites.select(options.site_dir)
    live = site.manifest["places"]["dev-slot-home"]["to"]
    if not live.startswith("~/") or ".." in Path(live).parts:
        raise ValueError("开发位控制目录必须位于当前用户家目录")
    sys.path.insert(0, str(Path(live).expanduser()))
    from lf_home_files import operator, state
    from lf_protocol import need, valid
    operator()
    store = state("control")
    db, now = store.snapshot(), int(time.time())
    history = asked(db, site.values)
    if not stuck(db):
        print("没有卡住的票")
        return 0
    if options.go is None:
        why = refusal(db, now, history)
        print("卡住的票：%s。%s" % ("、".join(r["key"]["allocation_id"] for r in stuck(db)), why or "可以放，加 --go 记录号"))
        return 10
    need(valid(options.go), "an order number is required")
    with store.transaction() as db:
        why = refusal(db, now, history)
        run = None if why else put_back(db, now, options.go, history)
    print("没放：%s" % why if why else "放回去了：%s。等几秒再看 lf_seat_ctl.py status，应当写成 REJECTED 或 RELEASED" % run)
    return 10 if why else 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from integration.render import Refuse
    try:
        sys.exit(main(sys.argv[1:]))
    except (Refuse, ImportError, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print("没跑成：%s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        sys.exit(20)
