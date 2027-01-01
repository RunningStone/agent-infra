"""Counts the shared NODEB booking table (nodeb-eval/authority/site.json) again and replaces it, all in one hold of site.lock.

The table says what other work has been promised here and cannot be measured yet: what the original entrance has registered, less what that already
uses. Our own tickets are looked at but not written down. Each lane adds the others itself, and a ticket in the table would stand in its own way.
Whatever is not clear is an error. Then nothing is written, and the table that is there runs out by itself.

A table that this program did not write was written by a person. It stands until it runs out. Nobody knows whether that person takes site.lock, so
the bytes are compared again just before the replacement and just after it."""
import os
import re
import time
from importlib.util import find_spec
from pathlib import Path

import given_back
import site_pool
from authority import permit
import long_resources
from long_resources import BASE, GEN_ROOT, SYSTEM_SITE, UID, booked, facts
from long_ticket import accepted, digest
from order_model import GIB, MIB, bounded, decode, encode, exact
from original_entrance import CORES, OriginalEntrance
from protected_io import directory, read, save, sync

ALLOCATABLE = getattr(long_resources, "ALLOCATABLE", range(CORES))
TABLE, HOLD = SYSTEM_SITE / "site.json", SYSTEM_SITE / "bookings.hold"
TERMS = Path(__file__).resolve().with_name("bookings.json")     # which standing agreement covers our use of this machine, and the disk limit
WRITTEN = GEN_ROOT / "jobs/bookings.json"                       # the digest of the last table that came from here
COMMITMENTS = Path("@@NODEB_HOME@@/@@REMOTE_COMMITMENTS_REL@@")
FIELDS = ("schema", "observed_at", "until", "unrealized_memory", "unrealized_root", "unrealized_data", "unrealized_cores", "io_ceiling_pct", "peer_clearance")
EVERY, VALID = 180, 600                                         # seconds; two rounds may be lost
LATE = 600                                                      # a ticket this long past its return time has to be gone
DISK = 32 * GIB                                                 # of one that names no disk; the most that one has named is 30


def need(ok, why):
    if not ok:
        raise ValueError(why)


def terms():
    """From the installed file, never from the table before: a number given for one job must not go on covering others."""
    try:
        row = decode(read(TERMS, 4096, UID))
        exact(row, ("schema", "peer_clearance", "io_ceiling_pct"), "fields")
        need(row["schema"] == "agent-infra.bookings/1" and type(row["peer_clearance"]) is str and re.fullmatch(r"msg_[a-f0-9]{12}|e[0-9]{3,12}", row["peer_clearance"])
             and bounded(row["io_ceiling_pct"], 1, 100), "values")
        return row
    except (OSError, ValueError, TypeError) as why:
        raise ValueError("配置里没有可用的协调编号和磁盘上限（bookings.json）：" + (str(why) or type(why).__name__)) from why


def table():
    return read(TABLE, 32768, UID, 0o400) if os.path.lexists(TABLE) else None


def written():
    try:
        return decode(read(WRITTEN, 4096, UID))["sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def ours(now):
    """Each ticket of ours that is not given back can be read, and nothing of it is still alive long after its time. However many there are, the
    containers and the processes are looked at once: site.lock is held meanwhile."""
    late = {}
    for base, back in ((site_pool.SHORT_ROOT, lambda folder: decode(read(folder / "armed.json", MIB, UID))["return_by"]), (BASE, lambda folder: accepted(BASE, folder.name)[2]["return_by"])):
        for folder, _ in given_back.standing(base):
            try:
                if now > back(folder) + LATE:
                    late[folder.name] = given_back.names(base, folder.name)
            except (OSError, ValueError, KeyError, TypeError) as why:
                raise ValueError("自己的票读不全：" + folder.name + "：" + (str(why) or type(why).__name__)) from why
    left = given_back.alive(late) if late else {}
    need(not left, "自己的票过了归还时间还没归还：" + "、".join(sorted(left)))


def held_up_by(number, now):
    """Signed tickets that have not started and name this number. They start only while the table names it too."""
    found = []
    for base, begun, last in ((site_pool.SHORT_ROOT, "native-running.json", lambda run: permit(SYSTEM_SITE, run)[1]["not_after"]),
                              (BASE, "consumed.json", lambda run: accepted(BASE, run)[2]["cutoff"])):
        for folder in sorted((base / "authority/approvals").iterdir()):
            try:
                papers = [folder / name for name in ("reservation.json", "share.json") if (folder / name).exists()]
                if any(decode(read(paper, MIB, UID))["peer_clearance"] == number for paper in papers) and last(folder.name) > now \
                        and not any((base / "runs" / folder.name / name).exists() for name in (begun, "terminal.json")):
                    found.append(folder.name)
            except (OSError, ValueError, KeyError, TypeError):
                continue                            # its own lane does not accept it either, so it cannot start
    return found + seat(number)


def seat(number):
    """The same for a development seat: offered with this number and not running yet."""
    try:
        now = decode(read(GEN_ROOT / "lf-site/service/state.json", 16 * MIB, UID))
        run = now["box"] and now["box"]["run"]
        if not run or now["offers"][run]["peer_clearance"] != number:
            return []
        jobs = decode(read(GEN_ROOT / "lf-site/ledger/dev-occupancy.json", MIB, UID))["jobs"]
        return [] if any((job["run"], job["phase"]) == (run, "ACTIVE") for job in jobs) else [run]
    except (OSError, ValueError, KeyError, TypeError):
        return []                                   # no seat here, or not to be read: NODEB does not wait for the seat's own books


def closing_file():
    return WRITTEN.with_name("bookings-closing.json")


def closing_since():
    """Persisted first-seen timestamps of closing registrations, preserved across refreshes and restarts."""
    try:
        raw = decode(read(closing_file(), 65536, UID))
    except (OSError, ValueError, TypeError):
        return {}
    return {k: v for k, v in raw.items() if type(k) is str and type(v) is int} if type(raw) is dict else {}


def save_closing(closing):
    path = closing_file()
    if closing:
        save(path, closing, replace=True)
    elif os.path.lexists(path):
        os.unlink(path)
        sync(path.parent)


def collect(now):
    """(what the original entrance's work may still take, one row for each, remarks, closing {name: since})"""
    total, rows, remarks, prior, closing = dict(memory=0, disk=0, threads=set()), [], [], closing_since(), {}
    for one in OriginalEntrance(COMMITMENTS).claims(now):
        if one.get("closing"):
            since = prior[one["name"]] if one["name"] in prior and 0 <= prior[one["name"]] <= now else now
            closing[one["name"]] = since
            remarks.append("等销账：%s，从 %s UTC 起" % (one["name"], time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(since))))
            left = one["memory"]
        else:
            left = one["memory"] - (one["used"] or 0)
            if one["used"] is None:
                remarks.append(one["name"] + "：实占读不到，按整个登记峰值扣")
            if left < 0:                                # MemAvailable has gone down by all of it already
                remarks.append("%s：实占 %d MiB，超过登记的 %d MiB，按没有剩余预留算" % (one["name"], one["used"] // MIB, one["memory"] // MIB))
                left = 0
        total["memory"] += left
        total["disk"] += DISK if one["disk_mib"] is None else one["disk_mib"] * MIB
        total["threads"] |= one["threads"]
        rows.append(dict(name=one["name"], memory_mib=one["memory"] // MIB, left_mib=left // MIB, cores=len(one["threads"]) // 2))
    return total, rows, remarks, closing


def promised(now):
    """(what the original entrance's work may still take, one row for each, remarks)"""
    return collect(now)[:3]


def device(path):
    return os.stat(path).st_dev


def stands(row, now):
    """Exactly what the readers of the table ask for."""
    return bounded(row["observed_at"], now - 900, now) and bounded(row["until"], now + 1, now + 1800)


def refresh():
    settings = terms()
    need(getattr(site_pool, "HEAVY", None) == 16384 and callable(getattr(site_pool, "cfd_gap", None)) and find_spec("external_cfd"), "16 GiB 及以上要书面空档的那道检查没有装上，不自动刷新")
    with site_pool.transaction():
        need(not os.path.lexists(HOLD), "值守人停了自动刷新（bookings.hold 在）")
        now, raw = int(time.time()), table()

        def left_alone(row):
            return dict(state="kept", by="hand", until=min(row["until"], row["observed_at"] + 900), again_at=now + 30, peer_clearance=row["peer_clearance"], closing=closing_since())
        if raw is not None:
            old = decode(raw)
            exact(old, FIELDS, "现场的预约表格式不对，不覆盖")
            if stands(old, now):
                if digest(raw) != written():
                    return left_alone(old)
                if now < old["observed_at"] + EVERY:
                    return dict(state="kept", by="program", until=old["until"], again_at=old["observed_at"] + EVERY, peer_clearance=old["peer_clearance"], closing=closing_since())
        if raw is None or old["peer_clearance"] != settings["peer_clearance"]:
            left = [run for base in (site_pool.SHORT_ROOT, BASE) for run in given_back.cut_short(base)]
            need(not left, "换签没做完，.old 还在，收拾好以前不换协调编号：" + "、".join(left))
            waiting = raw is not None and held_up_by(old["peer_clearance"], now)
            need(not waiting, waiting and "有已签、还没起跑的票用的是协调编号 %s，等它起跑或归还再换：%s" % (old["peer_clearance"], ", ".join(waiting)))
        ours(now)
        total, rows, remarks, closing = collect(now)
        idle = [n for n in facts(Path("/data"))["idle_cores"] if n % CORES in ALLOCATABLE]
        new = dict(schema="@@NAMESPACE@@.eval-bookings/1", observed_at=now, until=now + VALID, unrealized_memory=total["memory"], unrealized_root=total["disk"],
                   unrealized_data=0 if device("/") == device("/data") else total["disk"],            # a registration does not say on which of the two
                   unrealized_cores=len({n % CORES for n in idle} & {n % CORES for n in total["threads"]}),     # a busy one is no longer among the idle
                   io_ceiling_pct=settings["io_ceiling_pct"], peer_clearance=settings["peer_clearance"])
        if table() == raw:
            save(TABLE, new, replace=True)
            if table() == encode(new):
                save(WRITTEN, dict(sha256=digest(encode(new)), at=now), replace=True)
                need(booked(False) == new, "写下去的表读回来不能用")
                save_closing(closing)
                return dict(state="written", by="program", until=new["until"], again_at=now + EVERY, peer_clearance=new["peer_clearance"], table=new, counted=rows, remarks=remarks, closing=closing)
        return left_alone(decode(table()))          # somebody replaced it meanwhile: that one stands
