"""Read-only @@REMOTE_NODE@@ waiter. No platform credentials, workspace or payload privileges."""
import os
import sys
import time

from lf_protocol import (GEN, RUN, SLOTS, SHA, fields, isint, valid, need, projection, digest, decode,
                         encode, native_ad, verify_native)


def public_grant(c, held, release):
    row = verify_native(c, held, held=True)
    need(isint(release) and c["opens"] <= release <= c["cutoff"]-45, "invalid start window")
    sig = dict(native_ad(c), ClusterId=row["ClusterId"], ProcId=0, GlobalJobId=row["GlobalJobId"])
    return dict(schema="@@NAMESPACE@@.lf-wait/1", signature=projection(sig), slot=c["slot"],
                release=release, until=c["hard_until"])


def stamp(grant, start):
    sig = grant["signature"]
    return dict(run=sig["cirunid"], job=sig["globaljobid"], contract=sig["@@NAMESPACE@@contractsha256"],
                starts=1, native_start=start, slot=grant["slot"])


def check_terminal(terminal, binding):
    need(set(terminal) == set(binding) | {"outcome","manifest_sha256"} and fields(terminal,binding)
         and terminal["outcome"] in ("ok","empty","failed") and valid(terminal["manifest_sha256"],SHA),
         "foreign terminal")
    return 0 if terminal["outcome"] == "ok" else 65


def wait(grant, job, machine, clock, read):
    T = job["jobcurrentstartdate"]
    site,=[s for s,slot in SLOTS.items() if slot==grant["slot"]]
    need(fields(job,grant["signature"]) and isint(T) and grant["release"] <= T < grant["release"]+45
         and fields(machine,{"name":SLOTS[site],"@@NAMESPACE@@generation":GEN})
         and grant["signature"]["ciworkload"]=="@@DEV_WORKLOAD_PREFIX@@-"+site+"-dev-v1",
         "wrong waiter binding")
    binding = stamp(grant,T)
    deadline = grant["until"]
    need(isint(deadline,T+30) and T <= clock.now() < deadline, "expired")
    end = clock.mono() + deadline-clock.now()
    latched = False
    while clock.now() < deadline and clock.mono() < end:
        try:
            terminal = read("terminal")
        except FileNotFoundError:
            terminal = None
        if not latched:
            try:
                marker = read("consumed")
                need(fields(marker,binding) and isint(marker["started_at"], T, T+29), "wrong consumption")
                latched = True
            except FileNotFoundError:
                pass
        if terminal is not None:
            need(latched or terminal.get("outcome") != "ok","successful without start")
            return check_terminal(terminal,binding), terminal
        if not latched and (clock.now() >= T+30 or clock.mono() >= end-(deadline-T-30)):
            return 65, dict(binding,outcome="empty",manifest_sha256=digest([]))
        clock.sleep(.25)
    return 65, None


class Clock:
    now = staticmethod(time.time)
    mono = staticmethod(time.monotonic)
    sleep = staticmethod(time.sleep)


def wrap(starter,site="nodeb"):
    from native_wait import MANAGED, read_sealed
    need(site in SLOTS and sys.argv == [starter.HERE,*starter.ARGUMENTS] and os.statvfs(MANAGED).f_flag & os.ST_RDONLY,
         "trusted read-only export")
    with starter.opened(str(MANAGED),starter.DIRECTORY) as parent:
        info = os.fstat(parent)
        need(info.st_uid==0 and not info.st_mode & 0o022, "export owner")
        with starter.verified_io(os.getpid(),execute_root="/state/lf-dev-control",
                                 marker=("@@DEV_WORKLOAD_PREFIX@@-"+site+"-dev-v1\n").encode("ascii")) as (scratch,ids):
            run = starter.projected_ad(scratch,".job.ad",{"cirunid"})["cirunid"]
            need(valid(run,RUN),"Run")
            def read(tag):
                return decode(read_sealed(parent,"lf-"+run+"-"+tag+".json")[1])
            grant = read("grant")
            need(grant["signature"]["cirunid"]==run and grant["schema"]=="@@NAMESPACE@@.lf-wait/1"
                 and grant["slot"]==SLOTS[site],"grant")
            wanted = set(grant["signature"]) | {"jobcurrentstartdate"}
            job = starter.projected_ad(scratch,".job.ad",wanted)
            machine = starter.projected_ad(scratch,".machine.ad",{"name","@@NAMESPACE@@generation"})
            need(all(os.path.samestat(os.fstat(i),info) for i,info in enumerate(ids)),"waiter descriptors")
        code, result = wait(grant,job,machine,Clock,read)
        need(os.path.samestat(os.fstat(1),ids[1]),"stdout")
        if result is not None:
            sys.stdout.buffer.write(encode(result))
            sys.stdout.buffer.flush()
        return code
