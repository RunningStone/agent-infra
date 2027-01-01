"""NODEB admission and cgroup readback for the single approved long owner."""
import collections
import os
from pathlib import Path
import re
import time

from coexist import GEN, need, matches
from joint import pinned, decode, directory
from order_model import (GIB, MIB, REF, RUN, SHA, bounded, exact, reject, shaped, shortfalls)
from protected_io import object_file

UID = int("@@REMOTE_OPERATOR_UID@@")
GEN_ROOT = Path("@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@")/GEN
BASE = GEN_ROOT/"eval-long"
SYSTEM_SITE = GEN_ROOT/"nodeb-eval/authority"
WORK = Path("@@NODEB_HOME@@/@@REMOTE_LONG_STAGES_REL@@")
PEER_MEMORY = 16 * GIB + 128 * MIB
ALLOCATABLE = tuple(range(10))                  # allocatable physical cores (0-9); 10 and 11 stay with resident services

# Read-only resource sampler and booking schema, shared with the declared site.
def counters():
    cpu = {}
    for line in Path("/proc/stat").read_text().splitlines():
        name, *words = line.split()
        if re.fullmatch(r"cpu[0-9]+", name):
            vals = [int(word) for word in words[:8]]
            cpu[int(name[3:])] = sum(vals), vals[3] + vals[4]
    disks = {}
    for line in Path("/proc/diskstats").read_text().splitlines():
        row = line.split()
        if len(row) > 12:
            disks[(int(row[0]), int(row[1]))] = int(row[12])
    return cpu, disks


def facts(data_path):
    before, earlier_disk = counters()
    start = time.monotonic()
    time.sleep(.65)
    after, later_disk = counters()
    ms = (time.monotonic() - start) * 1000
    available = set(os.sched_getaffinity(0))
    physical = collections.defaultdict(list)
    for cpu in available:
        topo = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        key = (topo / "physical_package_id").read_text(), (topo / "core_id").read_text()
        physical[key].append(cpu)
    idle = []
    for siblings in physical.values():
        good = True
        for cpu in siblings:
            old, new = before[cpu], after[cpu]
            total = new[0] - old[0]
            good = good and total > 0 and 5 * (total - (new[1] - old[1])) < total
        core = min(siblings)
        if good and core in ALLOCATABLE:
            # CPU pinning has one logical representative per physical core in 0-9.
            idle.append(core)
    def busy(path):
        dev = os.stat(path).st_dev
        key = os.major(dev), os.minor(dev)
        reject(key in earlier_disk and key in later_disk and earlier_disk[key] <= later_disk[key], "disk I/O readback")
        return (later_disk[key] - earlier_disk[key]) * 100 / ms
    mem = {k: int(v.split()[0]) * 1024 for k, v in
           (line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines()) if v.strip().endswith("kB")}
    root, data = os.statvfs("/"), os.statvfs(data_path)
    return {"memory_available": mem["MemAvailable"], "swap_free": mem["SwapFree"],
            "root_used": (root.f_blocks - root.f_bfree) * root.f_frsize, "root_available": root.f_bavail * root.f_frsize,
            "data_used": (data.f_blocks - data.f_bfree) * data.f_frsize,
            "data_available": data.f_bavail * data.f_frsize, "idle_cores": sorted(idle),
            "root_io_pct": busy("/"), "data_io_pct": busy(data_path), "observed_at": int(time.time())}


def booked(a2_active):
    raw = object_file(SYSTEM_SITE / "site.json", owner=UID, mode=0o400)
    exact(raw, ("schema", "observed_at", "until", "unrealized_memory", "unrealized_root",
                "unrealized_data", "unrealized_cores", "io_ceiling_pct", "peer_clearance"), "NODEB booking proof")
    now = int(time.time())
    reject(raw["schema"] == "@@NAMESPACE@@.eval-bookings/1" and bounded(raw["observed_at"], now - 900, now)
           and bounded(raw["until"], now + 1, now + 1800) and isinstance(raw["peer_clearance"], str)
           and bool(re.fullmatch(r"(?:msg_[a-f0-9]{12}|e[0-9]+)", raw["peer_clearance"])), "fresh signed-off shared bookings")
    for key in ("unrealized_memory", "unrealized_root", "unrealized_data", "unrealized_cores"):
        reject(bounded(raw[key], 0, 2**50), "invalid booking " + key)
    reject(bounded(raw["io_ceiling_pct"], 1, 100), "shared disk I/O ceiling")
    if a2_active:
        raw["unrealized_memory"] += PEER_MEMORY
        raw["unrealized_cores"] += 5
        raw["unrealized_root"] += GIB
    return raw


def sibling_set(cpu):
    name=Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
    return mask(name.read_text().strip())


def mask(value):
    result=set()
    for spec in value.split(","):
        first, sep, last=spec.partition("-")
        a,b=int(first),int(last) if sep else int(first)
        need(0<=a<=b<65536,"bad processor list")
        result.update(range(a,b+1))
    return result


def topology(chosen, exclude=()):
    used=set(exclude)
    for cpu in chosen:
        siblings=sibling_set(cpu)
        need(cpu in siblings and not used.intersection(siblings),"SMT overlap or reserved core")
        used.update(siblings)


def runtime(pid, unit, chosen, limits):
    # There must be a single v2 path for this exact user unit.
    cg=Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    need(len(cg)==1 and cg[0].startswith("0::/user.slice/user-@@REMOTE_OPERATOR_UID@@.slice/@@NODEB_USER_SERVICE@@/"),
         "not the NODEB user manager")
    group=Path("/sys/fs/cgroup"+cg[0][3:])
    need(group.resolve(strict=True)==group and group.name==unit and
         str(pid) in (group/"cgroup.procs").read_text().split(),
         "unexpected control group")
    topology(chosen)
    affinity=os.sched_getaffinity(pid)
    need(len(chosen)==len(affinity)==limits["cpus"] and set(chosen)==affinity,
         "process CPU affinity differs")
    try:
        cpuset=(group/"cpuset.cpus.effective").read_text().strip()
    except FileNotFoundError:
        cpuset=None
    if cpuset is not None:
        need(affinity<=mask(cpuset),"group excludes reserved cores")
    quota,period=map(int,(group/"cpu.max").read_text().split())
    need(period>0 and quota==len(chosen)*period and
         int((group/"memory.max").read_text())==limits["memory_mib"]*MIB and
         int((group/"memory.swap.max").read_text())==0,"resource limits changed")
    return dict(cgroup=str(group),cpuset=cpuset,affinity=sorted(affinity),quota=quota,period=period,
                cpuset_source="missing" if cpuset is None else "cgroup")


def proof(verified,*,root=None):
    o,_,g,_=verified
    folder=(BASE if root is None else root)/"authority/approvals"/o["run"]
    def signed(what):
        from long_ticket import digest
        raw=pinned(folder/(what+".json"),1048576)
        need(digest(raw)==g[what+"_sha256"],"approval changed")
        return decode(raw)
    pre=signed("prerequisite")
    need(matches(pre,dict(schema="@@NAMESPACE@@.long-precondition/1",for_run=o["run"],workflow=o["workflow"],
                          passed=True,writer_gone=True,released=True)) and
         shaped(pre["proof_sha256"],SHA) and shaped(pre["release_sha256"],SHA)
         and shaped(pre["authority"],REF),"unconfirmed business prerequisites")
    if o["workflow"]=="@@CALIBRATION_WORKFLOW@@":
        need(pre["key"]=="@@CALIBRATION_SHORT_KEY@@" and shaped(pre["run"],RUN)
             and pre["run"]!=o["run"], "expected corresponding short segment")
    if o["workflow"]=="infra-long-probe":
        expected="infra-long-probe-no-release" if o["parameters"]["mode"]=="cross" else "r12-cold"
        need(pre["key"]==expected and shaped(pre["run"],RUN) and pre["run"]!=o["run"],
             "previous probe or readiness proof missing")
    reservation=signed("reservation")
    need(matches(reservation,dict(schema="@@NAMESPACE@@.long-reservation/1",run=o["run"],
         limits=o["limits"],exclusive=True,swap=False)) and
         bounded(reservation["until"],g["return_by"],g["locator_until"]) and
         shaped(reservation["peer_clearance"],REF) and
         bounded(reservation["disk_peak_mib"],1,o["limits"]["disk_mib"]),
         "missing peak, peer clearance or reservation")
    return reservation


def assess(verified,*,phase="check",job=None,changes=None):
    import dev_hooks as dev
    import site_pool
    o,_,g,_=verified
    limits=o["limits"]
    reservation=proof(verified)
    opening=booked(False)
    need(opening["peer_clearance"]==reservation["peer_clearance"],"different shared booking")
    chosen=reservation["cores"]
    need(type(chosen) is list and len(chosen)==limits["cpus"]
         and all(bounded(n,0,65535) for n in chosen),"reserved cores")
    excluded=reservation["protected_threads"]
    need(type(excluded) is list and all(bounded(n,0,65535) for n in excluded),"protected threads")
    topology(chosen,excluded)
    data=directory(directory(WORK)/o["run"])
    view,state,others=site_pool.long_sample(verified,reservation,data,phase,job)
    # Count each filesystem once. The existing site helper charges the whole peak to root.
    # When the target is separate, charge its peak there and reserve the signed root envelope.
    booked_now=dict(opening)
    demand=dict(limits)
    if data.stat().st_dev!=Path("/").stat().st_dev:
        booked_now["unrealized_data"]+=limits["disk_mib"]*MIB
        need(bounded(reservation["root_mib"],1,16384),"missing separate root budget")
        demand["disk_mib"]=reservation["root_mib"]
    gaps,remaining=shortfalls(demand,view,booked_now)
    if not set(chosen)<=set(view["idle_cores"]):
        gaps.append("reserved-cores-busy")
    need(booked(False)==opening and time.time()<opening["until"],"stale booking")
    result=dict(cores=chosen,observed=view,memory_after=remaining,gaps=gaps,
                reservation=g["reservation_sha256"],short_released=True)
    return site_pool.long_fit(verified,reservation,opening,view,data,phase,job,changes,result,sample=(state,others))
