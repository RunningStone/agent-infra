"""Readback and rendering only. No host change, unit restart or broad process scan."""
import os
from pathlib import Path
from lf_protocol import NODEB_SLOT, nodeb_cores, nodeb_threads, MIB, need, isint, valid, SHA, digest, fields

LIMIT = NODEB_SLOT[1] * MIB
WIDTH = NODEB_SLOT[0]                                             # hardware threads of a seat
DROPIN = (b"[Service]\nMemoryMax=17179869184\nMemorySwapMax=0\nCPUQuota=800%\n")


def verify_unit(v, chosen):
    """Installed user unit policy only. There need not yet be a live execution PID."""
    need(v["persistent_sha256"]==digest(DROPIN) and v["source_matches"] is True
         and v["disk_ok"] is True and nodeb_cores(chosen)
         and sorted(v["affinity"])==nodeb_threads(chosen) and all(isint(x,0,65535) for x in v["affinity"]),
         "unconfirmed execution unit policy")


def verify_limits(v, chosen):
    verify_unit(v, chosen)
    need(v["persistent_sha256"] == digest(DROPIN) and v["recreated"] is True
         and v["source_matches"] is True and isint(v["effective"],LIMIT,LIMIT) and isint(v["swap"],0,0)
         and isint(v["period"],1) and isint(v["quota"],1) and v["quota"] == v["period"]*WIDTH and v["ancestors_ok"] is True,
         "@@REMOTE_NODE@@ restart/effective limit")
    need(v["all_descendants"] is True and v["disk_ok"] is True, "placement or disk")


def process_identity(pid):
    need(isint(pid,2), "pid")
    p = Path("/proc")/str(pid)
    need(p.stat().st_uid == os.geteuid(), "foreign process")
    return (p/"stat").read_text().rsplit(")",1)[1].split()[19]


def cgroup_view(unit, pid, ticks, expected_path, chosen, deployment):
    """Use an authenticated Runner handle. Never discover a unit by substring or touch another UID."""
    need(process_identity(pid)==ticks, "stale process")
    line, = (Path("/proc")/str(pid)/"cgroup").read_text().splitlines()
    expected_prefix = "/user.slice/user-%s.slice/user@%s.service/" % (os.geteuid(), os.geteuid())
    need(line.startswith("0::/") and expected_path.startswith(expected_prefix)
         and Path(expected_path).name==unit and unit=="lf-dev-seat.service"
         and ".." not in Path(expected_path).parts, "wrong unit")
    leaf = Path(line[3:])
    need(str(leaf) == line[3:] and ".." not in leaf.parts and
         (str(leaf)==expected_path or str(leaf.parent)==expected_path), "wrong delegation")
    root = Path("/sys/fs/cgroup")
    group = root/expected_path[1:]
    member = root/str(leaf)[1:]
    need(group.resolve(strict=True)==group and member.resolve(strict=True)==member
         and str(pid) in (member/"cgroup.procs").read_text().splitlines(),
         "scope changed")
    quota, period = map(int, (group/"cpu.max").read_text().split())
    ok = True
    for parent in group.parents:
        if parent == root:
            break
        memory = (parent/"memory.max").read_text().strip()
        cap, span = (parent/"cpu.max").read_text().split()
        ok &= memory=="max" or int(memory)>=LIMIT
        ok &= cap=="max" or int(cap)>=WIDTH*int(span)
    need(nodeb_cores(chosen), "not a seat's cores")
    tasks, allowed = set(), set(nodeb_threads(chosen))
    stack = [group]
    while stack:
        folder = stack.pop()
        stack.extend(p for p in folder.iterdir() if p.is_dir() and not p.is_symlink())
        tasks.update(map(int,(folder/"cgroup.threads").read_text().split()))
    need(pid in tasks and process_identity(pid)==ticks and
         (Path("/proc")/str(pid)/"cgroup").read_text().splitlines()==[line] and all(
        os.sched_getaffinity(p) <= allowed for p in tasks), "execution escaped CPU envelope")
    view = dict(deployment,quota=quota,period=period,effective=int((group/"memory.max").read_text()),
                swap=int((group/"memory.swap.max").read_text()),affinity=sorted(os.sched_getaffinity(pid)),
                ancestors_ok=ok)
    verify_limits(view,chosen)
    return view


def release_proof(c, lease, s, now):
    """Independent observations from the site reader, never the runner's exit code alone."""
    need(fields(s,dict(run=c["allocation_id"],contract=digest(c),lease_id=lease["lease_id"],
                       instance_id=lease["instance_id"],fence=lease["fence"]))
         and isint(s["observed_at"],now-3,now) and valid(s["process_snapshot_sha256"],SHA)
         and all(s[k] is True for k in ("tree_empty","workspace_clean","no_open_writers",
                                        "transfer_done","retention_booked","runner_done")),
         "writer release not proven")
    return digest({k:v for k,v in s.items() if k not in ("manifest","content")})
