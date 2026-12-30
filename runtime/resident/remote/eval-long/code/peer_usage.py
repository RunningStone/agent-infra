"""Bracket MemAvailable under site.lock. Only credit the same live, bounded unit twice observed."""
from hashlib import sha256
import os
from pathlib import Path
import re

from order_model import GLOBAL, RUN, shaped
from protected_io import object_file

ROOT = Path(__file__).resolve().parents[2]
CG = Path("/sys/fs/cgroup")
UID = os.getuid()
APP = CG / "user.slice" / f"user-{UID}.slice" / f"user@{UID}.service" / "app.slice"


def group_for(role, run):
    """Resolve only operator-owned records and deterministic unit names, never a job-supplied path."""
    if not shaped(run, RUN):
        return None
    if role == "development":
        from lf_eval_light import GROUP, UNKNOWN
        return None if run == UNKNOWN else Path(GROUP)
    if role == "long":
        unit = "@@NAMESPACE@@-eval-long-" + sha256(run.encode("ascii")).hexdigest()[:24] + ".service"
        owner = object_file(ROOT/"eval-long/runs"/run/"owner.json", owner=UID)
        if owner["run"] == run and owner["unit"] == unit and owner["starts"] == 1:
            path = Path(owner["resources"]["cgroup"])
            if path.name == unit and path.parent in (APP, APP.parent):
                return path
        return None
    if role != "short":
        return None
    folder = ROOT/"nodeb-eval/runs"/run
    ticket = object_file(folder/"armed.json", owner=UID)
    running = object_file(folder/"native-running.json", owner=UID)
    if ticket["scope"]["run"] != run or running["job"] != ticket["job"] or running["claim"]["numjobstarts"] != 1:
        return None
    cluster = GLOBAL.fullmatch(ticket["job"])[1]
    if (folder/"@@SOLVER_INTENT_FILE@@").exists():
        intent = object_file(folder/"@@SOLVER_INTENT_FILE@@", owner=UID)
        if intent["run"] == run and intent["unit"] == f"@@NAMESPACE@@-@@SOLVER_UNIT_KIND@@-{cluster}.service":
            return APP/intent["unit"]
    elif (folder/"job.json").exists():
        return APP/f"@@NAMESPACE@@-job-{cluster}.service"
    elif (folder/"container.json").exists():
        cid = object_file(folder/"container.json", owner=UID)["id"]
        if re.fullmatch("[a-f0-9]{64}", cid):
            proof = object_file(folder/"binding.json", owner=UID)
            for thread in proof["threads"]:
                tid = int(thread["thread"])
                try:
                    line, = Path(f"/proc/{tid}/cgroup").read_text().splitlines()
                except FileNotFoundError:
                    continue
                if line.startswith("0::/") and Path(line).name in (cid, "docker-"+cid+".scope"):
                    return CG/line[4:]
    return None


def reading(role, run, peak):
    try:
        path = group_for(role, run)
        if not path or not path.is_relative_to(CG) or path.resolve(strict=True) != path:
            return None
        st = path.stat()
        if (int((path/"memory.max").read_text()) != peak or int((path/"memory.swap.max").read_text()) != 0
                or "populated 1" not in (path/"cgroup.events").read_text().splitlines()):
            return None
        data = dict(line.split() for line in (path/"memory.stat").read_text().splitlines())
        anon, shmem = int(data["anon"]), int(data["shmem"])
        if min(anon, shmem) >= 0 and os.path.samestat(st, path.stat()):
            return (st.st_dev, st.st_ino), min(peak, anon + shmem)
    except (ImportError, OSError, ValueError, KeyError, TypeError, IndexError, RuntimeError):
        pass
    return None


def measure(peers, sample):
    """peers contains only live reservations (role, run, hard memory limit), never the new request."""
    peers = tuple(peers)
    before = [reading(*p) for p in peers]
    facts = sample()
    after = [reading(*p) for p in peers]
    groups = [item[0] for item in before if item]
    credit = {}
    for (_, run, _), a, b in zip(peers, before, after):
        if a and b and a[0] == b[0] and groups.count(a[0]) == 1:
            credit[run] = min(a[1], b[1])
    return facts, credit
