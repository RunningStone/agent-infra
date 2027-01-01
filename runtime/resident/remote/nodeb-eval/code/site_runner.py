#!/usr/bin/python3 -IBS
"""NODEB half of the declared @@DEFAULT_TEAM@@ arm. The worker only packages this program."""
import argparse
import collections
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import re
import socket
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from authority import SITE_BASE as BASE, SYSTEM_SITE, load_workflow, permit
from order_model import (CFD_LEGACY, CFD_SIMPLIFY, GEN, GIB, GLOBAL, MIB, PROFILE, RUN, SLOT, START_GRACE, STOP_GRACE, bounded,
                         decode, digest, encode, exact, matches, pins, reject, shaped, shortfalls, wall)
from protected_io import artifact, directory, object_file, read, save, write
from cfd_pack_plan import PY as CFD_PY
from stage_inputs import cfd_toolchain_mounts, input_mounts

UID, GID = int("@@REMOTE_OPERATOR_UID@@"), int("@@REMOTE_OPERATOR_GID@@")
GEN_ROOT = BASE.parent
sys.path.append(str(GEN_ROOT / "eval-long/code"))
import given_back
from long_resources import ALLOCATABLE
import site_pool
ACTIVE = GEN_ROOT / "nodeb/admission"
GATE = ACTIVE / "97-eval-declared.conf"
DOCKER = Path("@@NODEB_HOME@@/@@REMOTE_ROOTLESS_DOCKER_REL@@")
SOCKET = Path("/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock")
PAYLOAD = BASE / "payload-code"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "@@NODEB_HOME@@", "XDG_RUNTIME_DIR": "/run/user/@@REMOTE_OPERATOR_UID@@",
       "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/@@REMOTE_OPERATOR_UID@@/bus"}
GATE_FIELDS = ("@@NAMESPACE_UPPER@@EvalAdmission", "@@NAMESPACE_UPPER@@EvalUntil", "@@NAMESPACE_UPPER@@EvalRun", "@@NAMESPACE_UPPER@@EvalGlobal", "@@NAMESPACE_UPPER@@EvalCluster",
               "@@NAMESPACE_UPPER@@EvalContract", "@@NAMESPACE_UPPER@@EvalCpus", "@@NAMESPACE_UPPER@@EvalMemoryMiB", "@@NAMESPACE_UPPER@@EvalDiskMiB", "@@NAMESPACE_UPPER@@EvalSeconds")
CLOSED = dict(zip(GATE_FIELDS, (False, 0, None, None, -1, None, 0, 0, 0, 0)))
PEER_MEMORY = 16 * GIB + 128 * MIB


def gate_bytes(values):
    def expression(value):
        if value is None:
            return "UNDEFINED"
        if type(value) is bool:
            return "TRUE" if value else "FALSE"
        return encode(value).decode("ascii").strip()
    return "".join(f"{key} = {expression(values[key])}\n" for key in GATE_FIELDS).encode("ascii")


def gate_for(ticket):
    scope = ticket["scope"]
    r = scope["limits"]
    return dict(zip(GATE_FIELDS, (True, ticket["starts_by"], scope["run"], ticket["job"],
                                  int(GLOBAL.fullmatch(ticket["job"])[1]), scope["contract"],
                                  r["cpus"], r["memory_mib"], r["disk_mib"], r["seconds"])))


def call(argv, timeout=9):
    return subprocess.run(argv, check=True, timeout=timeout, env=ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def engine(*args, timeout=12):
    info = SOCKET.lstat()
    reject(stat.S_ISSOCK(info.st_mode) and info.st_uid == UID, "bound rootless Docker socket")
    return call([str(DOCKER), "--host", "unix://" + str(SOCKET), *args], timeout)


def live_ep():
    binding = object_file(GEN_ROOT / "a2-owner-code/site-binding.json", owner=UID)
    ep = binding["nodeb_ep"]
    reject(binding["generation"] == GEN and binding["native_site"] == "@@POOL_NODEB_EP@@:19620"
           and shaped(ep, re.compile(r"[0-9a-f]{64}")), "A2 resident EP binding")
    result = decode(engine("inspect", "--type", "container", ep))
    reject(len(result) == 1, "exact resident EP")
    row = result[0]
    mount = [m for m in row["Mounts"] if m["Destination"] == "/run/@@NAMESPACE@@/admission"]
    long_gate = [(m["Source"], m["RW"]) for m in row["Mounts"] if m["Destination"] == "/run/@@NAMESPACE@@/a2-admission"]
    reject(row["Id"] == ep and row["State"]["Running"] is True and row["Config"]["User"] == "64:64"
           and row["HostConfig"]["Privileged"] is False and row["HostConfig"]["ReadonlyRootfs"] is True
           and len(mount) == 1 and mount[0]["Source"] == str(ACTIVE) and mount[0]["RW"] is False
           and row["Config"]["Hostname"] == "@@REMOTE_MACHINE@@" and long_gate == [(str(GEN_ROOT / "a2-ep-admission"), False)],
           "same isolated two-slot endpoint and established read-only admission mounts")
    return ep


def load_gate(expected, ep):
    site_pool.wait_mounted(lambda:engine("exec","--user","64:64",ep,"/bin/cat",
        "/run/@@NAMESPACE@@/admission/97-eval-declared.conf"),gate_bytes(expected))
    output = engine("exec", "--user", "64:64", ep, "/usr/bin/python3", "-IBS",
                    "/opt/@@NAMESPACE@@/eval_reload.py", "reload")
    view = decode(output)
    fields = {key: row.split(" = ", 1)[1] for key, row in
              zip(GATE_FIELDS, gate_bytes(expected).decode("ascii").splitlines())}
    reject(view["gate"] == fields and view["slot"]["Name"] == SLOT, "NODEB matcher config did not read back")
    site_pool.long_gate(ep)
    return view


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


def occupancy(root):
    allocated, seen = 0, set()
    for where, folders, files in os.walk(root, followlinks=False):
        for path in (Path(where), *(Path(where) / name for name in folders + files)):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            key = (info.st_dev, info.st_ino)
            if key not in seen:
                seen.add(key)
                allocated += info.st_blocks * 512
    return allocated


def disk_stop(order, stage):
    sample = occupancy(stage)
    declared = order["limits"]["disk_mib"] * MIB
    threshold = declared if declared > 4 * GIB else min(4 * GIB, declared * 3 // 2)
    return sample, threshold, sample >= threshold


def load(run):
    reject(os.getuid() == os.geteuid() == UID and os.getgid() == GID and socket.gethostname().split(".")[0] == "nodeb",
           "NODEB managed identity")
    o, a, contract, env = permit(SYSTEM_SITE, run)
    return o, a, pins(o, contract, a), env


def inputs(order, env):
    run = order["run"]
    inp = directory(directory(BASE / "inputs", UID) / run, UID)
    raw = read(inp / "manifest.json", 1024**2, UID)
    reject(digest(raw) == order["input_sha256"], "exact approved inputs")
    transport = object_file(directory(BASE / "receipts", UID) / (run + ".json"), owner=UID)
    reject(matches(transport, {"run": run, "order_input_sha256": order["input_sha256"], "verified": True})
           and bool(re.fullmatch(r"[0-9a-f]{64}", transport["source_manifest_sha256"])), "same Run controlled receiving receipt")
    if env["backend"] == "container":
        limits_ready()
        image_ready(env["image_id"])
        mode = (inp / "manifest.json").stat()
        reject(bool(mode.st_mode & stat.S_IROTH) or (mode.st_gid == GID and bool(mode.st_mode & stat.S_IRGRP)),
               "approved manifest is not readable by the isolated UID")
    mounts = input_mounts(order, inp, raw, container=env["backend"] == "container")
    if order["workflow"] in (CFD_LEGACY, CFD_SIMPLIFY):
        mounts.extend(cfd_toolchain_mounts())
    return inp, mounts


def measure(order, active_a2, wf):
    allocation = booked(active_a2)
    observed = dict(facts("/data"))
    observed["idle_cores"] = [n for n in observed["idle_cores"] if n in ALLOCATABLE]
    gaps, after = shortfalls(order["limits"], observed, allocation)
    if hasattr(wf, "admit"):
        gaps.extend(wf.admit(order, observed, allocation))
    return {"gaps": gaps, "memory_after": after, "facts": observed, "booked": allocation}


def arm(order, scope, env, req):
    req = dict(req)
    attempt = req.pop("attempt", 0)
    peers = req.pop("peers")
    exact(req, ("run", "scope", "job", "deadline", "a2_active"), "arm request")
    reject(req["scope"] == scope and shaped(req["job"], GLOBAL) and type(req["a2_active"]) is bool,
           "exact named Held allocation")
    now = int(time.time())
    reject(bounded(req["deadline"], now + wall(order), now + 3600)
           and not os.path.lexists(BASE / "STOP"), "complete short interval or site closed")
    wf = load_workflow(HERE, order, env, UID)
    measurement = admitted(order, env, req["a2_active"], wf, inputs(order, env), scope, peers)
    if measurement["gaps"]:
        return dict(armed=False, **measurement)
    # The potentially slow CPU probe happened outside the transaction. Never
    # reassign its checked cores or use its old memory/disk measurements.
    with site_lock(), site_pool.transaction():
        changes = []
        fresh = site_pool.preview(order, scope, peers, probed=measurement["chosen"],
                                  cid=live_ep(), phase="arm", job=req["job"], changes=changes)
        reject(fresh["chosen"] == measurement["chosen"] and fresh["share_sha256"] == measurement["share_sha256"],
               "CPU or share changed after probe")
        workflow_gates(wf, order, fresh)
        if fresh["gaps"]:
            return dict(armed=False, **fresh)
        return opened(order, req, {**measurement, **fresh}, attempt, changes)


def given_up(run):
    path = BASE / "runs" / (run + ".cutoff.json")
    return object_file(path, owner=UID)["attempt"] if path.exists() else -1


def opened(order, req, measurement, attempt, changes=()):
    reject(attempt > given_up(order["run"]), "the Mac has given up on this arm")
    ep = live_ep()
    reject(read(GATE, 4096, UID, 0o444) == gate_bytes(CLOSED), "previous short matcher open")
    view = load_gate(CLOSED, ep)
    reject(matches(view["slot"], {"State": "Unclaimed", "Activity": "Idle"}), "short slot must be cold")
    path = directory(BASE / "runs", UID) / order["run"]
    now = int(time.time())          # the checks above take seconds that belong to no start interval
    reject(now + wall(order) <= req["deadline"], "the full Run no longer fits after the site checks")
    ticket = {**req, "starts_by": now + START_GRACE, "return_by": now + wall(order),
              "cpus": measurement["chosen"], "ep": ep}
    if "binding" in measurement:
        ticket["affinity"] = measurement["binding"]["affinity"]
    if measurement["peers"]:
        grant, seal = site_pool.consent(req["scope"], measurement["peers"], measurement["booked"], ticket["return_by"])
        reject(seal == measurement["share_sha256"], "sharing approval changed")
    # A shared approval can expire while the matcher is read. Leave no run on that refusal.
    site_pool.commit_locked(changes)
    path.mkdir(mode=0o700)
    save(path / "allocation.json", {k: measurement[k] for k in ("chosen", "charge", "peers", "share_sha256")})
    save(path / "armed.json", ticket)
    save(ACTIVE / ("eval-" + order["run"] + "-grant.json"), ticket, mode=0o444)
    try:
        write(GATE, gate_bytes(gate_for(ticket)), mode=0o444, replace=True)
        load_gate(gate_for(ticket), ep)
    except (OSError, ValueError, subprocess.SubprocessError):
        write(GATE, gate_bytes(CLOSED), mode=0o444, replace=True)
        load_gate(CLOSED, ep)
        raise
    return {"armed": True, "ticket": ticket, **measurement}


@contextlib.contextmanager
def site_lock():
    fd = os.open(BASE / "gate.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        end = time.monotonic() + 20
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                reject(time.monotonic() < end, "another change of the short gate is still running")
                time.sleep(.2)
        yield
    finally:
        os.close(fd)


def take_back(order, scope, req):
    """Close this Run's opening, or prove that there is none and that none can still arrive. With unused, the Mac vouches that
    no start can follow from it; the opening is set aside and the same native job may be armed anew. Without it the opening is given back:
    the receipt of that comes last, once the matcher is closed and was read back. The cutoff only refuses a late arm and proves nothing."""
    run = order["run"]
    path = directory(BASE / "runs", UID) / run
    attempt = max(req.get("attempt", 0), given_up(run))
    save(path.with_name(run + ".cutoff.json"), {"attempt": attempt, "at": int(time.time())}, replace=True)
    if (path / "armed.json").exists():
        ticket = object_file(path / "armed.json", owner=UID)
        reject(ticket["scope"] == scope and req["job"] == ticket["job"], "same site Run and native ID")
        view = close(ticket)
    else:
        reject(read(GATE, 4096, UID, 0o444) == gate_bytes(CLOSED), "foreign NODEB matcher")
        view = load_gate(CLOSED, live_ep())
    if req.get("unused") is True and path.exists():
        reject(matches(view["slot"], {"State": "Unclaimed", "Activity": "Idle"}), "the slot is still taken; this opening is not set aside yet")
        reject(not any(os.path.lexists(path / name) for name in ("native-running.json", "launch-budget.json", "terminal.json")), "this opening already has a start")
        number = len(list(path.parent.glob(run + ".unused-*"))) + 1
        reject(number <= 3, "three openings of this Run were never used; a person has to look")
        grant = ACTIVE / ("eval-" + run + "-grant.json")
        if grant.exists():
            os.rename(grant, path / "grant.json")
        os.rename(path, path.with_name(f"{run}.unused-{number}"))
    elif (path / "armed.json").exists():
        view = {**view, **given_back.hand_in(BASE, run, req.get("native"), view["slot"])}
    return view


def close(ticket):
    raw = read(GATE, 4096, UID, 0o444)
    if raw != gate_bytes(CLOSED):
        reject(raw == gate_bytes(gate_for(ticket)), "foreign NODEB matcher")
        write(GATE, gate_bytes(CLOSED), mode=0o444, replace=True)
    return load_gate(CLOSED, ticket["ep"])


def stage_dir(path):
    stage = path / "stage"
    stage.mkdir(mode=0o770)
    for name in ("out", "logs", "scratch", "state"):
        dest = stage / name
        dest.mkdir(mode=0o770)
        dest.chmod(0o2770)
    stage.chmod(0o2770)
    return stage


def docker_args(order, uid, image, stage, mounts, launch, name):
    r = order["limits"]
    size = r["memory_mib"] * MIB
    binds = []
    for source, destination in mounts:
        reject("," not in str(source) and "," not in destination, "unambiguous container mount")
        binds.extend(("--mount", f"type=bind,src={source},dst={destination},readonly,bind-propagation=rprivate,bind-recursive=readonly"))
    interpreter = CFD_PY if order["workflow"] in (CFD_LEGACY, CFD_SIMPLIFY) else "/usr/bin/python3"
    return ["create", "--name", name, "--label", "@@NAMESPACE@@.eval=" + order["run"], "--pull=never",
            "--network=none", "--ipc=private", "--cgroupns=private", "--user", f"{uid}:0",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--restart=no", "--log-driver=none", "--pids-limit=128", "--stop-timeout", str(STOP_GRACE),
            "--memory", str(size), "--memory-swap", str(size), "--cpus", str(r["cpus"]),
            "--ulimit", f"fsize={r['disk_mib'] * MIB}:{r['disk_mib'] * MIB}",
            "--ulimit", "core=0:0", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--tmpfs", "/var/tmp:rw,noexec,nosuid,nodev,size=16m",
            "--mount", f"type=bind,src={stage},dst=/@@NAMESPACE@@-work",
            "--mount", f"type=bind,src={PAYLOAD},dst=/@@NAMESPACE@@-code,readonly,bind-propagation=rprivate,bind-recursive=readonly",
            "--mount", f"type=bind,src={launch},dst=/@@NAMESPACE@@-launch.json,readonly",
            *binds,
            "--entrypoint", interpreter, image, "-IBS", "/@@NAMESPACE@@-code/payload.py"]


def limits_ready():
    """This daemon has no cpuset controller and silently drops --cpuset-cpus. The other limits must stay hard."""
    view = decode(engine("info", "--format", "{{json .}}"))
    missing = [name for name in ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit") if view.get(name) is not True]
    reject(view.get("CgroupVersion") == "2" and not missing, "rootless Docker cannot enforce: " + ", ".join(missing or ["cgroup v2"]))


def cpu_list(text):
    found = set()
    for part in text.strip().split(","):
        low, _, high = part.partition("-")
        found.update(range(int(low), int(high or low) + 1))
    return found


def smt_range(cores):
    """Every logical CPU of the chosen idle physical cores."""
    return sorted(set().union(*(cpu_list(Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list").read_text())
                                for cpu in cores)))


def threads(group, affinity, exact_mask):
    """Read every thread in the job's cgroup from the host's /proc and refuse one that may leave the chosen cores."""
    allowed, seen = set(affinity), []
    for pid in (group / "cgroup.procs").read_text().split():
        try:
            tasks = sorted(Path("/proc", pid, "task").iterdir())
        except (FileNotFoundError, ProcessLookupError):
            continue
        for task in tasks:
            try:
                status, state = (task / "status").read_text(), (task / "stat").read_text()
            except (FileNotFoundError, ProcessLookupError):
                continue
            mask = cpu_list(next(line.split(":", 1)[1] for line in status.splitlines() if line.startswith("Cpus_allowed_list:")))
            last = int(state.rsplit(")", 1)[1].split()[36])
            reject(mask <= allowed and (not exact_mask or mask == allowed and last in allowed), "a job thread may leave its idle cores")
            seen.append({"thread": int(task.name), "allowed": sorted(mask), "last_cpu": last})
    return seen


def host_view(cid, order, affinity):
    """The job's cgroup, its hard limits and its threads as the host kernel reports them."""
    row, = decode(engine("inspect", "--type", "container", cid))
    pid = row["State"]["Pid"]
    reject(row["Id"] == cid and type(pid) is int and pid > 1, "running container process")
    place = Path(f"/proc/{pid}/cgroup").read_text().strip()
    reject(place.startswith("0::/") and "\n" not in place and cid in place, "cgroup of this container")
    group = Path("/sys/fs/cgroup") / place[4:]
    quota, period = (int(word) for word in (group / "cpu.max").read_text().split())
    hard = {name: int((group / name).read_text()) for name in ("memory.max", "memory.swap.max", "pids.max")}
    reject(hard == {"memory.max": order["limits"]["memory_mib"] * MIB, "memory.swap.max": 0, "pids.max": 128}
           and quota == period * order["limits"]["cpus"], "hard limits differ on the host side")
    seen = threads(group, affinity, True)
    reject(any(item["thread"] == pid for item in seen), "the job's process is not visible to the host")
    return {"affinity": affinity, "threads": seen, "cpu.max": [quota, period], **hard, "at": int(time.time())}, group


def last_words(stage):
    path = stage / "logs/stderr"
    return path.read_text("utf-8", "replace").strip()[-140:] if path.exists() else ""


def confirmed(cid, order, affinity, stage, alive):
    """Keep the payload at its barrier until the host has seen it on the chosen cores, then let it go on."""
    ready, end = stage / "state/ready", time.monotonic() + 15
    while not ready.exists():
        alive()
        row, = decode(engine("inspect", "--type", "container", cid))
        if not row["State"]["Running"] and not ready.exists():
            raise ValueError("payload refused before its barrier: " + last_words(stage))
        reject(time.monotonic() < end, "payload did not reach its barrier")
        time.sleep(.2)
    proof, group = host_view(cid, order, affinity)
    write(stage / "state/answer", b"go\n", mode=0o444)
    return proof, group


def binding_probe(order, env, cores, inp, mounts):
    """Before any ticket: the same image, program, limits and inputs reach the barrier and the host confirms the cores.
    The payload then leaves without running the order. Its own container and scratch files are removed."""
    room = directory(BASE / "probes", UID)
    refused = room / "refused.json"
    if refused.exists():
        last = object_file(refused, owner=UID)
        reject(not 0 <= time.time() - last["at"] < 300, last["reason"])
    affinity = smt_range(cores)
    path = Path(tempfile.mkdtemp(prefix="probe-", dir=room))
    name = "@@NAMESPACE@@-eval-" + path.name
    try:
        stage = stage_dir(path)
        cid = prepared(order, env, affinity, path, stage, inp, mounts, name, probe=True)
        engine("start", cid, timeout=20)
        proof, _ = confirmed(cid, order, affinity, stage, lambda: None)
        reject(engine("wait", cid, timeout=12).strip() == b"0", "probe did not leave cleanly")
        return proof
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        reason = (str(problem) if isinstance(problem, ValueError) else type(problem).__name__)[:200]
        save(refused, {"at": int(time.time()), "reason": reason}, replace=True)
        raise ValueError(reason) from problem
    finally:
        try:
            engine("rm", "--force", name)
        except subprocess.SubprocessError:
            pass
        shutil.rmtree(path, ignore_errors=True)


def workflow_gates(wf, order, view):
    """The workflow's own gates on top of the pool's. The scorer and the generic workflow read the external @@EXTERNAL_WORKLOAD@@ line's letter themselves, and
    fail on a file that is no letter. For a ticket that needs one this is no failure: it waits, under the same name as in the pool."""
    if site_pool.short_exclusive(order):
        if order["workflow"] not in ("@@EXTERNAL_SCORER_STEM@@", "declared-command"):
            view["gaps"].append("exclusive-short-requires-score-lock")
        other = view["facts"].get("other_runs")
        if (type(other) is not int or other != 0 or
                order["workflow"] == "@@EXTERNAL_SCORER_STEM@@" and wf.validate(order)["alone"] is not True):
            view["gaps"].append("forty-gib-score-runs-alone")
        if view["facts"]["memory_available"] - view["booked"]["unrealized_memory"] < 80 * GIB:
            view["gaps"].append("memory-before-80GiB")
        if view["facts"]["swap_free"] < 3 * GIB:
            view["gaps"].append("swap-free-3GiB")
    if not hasattr(wf, "admit"):
        return
    try:
        more = wf.admit(order, view["facts"], view["booked"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        row = wf.validate(order)                    # a ticket that is wrong itself fails here again
        needs = order["limits"]["memory_mib"] >= site_pool.HEAVY or type(row) is dict and row.get("needs_cfd_clearance") is True
        import external_cfd
        gap = external_cfd.unread(int(time.time()) + wall(order)) if needs else None
        if gap is None:
            raise
        more = [gap]
    more = [gap for gap in more if gap not in view["gaps"]]
    if more or site_pool.short_exclusive(order) and view["gaps"]:
        view.pop("seat_wait", None)
    view["gaps"].extend(more)


def admitted(order, env, active_a2, wf, given, scope, peers):
    """Everything NODEB can establish before a ticket is taken, including that a process really stays on idle cores."""
    reject(active_a2 is False, "legacy A2 still active")
    view = site_pool.preview(order, scope, peers, cid=live_ep())
    workflow_gates(wf, order, view)
    if env["backend"] == "container" and not view["gaps"]:
        try:
            view["binding"] = binding_probe(order, env, view["chosen"], *given)
        except ValueError as problem:
            view["gaps"] = ["cpu-binding-unproved: " + str(problem)]
    return view


def image_ready(image):
    rows = decode(engine("inspect", "--type", "image", image))
    reject(len(rows) == 1 and rows[0]["Id"] == image and rows[0]["Os"] == "linux"
           and rows[0]["Architecture"] == "amd64" and not rows[0]["Config"].get("Volumes"),
           "exact local immutable amd64 image without anonymous volumes")


def prepared(order, env, affinity, path, stage, inp, mounts, name, probe=False):
    """Create, but do not start, the one container of this Run or of its probe."""
    uid = 1 + int.from_bytes(hashlib.sha256(order["run"].encode()).digest()[:6], "big") % 42000
    launch = path / "launch.json"
    save(launch, {"order": order, "env": env, "cpus": affinity, "uid": uid, "code_uid": 0, "probe": probe,
                  "runtime_seconds": order["limits"]["seconds"],
                  "outer": {ns: os.readlink("/proc/self/ns/" + ns) for ns in ("net", "mnt", "pid", "ipc")}},
         mode=0o444)
    binds = [*mounts, (inp / "manifest.json", "/@@NAMESPACE@@-in/manifest.json")]
    cid = engine(*docker_args(order, uid, env["image_id"], stage, binds, launch, name), timeout=20).decode().strip()
    reject(shaped(cid, re.compile(r"[a-f0-9]{64}")), "one recorded job container")
    return cid


def container_work(order, env, ticket, path, stage, alive):
    inp, mounts = inputs(order, env)
    name = "@@NAMESPACE@@-eval-" + digest(order["run"].encode())[:24]
    cid = prepared(order, env, ticket["affinity"], path, stage, inp, mounts, name)
    save(path / "container.json", dict(id=cid, name=name))
    alive()

    def inspect():
        row, = decode(engine("inspect", "--type", "container", cid))
        reject(row["Id"] == cid and row["Config"]["Labels"]["@@NAMESPACE@@.eval"] == order["run"], "same task container")
        return row

    def stop():
        row = inspect()
        if row["State"]["Running"]:
            engine("stop", "--timeout", str(STOP_GRACE), cid, timeout=STOP_GRACE + 8)
        reject(inspect()["State"]["Running"] is False, "same container still has a live writer")

    peak, next_disk, stop_reason, unread = 0, 0, None, 0
    started = time.monotonic()
    try:
        engine("start", cid, timeout=20)
        proof, group = confirmed(cid, order, ticket["affinity"], stage, alive)
        save(path / "binding.json", proof)
        while True:
            row = inspect()
            if row["State"]["Status"] in ("exited", "dead"):
                break
            try:
                alive()
                try:
                    threads(group, ticket["affinity"], False)
                    unread = 0
                except OSError:                     # normal for a moment while a finished container's cgroup goes away
                    unread += 1
                    reject(unread < 6, "the job's cgroup is no longer readable")
                if time.monotonic() >= started + order["limits"]["seconds"]:
                    raise ValueError("declared wall time")
                if time.monotonic() >= next_disk:
                    used, ceiling, excess = disk_stop(order, stage)
                    peak = max(used, peak)
                    next_disk = time.monotonic() + 20
                    current = mem_available()
                    if current is not None and current < 40 * GIB:
                        raise ValueError("fresh NODEB MemAvailable below 40 GiB")
                    if excess:
                        raise ValueError(f"sampled disk exceeds {ceiling} bytes")
            except ValueError as why:
                stop_reason = str(why)
                stop()
            time.sleep(.6)
    finally:
        stop()
    usage = {"disk_peak_bytes": max(peak, occupancy(stage)), "released_bytes": 0, "memory_peak_bytes": None,
             "gpu": "not-applicable", "wall_seconds": round(time.monotonic() - started, 3), "bound_cpus": ticket["affinity"]}
    code = row["State"]["ExitCode"]
    reason = stop_reason or ("oom" if row["State"]["OOMKilled"] else f"payload exit {code}: {last_words(stage)}" if code else None)
    return code, reason, usage


def mem_available():
    try:
        fields = Path("/proc/meminfo").read_text().splitlines()
        value = next(line.split()[1] for line in fields if line.startswith("MemAvailable:"))
        return int(value) * 1024
    except (OSError, ValueError, StopIteration):
        return None


def monitor(run):
    o, _, scope, env = load(run)
    path = directory(BASE / "runs" / run, UID)
    ticket = object_file(path / "armed.json", owner=UID)
    proof = object_file(path / "native-running.json", owner=UID)
    reject(ticket["scope"] == scope and proof["job"] == ticket["job"] and time.time() < ticket["starts_by"],
           "only the attested unique Running claim")
    stage = stage_dir(path)
    wf = load_workflow(HERE, o, env, UID)
    start_before = ticket["starts_by"]
    hard_end = min(ticket["deadline"] - STOP_GRACE, start_before + o["limits"]["seconds"])
    def alive():
        reject(time.time() < hard_end, "Run wall time expired")
        current = mem_available()
        reject(current is None or current >= 40 * GIB, "fresh NODEB MemAvailable below 40 GiB")
    outcome, result, reason, usage = "failed", [], None, {}
    try:
        reject(time.time() < start_before, "one native start before start-by")
        if env["backend"] == "container":
            code, reason, usage = container_work(o, env, ticket, path, stage, alive)
            isolation = object_file(stage / "logs/isolation.json") if code == 0 and reason is None else None
        else:
            context = SimpleNamespace(stage=stage, run_dir=path, cluster=int(GLOBAL.fullmatch(ticket["job"])[1]),
                                      not_after=hard_end, cpu=ticket["cpus"][0], cpus=tuple(ticket["cpus"]), alive=alive)
            code, reason, usage = wf.run(o, context)
            isolation = wf.readback(o, context)
        if code == 0 and reason is None:
            reject(type(isolation) is dict and bool(isolation), "missing completed isolation proof")
            result = wf.finish(o, stage / "out")
            outcome = "ok"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        reason = (str(error) if isinstance(error, ValueError) else type(error).__name__)[:200]
        if env["backend"] == "host-systemd" and "code" not in locals():
            # A raised host-backend error can occur before or after a start RPC.
            # The native wait expires. Never publish a terminal as evidence that
            # an ambiguous unit is gone.
            raise ValueError("host backend completion uncertain; preserve the same unit") from error
        if (path / "container.json").exists():
            cid = object_file(path / "container.json", owner=UID)["id"]
            row, = decode(engine("inspect", "--type", "container", cid))
            reject(row["Id"] == cid and not row["State"]["Running"], "preserve unverified live job; no terminal publication")
    report = {"schema": "@@NAMESPACE@@.eval-terminal/1", "run": run, "job": ticket["job"], "contract": scope["contract"],
              "slot": SLOT, "outcome": outcome, "reason": reason, "usage": usage,
              "retention": o["retention"] if outcome == "ok" else {"policy": "protect"},
              "result": result, "finished_at": int(time.time())}
    save(path / "terminal.json", report)
    export(run, report)
    site_pool.exiting("short", report)
    return report


def export(run, report):
    """What the waiting native job reads."""
    raw = encode(report)
    reject(len(raw) <= 16384, "native terminal receipt limit")
    write(ACTIVE / ("eval-" + run + "-terminal.json"), raw, mode=0o444)


def never_started(o, scope, ticket, path, unit):
    """With site_lock held and no start marker there. The slot was claimed, but the start interval went by without a start. Say so once, under
    the same job number: the waiting native job then ends and gives its slot back, instead of holding it until its return time. A start is
    recorded before anything is launched, in this same lock, and none is accepted after starts_by. So nothing of this Run ever ran."""
    reject(time.time() >= ticket["starts_by"], "its start interval still runs")
    unstarted(path, unit)
    if not (path / "terminal.json").exists():
        why = object_file(path / "start-refused.json", owner=UID)["gaps"] if (path / "start-refused.json").exists() else []
        save(path / "terminal.json", {
            "schema": "@@NAMESPACE@@.eval-terminal/1", "run": o["run"], "job": ticket["job"], "contract": scope["contract"], "slot": SLOT,
            "outcome": "failed", "reason": ("never started: " + (", ".join(why) or "no start request in time"))[:200], "usage": {},
            "retention": {"policy": "protect"}, "result": [], "finished_at": int(time.time())})
    if not (ACTIVE / ("eval-" + o["run"] + "-terminal.json")).exists():
        export(o["run"], object_file(path / "terminal.json", owner=UID))


def launch_unit(unit, words):
    call(["/usr/bin/systemd-run", "--user", "--quiet", "--unit", unit, "--service-type=exec",
          "--property=MemoryMax=128M", "--property=MemorySwapMax=0", "--property=Restart=no",
          "--property=StandardOutput=null", "--property=StandardError=null", "--property=UMask=0077", *words])


def unit_known(unit):
    """Does the user manager still know this unit, running or failed? A question that is not answered is an error."""
    said = call(["/usr/bin/systemctl", "--user", "show", "--property=LoadState", unit]).decode("ascii").strip()
    reject(said.startswith("LoadState="), "the user manager does not say whether the unit exists")
    return said != "LoadState=not-found"


def unit_proved(unit, words):
    raw = call(["/usr/bin/systemctl", "--user", "show",
                "--property=Id,LoadState,ActiveState,InvocationID,MainPID,ExecStart", unit]).decode("ascii")
    state = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    reject(matches(state, {"Id": unit, "LoadState": "loaded", "ActiveState": "active"})
           and shaped(state.get("InvocationID"), re.compile(r"[0-9a-f]{32}")) and int(state.get("MainPID", 0)) > 1
           and "argv[]=" + " ".join(words) + " ;" in state.get("ExecStart", ""),
           "same monitor invocation is unproved; preserve the native Run")


class NoRoom(ValueError):
    def __init__(self, gaps, **more):
        super().__init__("start refused for now: " + ", ".join(gaps))
        self.gaps, self.more = list(gaps), more


def launched(path, ticket, claim):
    """The record that this claimed job was launched, or None. One that is about another claim is an error, not a missing one."""
    try:
        record = object_file(path / "native-running.json", owner=UID)
    except FileNotFoundError:
        return None
    reject(matches(record, {"job": ticket["job"], "claim": claim}), "existing native claim differs")
    return record


def unstarted(path, unit):
    """With site_lock held and no start marker there: prove that nothing began. The budget is written just before the marker and the unit is made
    after it, so either of them, or an ending that is not ours, means that a marker was there or should have been. Then nobody can say."""
    ended = object_file(path / "terminal.json", owner=UID) if (path / "terminal.json").exists() else None
    reject(not os.path.lexists(path / "launch-budget.json") and (ended is None or ended["usage"] == {} and str(ended["reason"]).startswith("never started: "))
           and not unit_known(unit), "its start marker is missing, but not everything that belongs to a start; a person has to look")


def launch(o, scope, env, ticket, path, claim, unit, words):
    """The one start of a claimed job. NoRoom says that this request launched nothing and will launch nothing any more."""
    sent = False
    try:
        with site_lock(), site_pool.transaction():
            if launched(path, ticket, claim) is not None:       # an earlier request did it
                return
            charge = object_file(path / "allocation.json", owner=UID)
            reject(object_file(path / "armed.json", owner=UID) == ticket and not os.path.lexists(path / "launch-budget.json")
                   and not os.path.lexists(path / "terminal.json")
                   and not os.path.lexists(BASE / "STOP") and ticket["cpus"] == charge["chosen"],
                   "lost or repeated start")
            changes = []
            fresh = site_pool.preview(o, scope, charge["peers"], armed=ticket, phase="start", changes=changes)
            wf = load_workflow(HERE, o, env, UID)
            workflow_gates(wf, o, fresh)
            if fresh["gaps"]:                   # the same job may be asked for again until starts_by; nothing else is opened for it
                save(path / "start-refused.json", {"job": ticket["job"], "gaps": fresh["gaps"], "at": int(time.time())}, replace=True)
                raise NoRoom(fresh["gaps"], **{name: fresh[name] for name in ("seat_wait",) if name in fresh})
            reject(fresh["share_sha256"] == charge["share_sha256"]
                   and time.time() < ticket["starts_by"], "start reservation changed")
            site_pool.commit_locked(changes)
            sent = True
            save(path / "launch-budget.json", fresh)
            save(path / "native-running.json", {"job": ticket["job"], "claim": claim, "at": int(time.time())})
            launch_unit(unit, words)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as why:
        if sent or isinstance(why, NoRoom) or any(os.path.lexists(path / name) for name in ("native-running.json", "launch-budget.json", "terminal.json")):
            raise
        raise NoRoom([(str(why) if isinstance(why, ValueError) else type(why).__name__)[:200]]) from why


def start(o, scope, env, ticket, path, req, unit, words):
    """The Mac asks for the one start."""
    if time.time() >= ticket["starts_by"]:
        with site_lock(), site_pool.transaction():
            if launched(path, ticket, req["claim"]) is None:
                never_started(o, scope, ticket, path, unit)
        raise ValueError("no start after its start interval")
    try:
        launch(o, scope, env, ticket, path, req["claim"], unit, words)
    except NoRoom as why:
        # A Mac that numbers its requests is told so in a proper answer: a bare failure would look to it like an answer that was lost, after
        # which it must not ask again.
        if "attempt" not in req:
            raise
        return {"run": o["run"], "job": ticket["job"], "contract": scope["contract"], "attempt": req["attempt"], "started": False, "refused": True, "gaps": why.gaps, **why.more}
    return watched(o["run"], scope, ticket, path, unit, words)


def began(o, scope, ticket, path, req, unit, words):
    """The Mac lost the answer to a start and asks what became of that very start. This only looks, or ends the Run once its start interval is
    over and it is proved that nothing began. Nothing is launched from here, whatever is missing."""
    with site_lock(), site_pool.transaction():
        if launched(path, ticket, req["claim"]) is None:
            over = time.time() >= ticket["starts_by"]
            if over:
                never_started(o, scope, ticket, path, unit)
            else:
                unstarted(path, unit)
            return {"run": o["run"], "job": ticket["job"], "contract": scope["contract"], "started": False, "ended": over}
    return watched(o["run"], scope, ticket, path, unit, words)


def watched(run, scope, ticket, path, unit, words):
    """That start is on record. It has ended, or its unit is alive; else this fails and nobody can say."""
    terminal = path / "terminal.json"
    if terminal.exists():
        reject(matches(object_file(terminal, owner=UID), {"job": ticket["job"], "run": run, "contract": scope["contract"]}),
               "terminal receipt does not cover this invocation")
    else:
        unit_proved(unit, words)
    return {"observing": True, "run": run, "unit": unit}


def rpc(action, req):
    run = req["run"]
    o, a, scope, env = load(run)
    if action == "check":
        try:
            given = inputs(o, env)
            wf = load_workflow(HERE, o, env, UID)
            reject(not os.path.lexists(BASE / "STOP"), "the NODEB lane is closed")
            live_ep()
        except (FileNotFoundError, ValueError) as problem:
            reason = str(problem)[:160] if isinstance(problem, ValueError) else "NODEB input, runtime or receipt is missing"
            return {"run": run, "reason": reason}
        return {"run": run, **admitted(o, env, req["a2_active"], wf, given, scope, req["peers"])}
    if action == "arm":
        reject(int(time.time()) < req["deadline"] <= a["not_after"], "no grant across business expiry")
        return arm(o, scope, env, req)
    if action == "close":
        with site_lock(), site_pool.transaction():
            return take_back(o, scope, req)
    path = directory(BASE / "runs" / run, UID)
    ticket = object_file(path / "armed.json", owner=UID)
    reject(ticket["scope"] == scope and req["job"] == ticket["job"], "same site Run and native ID")
    if action == "result":
        return object_file(path / "terminal.json")
    if action == "stream":
        from protected_io import file_at
        report = object_file(path / "terminal.json", owner=UID)
        reject(report["job"] == ticket["job"] and report["contract"] == scope["contract"]
               and report["outcome"] == "ok", "only this verified output may transfer")
        selected = [row for row in report["result"] if row["bytes"] <= MIB
                    and row["path"].lower().endswith((".json", ".log"))]
        reject(sum(row["bytes"] for row in selected) <= 4 * MIB, "bounded automatic return")
        return_body = bytearray()
        for row in selected:
            stream, info = file_at(path / "stage/out", row["path"])
            with stream:
                raw = stream.read(row["bytes"] + 1)
            reject(len(raw) == info.st_size == row["bytes"] and digest(raw) == row["sha256"],
                   "sealed result changed before transfer")
            return_body.extend(raw)
        return bytes(return_body)
    reject(action in ("start", "began"), "fixed host verbs")
    reject(matches(req["claim"], {"globaljobid": ticket["job"], "remotehost": SLOT, "jobstatus": 2,
                                  "numjobstarts": 1, "numshadowstarts": 1}), "sole same native claim")
    unit = "@@NAMESPACE@@-eval-watch-" + digest(run.encode())[:20] + ".service"
    words = ["/usr/bin/python3", "-IBS", str(Path(__file__)), "monitor", run]
    if action == "began":
        return began(o, scope, ticket, path, req, unit, words)
    return start(o, scope, env, ticket, path, req, unit, words)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if sys.argv[1] == "@@SOLVER_ENTER_CMD@@" and len(sys.argv) == 3:
            o, _, _, env = load(sys.argv[2])
            reject(o["workflow"] == "batchsolver-short" and env["backend"] == "host-systemd", "authorized frozen BatchSolver adapter only")
            where = directory(BASE / "runs" / o["run"], UID)
            load_workflow(HERE, o, env, UID).enter(o, where)
            raise ValueError("BatchSolver pre-exec did not enter the sandbox")
        try:
            import dev_hooks, lf_eval_light, pool
            lf_eval_light.install(dev_hooks, pool, site_pool)
        except Exception as exc:
            sys.stderr.write("@@NAMESPACE_UPPER@@_ALERT development share not registered: "+type(exc).__name__+"\n")
        if sys.argv[1] == "monitor" and len(sys.argv) == 3:
            result = monitor(sys.argv[2])
        elif len(sys.argv) == 2:
            raw = sys.stdin.buffer.read(65537)
            reject(0 < len(raw) <= 65536, "bounded trusted RPC")
            result = rpc(sys.argv[1], decode(raw))
        else:
            raise ValueError("fixed trusted RPC")
        sys.stdout.buffer.write(result if isinstance(result, bytes) else encode(result))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as problem:
        sys.stderr.write((str(problem) if isinstance(problem, ValueError) else type(problem).__name__)[:200] + "\n")
        sys.exit(2)
