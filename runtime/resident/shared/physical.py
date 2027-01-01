"""Measured NODEB admission for one exact Held A2 job. A shortfall is a wait, never a STOP."""
from hashlib import sha256
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from coexist import GEN, GIB, RETURN_SECONDS, SHA, matches, need
from joint import decode, encoded, pinned, put
from owner_boundary import ALIAS, CONTROL, ENTRY, ROOT, RUNTIME, SOURCE
import root_budget as budget
import write_domain

FLOOR = 40 * GIB
JOB = 16 * GIB
MONITOR = 128 * 1024**2
CORES = 5  # four for the payload; the 0.5-core monitor is rounded up to its own physical core
ROOT_LIMIT = 0.75
IO_WATCH = 0.80                 # observation only (Home, @@MSG_IO_WATCH@@): recorded and named, never a reason to wait
COMMITMENT = {"key", "cores", "memory_bytes", "root_bytes", "latest_start", "until", "cgroup"}
CGROUPS = Path("/sys/fs/cgroup")
PROC = Path("/proc")
MSG = re.compile("msg_[a-f0-9]{12}")
RF7 = "@@A2_RF7_SHA@@"
ENTRY_FILES = {
    "SHA256SUMS": ("@@A2_SHA256SUMS_SHA@@", 0o600),
    "a2-rf7-start.sh": ("@@A2_RF7_START_SHA@@", 0o700),
    "admitted-solve.sh": ("@@A2_ADMITTED_SOLVE_SHA@@", 0o700),
}


def private_directory(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode) and info.st_uid == int("@@REMOTE_OPERATOR_UID@@")
         and info.st_gid == int("@@REMOTE_OPERATOR_GID@@") and stat.S_IMODE(info.st_mode) == 0o700, "private A2 directory: " + path.name)


def tree_digest(root):
    """@@FILE_DIGEST_RULE@@: sorted relative path, NUL, original bytes."""
    names = sorted(item.relative_to(root).as_posix() for item in root.rglob("*") if not item.is_dir())
    digest = sha256()
    for name in names:
        need(not (root/name).is_symlink(), "plain RF-7 input files")
        digest.update(name.encode() + b"\0" + (root/name).read_bytes())
    return len(names), digest.hexdigest()


def inputs(run):
    private_directory(ENTRY)
    need({item.name for item in ENTRY.iterdir()} == set(ENTRY_FILES), "exact three A2 entry files")
    for name, (digest, mode) in ENTRY_FILES.items():
        info = (ENTRY/name).lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == int("@@REMOTE_OPERATOR_UID@@") and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == mode
             and sha256((ENTRY/name).read_bytes()).hexdigest() == digest, "A2 entry file " + name)
    need(tree_digest(SOURCE) == (29, RF7), "RF-7 source tree")
    need(ALIAS.resolve(strict=True) == RUNTIME.resolve(strict=True), "BatchSolver site alias")
    stage = ROOT/"stages"/run
    private_directory(stage)
    need(not any(stage.iterdir()), "the A2 write path must start empty")
    private_directory(CONTROL/"a2-owner-mount-root"/run/run)
    return {"entry_files": 3, "rf7_files": 29, "stage": str(stage)}


def bounded_domain(run):
    """Fail closed without the authorized image. The monitor is a soft stop, never this proof."""
    seen = {**write_domain.verify(run), "proof": write_domain.proven(run)}
    row = budget.occupancy(run)
    need(seen["used_bytes"] < 16 * 1024**2 and row["receipts_measured"] < budget.RECEIPT_SOFT // 2
         and row["root_total"] <= budget.HARD, "an unused write domain inside the 16 GiB root total")
    return {**seen, **row}


def isolation(boundary_sha):
    """Only a readback taken by the approved cut on this boot, kernel and boundary counts."""
    proof = decode(pinned(CONTROL/"a2-runtime"/"isolation-readback.json", 32768))
    need(matches(proof, {"schema": "@@NAMESPACE@@.a2-isolation-readback/1", "generation": GEN, "passed": True,
                         "owner_boundary_sha256": boundary_sha, "kernel": os.uname().release,
                         "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()})
         and MSG.fullmatch(proof["go"]) and proof["mpi_ranks"] == 4, "in-unit isolation and MPI readback")
    return sha256(encoded(proof)).hexdigest()


def cpu_times():
    rows = {}
    for line in Path("/proc/stat").read_text().splitlines():
        if re.match(r"cpu[0-9]+ ", line):
            name, *values = line.split()
            values = [int(value) for value in values[:8]]
            rows[int(name[3:])] = (sum(values), values[3] + values[4])
    return rows


def disk_times():
    rows = {}
    for line in Path("/proc/diskstats").read_text().splitlines():
        part = line.split()
        rows[part[0] + ":" + part[1]] = int(part[12])
    return rows


def idle_cores(before, after, ceiling=0.2):
    pairs = set()
    for number in after:
        text = Path(f"/sys/devices/system/cpu/cpu{number}/topology/thread_siblings_list").read_text().strip()
        members = []
        for part in text.split(","):
            low, _, high = part.partition("-")
            members += range(int(low), int(high or low) + 1)
        pairs.add(tuple(members))
    def busy(number):
        total = after[number][0] - before[number][0]
        return 1 - (after[number][1] - before[number][1]) / total if total else 0.0
    return sum(all(busy(number) < ceiling for number in pair) for pair in pairs), len(pairs)


def device(path):
    number = os.stat(path).st_dev
    return f"{os.major(number)}:{os.minor(number)}"


def valid_commitments(rows):
    """Other work already admitted on this host for the same window, one row each. An empty list is a real answer."""
    need(type(rows) is list and len(rows) <= 16 and all(type(row) is dict and set(row) == COMMITMENT for row in rows), "commitment rows")
    for row in rows:
        need(type(row["key"]) is str and row["key"].strip()
             and all(type(row[name]) is int and row[name] >= 0 for name in COMMITMENT - {"key", "cgroup"})
             and row["latest_start"] <= row["until"]
             and (row["cgroup"] is None or type(row["cgroup"]) is str and re.fullmatch(r"[A-Za-z0-9_.@-]{12,200}", row["cgroup"])),
             "commitment row")
    need(len({row["key"] for row in rows}) == len(rows), "each commitment once")
    return rows


def group_load(name):
    """CPU time and unreclaimable memory of the one control group whose name contains this text, or None."""
    for folder, below, _ in os.walk(CGROUPS):
        found = [item for item in below if name in item]
        if found:
            need(len(found) == 1, "one control group per commitment")
            where = Path(folder)/found[0]
            stat_rows = dict(line.split() for line in (where/"memory.stat").read_text().splitlines())
            cpu = dict(line.split() for line in (where/"cpu.stat").read_text().splitlines())
            return int(cpu["usage_usec"]), int(stat_rows["anon"]) + int(stat_rows["shmem"])
    return None


def ended_name(key):
    return "commitment-ended-" + sha256(key.encode()).hexdigest()[:12] + ".json"


def outstanding(where, run, rows):
    """The approved rows without those whose real exit Home recorded for this Run."""
    left = []
    for row in rows:
        path = where/ended_name(row["key"])
        if os.path.lexists(path):
            seen = decode(pinned(path))
            need(set(seen) == {"run_id", "key", "receipt"} and seen["run_id"] == run and seen["key"] == row["key"]
                 and MSG.fullmatch(seen["receipt"]), "exit receipt of a commitment")
        else:
            left.append(row)
    return left


def other_writers(run):
    """Live A2 work this unified entry did not start. The old route needs the same two scripts, and nothing of this Run
    is running yet at admission, so any live copy or unit belongs to somebody else."""
    found = []
    for folder in PROC.iterdir():
        if folder.name.isdigit():
            try:
                words = (folder/"cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            found += [folder.name for word in words if word.rsplit(b"/", 1)[-1] in (b"a2-rf7-start.sh", b"admitted-solve.sh")][:1]
    listed = subprocess.run([budget.SYSTEMCTL, "--user", "list-units", "--plain", "--no-legend", "--state=active,activating,deactivating",
                             "@@LONG_WORKLOAD@@*"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=5, check=True, env=budget.ENV).stdout.decode("ascii").splitlines()
    # A finished earlier attempt stays loaded as active/exited and holds no process.
    return found + [line.split()[0] for line in listed if line.strip() and line.split()[3] != "exited"]


def still_due(rows, before, after, elapsed, now):
    """What the named work may still add. The part it already uses is in the measurements and is not counted again."""
    due = {"cores": 0, "memory": 0, "root": 0}
    for row in rows:
        old, new = before.get(row["key"]), after.get(row["key"])
        if now >= row["until"] or row["cgroup"] and new is None and now > row["latest_start"]:
            continue                    # over, or it never started and may not start any more
        used = (new[0] - old[0]) / (elapsed * 1e6) if old and new else 0
        due["cores"] += math.ceil(max(0, row["cores"] - used))
        due["memory"] += max(0, row["memory_bytes"] - (new[1] if new else 0))
        due["root"] += row["root_bytes"]    # its own disk use cannot be told apart here, so the whole limit stays reserved
    return due


def shortfalls(facts):
    """Pure decision over measured facts and what other admitted work may still take."""
    gaps, due = [], facts["still_due"]
    if facts["mem_available"] - JOB - MONITOR - due["memory"] < FLOOR:
        gaps.append("memory-floor-40GiB")
    if facts["swap_free"] <= 0:
        gaps.append("host-swap-exhausted")
    # The image already holds its blocks, so only the rest of the 16 GiB ceiling is still to come.
    after = facts["root_used"] + max(0, JOB - facts["image_allocated"]) + due["root"]
    if after / (facts["root_used"] + facts["root_available"]) >= ROOT_LIMIT:
        gaps.append("root-disk-75-percent")
    if facts["other_a2_writers"]:
        gaps.append("another-a2-writer")
    if facts["idle_physical_cores"] < CORES + due["cores"]:
        gaps.append("idle-physical-cores")
    return gaps


def confirm(where, ticket):
    offer = decode(pinned(where/"reservation-offer.json"))
    rows = outstanding(where, ticket.run, valid_commitments(offer["commitments"]))
    need(MSG.fullmatch(offer["peer_clearance"]), "current commitments of the shared host")
    target = where/"reservation-confirmed.json"
    if target.exists():
        need(matches(decode(pinned(target)), {"run_id": ticket.run, "global_job_id": ticket.job,
                                             "scope_sha256": ticket.binding_hash}), "reservation for another job")
        return {"confirmed": True, "global_job_id": ticket.job, "gaps": []}
    need(ticket.admissible(int(time.time())), "outside the original A2 start window")
    staged = inputs(ticket.run)
    domain = bounded_domain(ticket.run)
    code = Path(__file__).resolve().parent
    proof = isolation(sha256((code/"owner_boundary.py").read_bytes()).hexdigest())
    loads = lambda: {row["key"]: group_load(row["cgroup"]) for row in rows if row["cgroup"]}
    peers, cpu, disk, begin = loads(), cpu_times(), disk_times(), time.monotonic()
    time.sleep(1.5)
    elapsed = time.monotonic() - begin
    idle, cores = idle_cores(cpu, cpu_times())
    late = disk_times()
    due = still_due(rows, peers, loads(), elapsed, time.time())
    facts = {**budget.host_view(), "idle_physical_cores": idle, "physical_cores": cores,
             "image_allocated": domain["image_allocated_bytes"], "still_due": due,
             "other_a2_writers": other_writers(ticket.run)}
    for name, path in (("root", "/"), ("data", "/data")):
        key = device(path)
        facts[name + "_io_busy"] = round((late[key] - disk[key]) / (elapsed * 1000), 3) if key in late else 0.0
    facts["io_over_watch"] = [name for name in ("root", "data") if facts[name + "_io_busy"] >= IO_WATCH]
    gaps = shortfalls(facts)
    if gaps:
        return {"confirmed": False, "global_job_id": ticket.job, "gaps": gaps, "facts": facts}
    put(target, {"run_id": ticket.run, "global_job_id": ticket.job, "scope_sha256": ticket.binding_hash,
                 "return_by": ticket.opens + RETURN_SECONDS, "uid_gid": "@@REMOTE_OPERATOR_UID@@:@@REMOTE_OPERATOR_GID@@", "cpus": 4,
                 "memory_bytes": JOB, "swap_bytes": 0, "disk_soft_bytes": budget.SOFT,
                 "disk_budget_bytes": budget.HARD, "mounts_and_mpi_closed": True,
                 "isolation_readback_sha256": proof, "inputs": staged, "facts": facts, "write_domain": domain,
                 "monitor": {"cpus": 0.5, "memory_bytes": MONITOR},
                 "peer_clearance": offer["peer_clearance"]})
    return {"confirmed": True, "global_job_id": ticket.job, "gaps": [], "facts": facts}
