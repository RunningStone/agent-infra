#!/usr/bin/env python3
"""One in-unit isolation and four-rank MPI readback, run on Home's own order.

It stops no service, so it can run hours before the cold cut. It needs nodeb-code and the three input files in place.

  outer (host user session):  isolation_readback.py run --go msg_<12 hex>
  inner (started by outer):   isolation_readback.py inside

It uses the payload's own property set on a private probe directory. It touches no A2 Run, stage,
HTCondor role, queue, or existing unit, and runs no solver.

A copy placed as /data/scratch/<directory>/code keeps its unit, stage and evidence in that directory, removes none of it,
and writes nothing below the live control directory.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from coexist import GEN, need
from joint import decode, pinned, put
from owner_boundary import ALIAS, CANDIDATE, CONTROL, RECEIPT_PARENT, boundary, encode_properties, verify_paths
import root_budget as budget

SCRATCH = Path("/data/scratch")
LIVE = HERE == CANDIDATE
BASE = CONTROL if LIVE else HERE.parent
UNIT = "@@NAMESPACE@@-a2-isolation-readback.service" if LIVE else "@@NAMESPACE@@-a2-isolation-scratch.service"
PROBE = BASE/"a2-isolation-probe"
STAGE, NAMESPACE = PROBE/"stage", PROBE/"mounts"
RECEIPT = (RECEIPT_PARENT if LIVE else BASE)/"isolation-probe"
TARGET = (RECEIPT_PARENT if LIVE else BASE)/"isolation-readback.json"
MPI = ('d=$1; set --; set +e; source "$d/etc/bashrc"; set -e; export OMPI_MCA_hwloc_base_binding_policy=none; '
       'for x in @@SOLVER_BINARIES@@ '
       '@@SOLVER_EXECUTABLE@@ mpirun; do p=$(command -v "$x"); '
       'if ldd "$p" | grep -q "not found"; then exit 9; fi; done; '
       'mpirun -np 4 bash -c \'echo "$OMPI_COMM_WORLD_RANK/$OMPI_COMM_WORLD_SIZE"\'')


def namespaces():
    return {name: os.readlink("/proc/self/ns/"+name) for name in ("mnt", "ipc", "net", "user")}


def private(path):
    """A physical 0700 directory of this account, below the scratch root."""
    info = path.lstat()
    return (SCRATCH in path.parents and path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)


def ending():
    raw = subprocess.run([budget.SYSTEMCTL, "--user", "show", "-p", "Result,ExecMainCode,ExecMainStatus", "--", UNIT],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=5, check=True, env=budget.ENV).stdout
    return dict(line.split("=", 1) for line in raw.decode("ascii").splitlines())


def inside():
    outside = decode(pinned(RECEIPT/"outer-namespaces.json"))
    verify_paths(STAGE, RECEIPT, outside)
    from landlock_scope import restrict_current_process
    restrict_current_process()
    try:
        os.kill(outside["outer_pid"], 0)
        raise ValueError("a process outside the unit can be signalled")
    except PermissionError:
        pass
    done = subprocess.run(["/bin/bash", "-c", MPI, "probe", str(ALIAS)], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, timeout=40,     # its errors go to this unit's journal
                          cwd=STAGE, env={"PATH": "/usr/bin:/bin", "HOME": "@@NODEB_HOME@@", "LANG": "C.UTF-8"})
    lines = done.stdout.decode(errors="replace").splitlines()
    put(STAGE/"mpi.json", {"exit": done.returncode, "lines": lines[:64]})
    need(done.returncode == 0 and sorted(lines) == ["0/4", "1/4", "2/4", "3/4"], "four local MPI ranks")
    own = Path("/sys/fs/cgroup" + Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1])
    put(STAGE/"inside.json", {"mpi_ranks": len(lines), "mpi_lines": lines, "namespaces": namespaces(),
                              "memory_max": (own/"memory.max").read_text().strip(),
                              "swap_max": (own/"memory.swap.max").read_text().strip(),
                              "cpu_max": (own/"cpu.max").read_text().strip(), "at": int(time.time())})


def run(go):
    need(LIVE or HERE.name == "code" and private(BASE), "the live code directory or a private scratch copy")
    need(os.getuid() == int("@@REMOTE_OPERATOR_UID@@") and re.fullmatch("msg_[a-f0-9]{12}", go) and not TARGET.exists()
         and budget.unit_view(UNIT)["LoadState"] == "not-found", "one fresh approved readback")
    for path in (PROBE, STAGE, NAMESPACE, *([NAMESPACE/RECEIPT.name] if LIVE else []), RECEIPT):
        path.mkdir(mode=0o700)
    outer = namespaces()
    put(RECEIPT/"outer-namespaces.json", {"outer_pid": os.getpid(), "outer_namespaces": outer})
    argv = ("/usr/bin/python3", "-IBS", str(HERE/"isolation_readback.py"), "inside")
    values = [("Description", "s", "Agent-Infra A2 isolation readback"), ("Type", "s", "exec"),
              ("ExecStart", "a(sasb)", "1", argv[0], str(len(argv)), *argv, "false"),
              *encode_properties(boundary(STAGE, RECEIPT, NAMESPACE, 60_000_000))]
    subprocess.run(["/usr/bin/busctl", "--user", "--", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                    "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))", UNIT, "fail",
                    str(len(values)), *(part for row in values for part in row), "0"],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5, check=True, env=budget.ENV)
    until = time.monotonic() + 75
    while time.monotonic() < until:
        view = budget.unit_view(UNIT)
        # Right after the request the unit may still read "inactive": it has ended only once it had a main process.
        if view["ActiveState"] == "failed" or view["MainPID"] == "0" and view["ExecMainPID"] != "0":
            break
        time.sleep(.5)
    proof = STAGE/"inside.json"
    passed = proof.exists() and not budget.populated(budget.group_of(UNIT, view))
    seen = decode(pinned(proof)) if passed else {}
    passed = passed and (seen["memory_max"], seen["swap_max"], seen["cpu_max"]) == (str(16*1024**3), "0", "400000 100000")
    row = {"schema": "@@NAMESPACE@@.a2-isolation-readback/1", "generation": GEN, "go": go, "passed": passed,
           "owner_boundary_sha256": sha256((HERE/"owner_boundary.py").read_bytes()).hexdigest(),
           "kernel": os.uname().release, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
           "mpi_ranks": seen.get("mpi_ranks", 0), "inside": seen, "outer_namespaces": outer, "stage": str(STAGE),
           "unit": view, "exit": ending(), "at": int(time.time())}
    if passed:
        put(TARGET, row)
    elif not LIVE:
        put(BASE/"isolation-failed.json", row)
    if passed:
        subprocess.run([budget.SYSTEMCTL, "--user", "stop", "--", UNIT], timeout=20, check=True, env=budget.ENV)
        if LIVE:
            shutil.rmtree(PROBE)
            shutil.rmtree(RECEIPT)
    print(json.dumps(row, sort_keys=True))
    return 0 if passed else 2


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["inside"]:
        inside()
    elif len(sys.argv) == 4 and sys.argv[1:3] == ["run", "--go"]:
        sys.exit(run(sys.argv[3]))
    else:
        sys.exit("usage: isolation_readback.py run --go msg_<12 hex>")
