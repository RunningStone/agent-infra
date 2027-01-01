"""Container-side pre-exec readback. No payload runs until limits and namespaces read back."""
import json
import os
from pathlib import Path
import resource
import signal
import socket
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from authority import load_workflow
from order_model import MIB, decode, digest, manifest, reject, request
from protected_io import artifact, file_at


def effective_cgroup():
    # In a cgroup v2 private namespace, / is the job's actual cgroup.
    root = Path("/sys/fs/cgroup")
    reject(Path("/proc/self/cgroup").read_text().strip() == "0::/", "private cgroup v2")
    quota, period = (root / "cpu.max").read_text().split()
    return {"memory": int((root / "memory.max").read_text()),
            "swap": int((root / "memory.swap.max").read_text()),
            "quota": int(quota), "period": int(period),
            "affinity": sorted(os.sched_getaffinity(0))}


def verify_boundary(demand, owner, outside, cpus):
    reject(os.getuid() == os.geteuid() == owner > 0, "one unprivileged job identity")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    reject(status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2"
           and all(int(status[name], 16) == 0 for name in ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb")),
           "effective capability and exec restrictions")
    for name in ("net", "mnt", "pid", "ipc"):
        reject(os.readlink("/proc/self/ns/" + name) != outside[name], "shared " + name + " namespace")
    reject({name for _, name in socket.if_nameindex()} == {"lo"}, "job network must be loopback only")
    actual = effective_cgroup()
    reject(actual["memory"] == demand["memory_mib"] * MIB and actual["swap"] == 0
           and actual["quota"] == actual["period"] * demand["cpus"]
           and set(os.sched_getaffinity(0)) == set(cpus), "effective process and cgroup limits differ")
    reject(os.statvfs("/").f_flag & os.ST_RDONLY and os.statvfs("/@@NAMESPACE@@-in").f_flag & os.ST_RDONLY
           and os.statvfs("/@@NAMESPACE@@-code").f_flag & os.ST_RDONLY and not os.statvfs("/@@NAMESPACE@@-work").f_flag & os.ST_RDONLY,
           "mutable image or unexpected read-only work mount")
    disk = demand["disk_mib"] * MIB
    reject(resource.getrlimit(resource.RLIMIT_FSIZE) == (disk, disk), "single-file write boundary")
    reject(not Path("/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock").exists() and not Path("@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@").exists(),
           "operator control paths are visible")
    return {**actual, "single_file_bytes": disk, "uid": owner, "no_network": True}


def barrier(state, seconds=30):
    """Nothing of the order runs before the host has seen from outside where this process runs."""
    (state / "ready").touch(exist_ok=False)
    end = time.monotonic() + seconds
    while not (state / "answer").exists():
        reject(time.monotonic() < end, "the host did not confirm this process")
        time.sleep(.1)


def verify_input(root, raw, order, hashing=True):
    reject(digest(raw) == order["input_sha256"], "original manifest digest")
    listed = manifest(decode(raw), 64 * 2**30)
    paths = {
        item.relative_to(root).as_posix()
        for item in root.rglob("*")
        if item.is_symlink() or not item.is_dir()
    }
    reject(paths == listed | {"manifest.json"} and "manifest.json" not in listed, "input tree differs from manifest")
    for row in decode(raw)["files"]:
        if not hashing:
            stream, info = file_at(root, row["path"])
            with stream:
                reject(info.st_size == row["bytes"] and len(stream.read(1)) == min(1, info.st_size), "input size: " + row["path"])
            continue
        reject(artifact(root, row["path"], row["bytes"]) == row, "input digest mismatch: " + row["path"])


def main():
    launch = json.loads(Path("/@@NAMESPACE@@-launch.json").read_text())
    o = request(launch["order"])
    os.umask(0o007)
    work = Path("/@@NAMESPACE@@-work")
    deadline = time.monotonic() + launch["runtime_seconds"]
    with (work / "logs/stdout").open("xb", buffering=0) as out, (work / "logs/stderr").open("xb", buffering=0) as err:
        os.dup2(out.fileno(), 1)
        os.dup2(err.fileno(), 2)
        os.sched_setaffinity(0, launch["cpus"])
        observed = verify_boundary(o["limits"], launch["uid"], launch["outer"], launch["cpus"])
        inp = Path("/@@NAMESPACE@@-in")
        if launch["probe"]:
            verify_input(inp, (inp / "manifest.json").read_bytes(), o, hashing=False)
            load_workflow(Path("/@@NAMESPACE@@-code"), o, launch["env"], launch["code_uid"]).plan(o)
        barrier(work / "state")
        if launch["probe"]:
            return 0
        verify_input(inp, (inp / "manifest.json").read_bytes(), o)
        workflow = load_workflow(Path("/@@NAMESPACE@@-code"), o, launch["env"], launch["code_uid"])
        steps, environment, _ = workflow.plan(o)
        with (work / "logs/isolation.json").open("x") as stream:
            os.fchmod(stream.fileno(), 0o640)
            json.dump(observed, stream, sort_keys=True)
        print("@@DEFAULT_TEAM@@ input and isolation verified", flush=True)
        for argv in steps:
            left = deadline - time.monotonic()
            reject(left > 0, "declared wall time exhausted")
            child = subprocess.Popen(argv, cwd=work, env=environment, stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                code = child.wait(timeout=left)
                if code:
                    raise subprocess.CalledProcessError(code, argv)
            except BaseException:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGTERM)
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait()
                    except ProcessLookupError:
                        pass
                raise
        return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as problem:
        print(str(problem), file=sys.stderr, flush=True)
        sys.exit(97)
