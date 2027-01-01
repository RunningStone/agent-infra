#!/usr/bin/env python3
"""Capture the original A2 runtime receipt and wait/exec under the same systemd MainPID.

Only a trusted outer allocator with real native and systemd admission records can use this
adapter. This file neither submits a job nor starts a systemd unit.
"""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

BASE = Path("@@NODEB_HOME@@/@@REMOTE_A2_WORK_REL@@")
ENTRY = BASE / "ops/a2-public-entry-360"
OUTER = Path("@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/a2-runtime")
ENTRY_FILES = {
    "SHA256SUMS": "@@A2_SHA256SUMS_SHA@@",
    "a2-rf7-start.sh": "@@A2_RF7_START_SHA@@",
    "admitted-solve.sh": "@@A2_ADMITTED_SOLVE_SHA@@",
}
RUN = re.compile(r"@@LONG_WORKLOAD@@-([0-9]{8}T[0-9]{6}Z)")
HEX32 = re.compile(r"[0-9a-f]{32}")
GEN = "@@GENERATION@@"
C = 10**9


def require(test, reason):
    if not test:
        raise ValueError(reason)


def read(path, mode=0o400):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == int("@@REMOTE_OPERATOR_UID@@") and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= 65536, "sealed managed input")
        result = stream.read(65537)
    require(len(result) == info.st_size, "bounded input changed")
    return result


def secure_dir(path):
    require(path.resolve(strict=True) == path, "physical managed directory")
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == int("@@REMOTE_OPERATOR_UID@@") and info.st_gid == int("@@REMOTE_OPERATOR_GID@@")
            and stat.S_IMODE(info.st_mode) == 0o700, "managed owner and mode")


def command(*argv):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=5, check=True)
    require(0 < len(result.stdout) <= 32768, "bounded systemd readback")
    return result.stdout.decode().strip()


def unit_duration(unit_path, property_name):
    raw = command("/usr/bin/busctl", "--user", "--", "get-property", "org.freedesktop.systemd1",
                  unit_path, "org.freedesktop.systemd1.Service", property_name)
    match = re.fullmatch(r"t ([0-9]+)", raw)
    require(match is not None, "numeric native systemd duration")
    return int(match[1])


def verify_entry():
    secure_dir(ENTRY)
    for name, expect in ENTRY_FILES.items():
        require(sha256(read(ENTRY / name, 0o600 if name == "SHA256SUMS" else 0o700)).hexdigest() == expect,
                "byte-identical A2 entry bundle")


def ticket_for(run):
    match = RUN.fullmatch(run)
    require(socket.gethostname().split(".", 1)[0] == "nodeb" and
            os.getuid() == os.geteuid() == int("@@REMOTE_OPERATOR_UID@@") and os.getgid() == int("@@REMOTE_OPERATOR_GID@@") and match is not None, "original runtime host")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from coexist import UNIT_SECONDS, opening
    where = OUTER / run
    secure_dir(OUTER)
    secure_dir(where)
    data = json.loads(read(where / "admission.json"))
    require(data["generation"] == GEN and data["run_id"] == run and opening(run, data["open_at"])
            and data["business_key"] == "@@LONG_BUSINESS_KEY@@" and data["allocation_key"] == "@@LONG_ALLOCATION_KEY@@"
            and data["window_hard_seconds"] == UNIT_SECONDS and data["reserve_until"] >= data["return_by"]
            and type(data["ticket_id"]) is str and data["ticket_id"], "real original accepted allocation binding")
    p = Path(__file__).with_name("a2-reservation.py")
    spec = importlib.util.spec_from_file_location("@@NAMESPACE@@_a2_reservation", p)
    limits = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(limits)
    window = limits.bound_window(data["open_at"], int(time.time()), data["return_by"], tuple(data["locator_deadlines"]))
    return where, data, window


def proc_ticks(pid):
    rest = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    return int(rest[19])


def capture(run):
    where, grant, bounds = ticket_for(run)
    verify_entry()
    native = json.loads(read(where / "native-running.json"))
    job = native["global_job_id"]
    require(native["run_id"] == run and native["site"] == "nodeb" and native["starts"] == 1
            and native["state"] == "Running" and re.fullmatch(r"submit@submit#[0-9]+\.0#[0-9]+", job),
            "existing native real claim required")
    launch = json.loads(read(where / "unit-launch.json"))
    unit = run + ".service"
    require(launch["unit"] == unit and launch["global_job_id"] == job
            and type(launch["job_id"]) is int and launch["job_id"] > 0, "real systemd launch transaction")
    keys = "Id,ActiveState,UnitFileState,MainPID,InvocationID,ControlGroup,KillMode,SendSIGKILL,Restart"
    response = command("/usr/bin/systemctl","--user","show",unit,"-p",keys)
    current = dict(line.split("=", 1) for line in response.splitlines() if "=" in line)
    pid, inv, cg = int(current["MainPID"]), current["InvocationID"], current["ControlGroup"]
    require(current["Id"] == unit and current["ActiveState"] == "active" and current["UnitFileState"] == "transient"
            and pid > 1 and HEX32.fullmatch(inv) and inv != "0"*32 and current["Restart"] == "no"
            and current["KillMode"] == "control-group" and current["SendSIGKILL"] == "yes", "exact live systemd owner")
    require(inv == launch["invocation_id"] and pid == launch["main_pid"]
            and cg.startswith("/user.slice/user-@@REMOTE_OPERATOR_UID@@.slice/@@NODEB_USER_SERVICE@@/")
            and cg.endswith("/"+unit) and ".." not in Path(cg).parts, "one actual invocation")
    require((Path("/proc")/str(pid)/"cgroup").read_text().splitlines() == ["0::"+cg], "main process cgroup")
    group = Path("/sys/fs/cgroup" + cg)
    stat_group = group.stat()
    quota, period = map(int, (group/"cpu.max").read_text().split())
    memory, swap = (int((group/name).read_text()) for name in ("memory.max","memory.swap.max"))
    require(quota == period * 4 and memory == 16*1024**3 and swap == 0, "exact kernel contract")
    object_ref = command("/usr/bin/busctl", "--user", "--", "call", "org.freedesktop.systemd1",
                         "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "GetUnit", "s", unit)
    match = re.fullmatch(r'o "(/org/freedesktop/systemd1/unit/[a-zA-Z0-9_]+)"', object_ref)
    require(match is not None, "systemd unit's exact D-Bus object")
    runtime, stop_delay = (unit_duration(match[1], key) for key in ("RuntimeMaxUSec","TimeoutStopUSec"))
    started = launch["process_started_at"]
    require(type(started) is int and grant["open_at"] <= started < grant["open_at"] + 900,
            "process begins in the selected A2 start window")
    earliest_timer = (bounds["term"] - started) * 1_000_000
    latest_timer = (bounds["hard"] - started) * 1_000_000 - stop_delay
    require(0 < earliest_timer <= runtime <= min(latest_timer, 22_500_000_000)
            and stop_delay == 15_000_000, "absolute A2 stop ladder preserved")
    sample_utc = time.clock_gettime_ns(time.CLOCK_REALTIME)
    sample_mono = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    ticks = proc_ticks(pid)
    require(ticks == launch["main_start_ticks"] and sample_utc < (grant["open_at"] + 900)*C,
            "same process in original start window")
    report = {"schema":"nodeb-pure-compute-runtime-check/v1", "run_id":run, "ticket_id":grant["ticket_id"],
              "segment_id":"a2","unit":unit,"job_id":launch["job_id"],"invocation_id":inv,"main_pid":pid,
              "main_start_ticks":ticks,"control_group":cg,"cgroup_dev":stat_group.st_dev,"cgroup_inode":stat_group.st_ino,
              "boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
              "sample_utc_ns":sample_utc,"sample_monotonic_ns":sample_mono,"utc_minus_mono_ns":sample_utc-sample_mono,
              "last_start_utc_ns":(grant["open_at"]+900)*C,"term_utc_ns":bounds["term"]*C,
              "kill_utc_ns":bounds["kill"]*C,"hard_utc_ns":bounds["hard"]*C,
              "cpu_max_quota_usec":quota,"cpu_max_period_usec":period,
              "cpu_stat_start":{k:int(v) for k,v in (line.split() for line in (group/"cpu.stat").read_text().splitlines())
                                if k in {"usage_usec", "user_usec", "system_usec"}},
              "cpuset_cpus_effective":(group/"cpuset.cpus.effective").read_text().strip(),
              "memory_max_bytes":memory,"memory_swap_max_bytes":swap,"runtime_max_usec":runtime,
              "timeout_stop_usec":stop_delay,"kill_mode":"control-group","send_sigkill":True,
              "runtime_check_source_sha256":sha256(Path(__file__).read_bytes()).hexdigest(),
              "entry_sha256":ENTRY_FILES["a2-rf7-start.sh"],"limits_verified":True,
              "global_job_id":job}
    target = where / "runtime-check.json"
    pending = where / (".runtime-check-" + str(os.getpid()))
    fd = os.open(pending, os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL, 0o400)
    content = (json.dumps(report, sort_keys=True)+"\n").encode()
    with os.fdopen(fd,"wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(pending,target,follow_symlinks=False)
    pending.unlink()
    directory = os.open(where,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    print(json.dumps({"receipt":str(target),"sha256":sha256(content).hexdigest(),"global_job_id":job}))


def enter(run):
    where, grant, _ = ticket_for(run)
    secure_dir(BASE/"stages"/run)
    entry = ENTRY / "a2-rf7-start.sh"
    verify_entry()
    release = where / "runtime-check.json"
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from landlock_scope import restrict_current_process
    from owner_boundary import protected_environment, verify_before_exec

    while time.time() < grant["open_at"] + 900:
        try:
            raw = read(release)
        except FileNotFoundError:
            time.sleep(.25)
            continue
        row = json.loads(raw)
        require(row["run_id"] == run and row["invocation_id"] == os.environ.get("INVOCATION_ID")
                and row["main_pid"] == os.getpid() and row["main_start_ticks"] == proc_ticks(os.getpid()),
                "same systemd MainPID before exec")
        namespace_proof = json.loads(read(where / "outer-namespaces.json"))
        require(namespace_proof["run_id"] == run, "same-run owner namespace receipt required")
        verify_before_exec(run, namespace_proof)
        # Script output belongs to the bounded image, not the shared host journal.
        output = os.open(BASE/"stages"/run/"launch-output.log", os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        os.dup2(output, 1)
        os.dup2(output, 2)
        os.closerange(3, os.sysconf("SC_OPEN_MAX"))
        restrict_current_process()
        env = protected_environment(release, sha256(raw).hexdigest(), row["invocation_id"])
        os.execve("/bin/bash", ["/bin/bash",str(entry),run], env)
    raise ValueError("A2 start window closed before real receipt")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("capture","enter"))
    parser.add_argument("run")
    args=parser.parse_args()
    globals()[args.action](args.run)
