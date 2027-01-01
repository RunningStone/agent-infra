#!/usr/bin/python3 -IBS
"""NODEB role-local calls from the protected resident supervisor, without a resident listener."""
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from coexist import (CLOSED_LONG, DISK_KIB, GEN, GLOBAL, KILL_SECONDS, LONG, RETURN_SECONDS, RUN, SHA, Ticket, UNIT_SECONDS,
                     execution_window, matches, need, opened_long_gate)
from joint import decode, directory, encoded, pinned, put, syncdir
from owner_boundary import CONTROL, ROOT
from custody import QUANTITIES, make_custody, stream_archive
import physical
import root_budget as budget

OUTER = CONTROL/"a2-runtime"
EXPORT = CONTROL/"a2-ep-export"
EP_GATE = CONTROL/"a2-ep-admission"/"99-gate.conf"
UNIT = "/usr/bin/systemctl"
DOCKER = Path("@@NODEB_HOME@@/@@REMOTE_ROOTLESS_DOCKER_REL@@")
SOCKET = Path("/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock")


def command(args, timeout=6):
    done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=True,
                          env={"PATH":"/usr/bin:/bin", "HOME":"@@NODEB_HOME@@", "LANG":"C",
                               "XDG_RUNTIME_DIR":"/run/user/@@REMOTE_OPERATOR_UID@@",
                               "DBUS_SESSION_BUS_ADDRESS":"unix:path=/run/user/@@REMOTE_OPERATOR_UID@@/bus"})
    need(len(done.stdout) <= 32768, "bounded NODEB operator output")
    return done.stdout


def boundary_pin():
    import ctypes
    lib = ctypes.CDLL(None, use_errno=True)
    lib.syscall.restype = ctypes.c_long
    abi = lib.syscall(444, None, 0, 1)
    need(abi >= 6 and Path("/proc/sys/kernel/unprivileged_userns_clone").read_text().strip()=="1",
         "NODEB actual Landlock and unprivileged namespaces missing")
    return {"abi":abi, "owner_boundary_sha256":sha256((HERE/"owner_boundary.py").read_bytes()).hexdigest(),
            "kernel":os.uname().release}


def exact_site(scope, expected=None):
    need(socket.gethostname().split(".", 1)[0] == "nodeb" and os.getuid() == os.geteuid() == int("@@REMOTE_OPERATOR_UID@@")
         and os.getgid() == os.getegid() == int("@@REMOTE_OPERATOR_GID@@"), "NODEB operator identity")
    need(set(scope) == {"run", "contract_sha256", "priority"} and RUN.fullmatch(scope["run"])
         and SHA.fullmatch(scope["contract_sha256"]) and type(scope["priority"]) is int, "protected A2 scope")
    where = directory(OUTER/scope["run"])
    native = decode(pinned(where/"approved.json"))
    need(sha256(pinned(where/"approved.json")).hexdigest() == scope["contract_sha256"]
         and native["run"] == scope["run"] and native["priority"] == scope["priority"]
         and (expected is None or expected == native), "matching managed approval")
    ep = decode(pinned(HERE/"site-binding.json"))
    need(ep["generation"] == GEN and ep["scope"] == scope and SHA.fullmatch(ep["nodeb_ep"])
         and ep["native_site"] == "@@POOL_NODEB_EP@@:19620"
         and ep["route_roles"] == ["C", "S", "E"] and ep["release_seal"] == native["release_seal"],
         "sealed EP, gateway, and release binding")
    froz = pinned(where/"staging.json")
    alloc = pinned(where/"reservation-offer.json")
    need(sha256(froz).hexdigest() == native["staging_sha256"]
         and sha256(alloc).hexdigest() == native["reservation_sha256"], "protected staging or reservation drift")
    frozen, offer = decode(froz), decode(alloc)
    binding = {"run_id": scope["run"], "approval": native["approval"], "generation": GEN}
    need(matches(frozen, binding) and matches(offer, binding) and offer["site"] == "nodeb"
         and offer["cpu"] == 4 and offer["memory_bytes"] == 17179869184
         and offer["swap_bytes"] == 0 and offer["root_soft_bytes"] == 16106127360
         and offer["root_write_budget_bytes"] == 17179869184
         and offer["reserve_until"] >= native["opens"]+RETURN_SECONDS, "real approved A2 resource offer")
    return native, ep, where


def docker(ep, *args):
    sock = SOCKET.stat()
    config = directory(CONTROL/"nodeb/empty-docker-config")
    need(stat.S_ISSOCK(sock.st_mode) and sock.st_uid == int("@@REMOTE_OPERATOR_UID@@") and not any(config.iterdir()),
         "original rootless engine and empty client config")
    return command([str(DOCKER), "--config", str(config), "--host", "unix://"+str(SOCKET), *args])


def inspect_ep(binding):
    fmt = '{{.Id}}|{{.State.Running}}|{{.Config.Hostname}}|{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}|{{json .Mounts}}'
    raw = docker(binding, "container", "inspect", "--format", fmt, binding["nodeb_ep"]).decode().strip()
    cid, status, host, ip, mounts_raw = raw.split("|", 4)
    need((cid, status, host, ip) == (binding["nodeb_ep"], "true", "@@REMOTE_MACHINE@@", "@@POOL_NODEB_EP@@"),
         "exact A2 role")
    mounts = {mount["Destination"]: mount for mount in decode(mounts_raw)}
    for target, source in (("/run/@@NAMESPACE@@/a2-results", EXPORT), ("/run/@@NAMESPACE@@/a2-admission", EP_GATE.parent)):
        need(mounts[target]["Source"] == str(source) and mounts[target]["RW"] is False,
             "role A2 mount must remain read-only")


def export_directory(path):
    mode = {EXPORT: 0o755, EP_GATE.parent: 0o711}[path]
    st = path.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode) and st.st_uid==int("@@REMOTE_OPERATOR_UID@@")
         and stat.S_IMODE(st.st_mode)==mode, "exact dedicated A2 directory mode")


def change_gate(ep, raw):
    inspect_ep(ep)
    export_directory(EP_GATE.parent)
    pinned(EP_GATE, 4096, 0o444)
    draft = EP_GATE.with_name(".99-gate-" + str(os.getpid()))
    with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444), "wb") as stream:
        os.fchmod(stream.fileno(),0o444)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(draft, EP_GATE)
    syncdir(EP_GATE.parent)
    answer = decode(docker(ep, "container", "exec", "--user", "64:64", ep["nodeb_ep"],
                           "/usr/bin/python3", "-IBS", "/opt/@@NAMESPACE@@/ep-native.py", "reload-a2"))
    want = dict(line.split(" = ", 1) for line in raw.decode().splitlines())
    need(answer["a2_gate"] == want and answer["a2_slot"]["Name"] == LONG, "local Startd A2 gate readback")
    return answer


NATIVE_VIEW = """import json, os, subprocess
files = {}
for folder, _, names in os.walk("/state"):
    for name in names:
        path = os.path.join(folder, name)
        try:
            files[os.path.relpath(path, "/state")] = os.lstat(path).st_blocks * 512
        except FileNotFoundError:
            pass
env = {"PATH": "/usr/bin:/bin", "CONDOR_CONFIG": "/etc/@@NAMESPACE@@/ep.conf"}
value = lambda key: subprocess.run(["/usr/bin/condor_config_val", key], env=env, stdout=subprocess.PIPE, check=True).stdout.decode().strip()
def turns(key):
    # HTCondor keeps one rotated file when MAX_NUM_*_LOG is unset; ep.conf's MAX_DEFAULT_LOG_ROTATIONS is not a real setting.
    row = subprocess.run(["/usr/bin/condor_config_val", key], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return int(row.stdout) if row.returncode == 0 else 1
sizes = {int(value("MAX_" + key + "_LOG")) for key in ("MASTER", "STARTD", "STARTER", "SHARED_PORT", "PROCD")}
kept = {turns("MAX_NUM_" + key + "_LOG") for key in ("MASTER", "STARTD", "STARTER", "SHARED_PORT")}
kinds = [line.split()[2] for line in open("/proc/mounts") if line.split()[1] == "/var/lib/condor/a2-control"]
assert len(kinds) == 1
print(json.dumps({"files": files, "log_bytes": max(sizes), "rotations": max(kept), "scratch": kinds[0]}))
"""


def native_view(ep):
    """Allocated blocks of every EP file and its effective log limits, read by the EP's own UID."""
    raw = docker(ep, "container", "exec", "--user", "64:64", ep["nodeb_ep"], "/usr/bin/python3", "-IBS", "-c", NATIVE_VIEW)
    return {**decode(raw), "at": int(time.time())}


def baselines(where, ep):
    """Readings before submission. A failed reading is recorded and charged with its whole margin; it blocks nothing."""
    if not (where/"native-before.json").exists():
        try:
            view = native_view(ep)
            row = {**view, "bound_bytes": budget.native_bound(view)}
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
            row = {"files": {}, "why": str(problem)[:200], "bound_bytes": budget.NATIVE_CHARGE, "at": int(time.time())}
        put(where/"native-before.json", row)
    if not (where/"host-logs-before.json").exists():
        try:
            row = budget.log_blocks()
        except (OSError, ValueError, subprocess.SubprocessError) as problem:
            row = {"why": str(problem)[:200]}
        put(where/"host-logs-before.json", {**row, "at": int(time.time())})


def retire_export(run):
    """Move a settled earlier attempt's two export files into its own record, so that a retry starts clean."""
    names = [name for name in ("grant.json", "terminal.json") if os.path.lexists(EXPORT/name)]
    if not names:
        return
    old = decode(pinned(EXPORT/"grant.json", 16384, 0o444))["run"]
    if old == run and names == ["grant.json"]:
        return                                  # this Run was armed before; exported() compares the bytes
    kept = directory(OUTER/old)/"export-terminal.json"
    need(old != run and ("terminal.json" in names) != os.path.lexists(kept), "existing terminal must not be overwritten")
    final = decode(pinned(kept if kept.exists() else EXPORT/"terminal.json", 16384, 0o444))
    need(final["run_id"] == old and RUN.fullmatch(old) and budget.unit_view(old+".service")["ActiveState"] != "active",
         "earlier attempt is not settled")
    for name in reversed(names):                # the terminal goes first: a grant left alone still names its Run
        target = OUTER/old/("export-"+name)
        need(not os.path.lexists(target), "earlier attempt already recorded")
        os.rename(EXPORT/name, target)
    syncdir(EXPORT)


def native_growth(where, ep):
    """All growth of the shared EP files since the baseline, charged to this Run although short jobs write there too."""
    before = decode(pinned(where/"native-before.json", 65536))
    if "log_bytes" not in before:
        return {"growth_bytes": None, "why": before["why"], "bound_bytes": before["bound_bytes"]}
    if not (where/"native-after.json").exists():
        try:
            put(where/"native-after.json", native_view(ep))
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
            return {"growth_bytes": None, "why": type(problem).__name__, "bound_bytes": before["bound_bytes"]}
    after = decode(pinned(where/"native-after.json", 65536))
    grown = {name: size-before["files"].get(name, 0) for name, size in after["files"].items()}
    return {"growth_bytes": sum(grown.values()), "slot2_log_bytes": sum(size for name, size in after["files"].items()
            if name.startswith("log/StarterLog.slot2")), "scratch": after["scratch"], "bound_bytes": before["bound_bytes"]}


def exported(name, value):
    data = encoded(value)
    path = EXPORT/name
    if path.exists():
        need(pinned(path, 16384, 0o444) == data, "protected native export already differs")
        return
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444), "wb") as stream:
        os.fchmod(stream.fileno(),0o444)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    syncdir(EXPORT)


def owner(where, ticket):
    launch = decode(pinned(where/"unit-launch.json"))
    receipt = decode(pinned(where/"runtime-check.json"))
    unit = ticket.run+".service"
    need(launch["unit"] == receipt["unit"] == unit and launch["global_job_id"] == receipt["global_job_id"] == ticket.job
         and launch["invocation_id"] == receipt["invocation_id"] and launch["main_pid"] == receipt["main_pid"]
         and launch["main_start_ticks"] == receipt["main_start_ticks"]
         and receipt["memory_max_bytes"] == 17179869184 and receipt["memory_swap_max_bytes"] == 0
         and receipt["cpu_max_quota_usec"] == 4*receipt["cpu_max_period_usec"], "unique owner receipt")
    keys = "Id,ActiveState,SubState,MainPID,ExecMainPID,InvocationID,Result,ExecMainCode,ExecMainStatus,ControlGroup,ExecMainExitTimestampMonotonic"
    raw = command([UNIT, "--user", "show", "-p", keys, "--", unit]).decode("ascii")
    view = dict(line.split("=", 1) for line in raw.splitlines())
    need(view["Id"] == unit and view["InvocationID"] == launch["invocation_id"]
         and view["ExecMainPID"] == str(launch["main_pid"]), "systemd invocation changed")
    writer = ROOT/"stages"/ticket.run/"case"
    basis = {"generation": GEN, "run_id": ticket.run, "global_job_id": ticket.job, "starts": 1,
             "independent_owner": True, "main_pid": launch["main_pid"],
             "main_start_ticks": launch["main_start_ticks"], "invocation_id": launch["invocation_id"],
             "writer": str(writer), "hard_until": ticket.opens+UNIT_SECONDS, "return_by": min(ticket.opens+RETURN_SECONDS,ticket.locator_until)}
    if view["MainPID"] == str(launch["main_pid"]):
        pid = launch["main_pid"]
        ticks = int(Path("/proc",str(pid),"stat").read_text().rsplit(")",1)[1].split()[19])
        need(ticks == launch["main_start_ticks"] and view["SubState"] == "running"
             and view["ControlGroup"] == receipt["control_group"], "original writer PID changed")
        group = Path("/sys/fs/cgroup"+receipt["control_group"])
        need((group/"memory.swap.max").read_text().strip() == "0", "swap limit drift")
        args = Path("/proc",str(pid),"cmdline").read_bytes().split(b"\0")[:-1]
        script = str(ROOT / "ops/a2-public-entry-360/a2-rf7-start.sh").encode()
        stage = "running" if args == [b"/bin/bash", script, ticket.run.encode()] else "starting"
        return {"phase": stage, "owner": basis, "observed_at": int(time.time())}
    need(view["MainPID"] == "0" and view["SubState"] != "running"
         and view["ControlGroup"] in ("", receipt["control_group"]), "terminal process still owns cgroup")
    group = Path("/sys/fs/cgroup"+receipt["control_group"])
    if budget.populated(group):
        return {"phase": "draining", "owner": basis, "observed_at": int(time.time())}
    exit_us = int(view["ExecMainExitTimestampMonotonic"])
    exit_ns = exit_us * 1000 + receipt["utc_minus_mono_ns"]
    need(exit_us > 0 and receipt["sample_utc_ns"] <= exit_ns <= (ticket.opens+UNIT_SECONDS)*10**9,
         "original A2 invocation missed the real stop boundary")
    return {"phase": "terminal", "owner": basis, "native_exit": int(view["ExecMainStatus"]),
            "unit_result": view["Result"],
            "finished_cleanly": view["Result"] == "success" and view["ExecMainCode"] == "1"
                                and view["ExecMainStatus"] == "0",
            "exited_at": exit_ns // 10**9, "observed_at": int(time.time())}


@contextmanager
def sealing(where):
    """One sealer at a time across the monitor and an operator fetch."""
    fd = os.open(where/"seal.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def abandoned(where, run, job):
    """Declare a launch that can no longer start, so the native job leaves its slot.

    Requires no runtime receipt, no case tree and no live unit: a Run that really started is always
    sealed with its own stop evidence, even if it never made case/. Taking the exclusive unit-intent name first fences a late
    launcher, which must create that same file before it can call systemd.
    """
    record = where/"launch-failed.json"
    if record.exists():
        return decode(pinned(record))
    claim = decode(pinned(where/"native-running.json"))
    need(claim["global_job_id"] == job and claim["run_id"] == run, "launch evidence for another native job")
    if os.path.lexists(where/"runtime-check.json") or os.path.lexists(ROOT/"stages"/run/"case") \
            or time.time() < claim["started_at"]+60:
        return None
    unit = run+".service"
    view = budget.unit_view(unit)
    if view["MainPID"] != "0" or view["ActiveState"] in ("activating", "reloading", "deactivating") \
            or budget.populated(budget.group_of(unit, view)):
        return None
    intent = where/"unit-intent.json"
    if not os.path.lexists(intent):
        put(intent, {"run_id": run, "global_job_id": job, "unit": unit, "possible_start": False,
                     "at": int(time.time())})
    sent = decode(pinned(intent))["possible_start"]
    need(sent or view["LoadState"] == "not-found", "unit without a recorded launch intent")
    if sent and view["LoadState"] == "not-found" and time.time() < claim["started_at"]+120:
        return None
    if os.path.lexists(where/"runtime-check.json") or os.path.lexists(ROOT/"stages"/run/"case"):
        return None
    invocation = view.get("InvocationID", "")
    put(record, {"schema": "@@NAMESPACE@@.a2-launch-failed/1", "run_id": run, "global_job_id": job,
                 "invocation_id": invocation if re.fullmatch("[a-f0-9]{32}", invocation) else "0"*32,
                 "unit": view, "launch_sent": sent, "case_present": False,
                 "runtime_check_present": False,
                 "at": int(time.time())})
    return decode(pinned(record))


def failed_terminal(where, ticket, failure):
    digest = sha256(encoded(failure)).hexdigest()
    terminal = {"schema": "@@NAMESPACE@@.a2-native-result/1", "run_id": ticket.run, "global_job_id": ticket.job,
                "slot": LONG, "starts": 1, "contract_sha256": ticket.binding_hash,
                "invocation_id": failure["invocation_id"], "status": "launch-failed",
                "result_sha256": digest, "result_bytes": 0}
    exported("terminal.json", terminal)
    return {"terminal": terminal, "manifest_sha256": digest,
            "original_result": str(ROOT/"stages"/ticket.run), "custody_sha256": digest,
            "business_acceptance": "not-assessed", "unverified": sorted(QUANTITIES)}


def monitor_fallback(where, ticket):
    """When the monitor heartbeat is stale, this caller measures, enforces, and restarts it."""
    try:
        seen = decode(pinned(where/"root-watch.json", 32768))
    except FileNotFoundError:
        seen = None
    if seen is not None and time.time()-seen["at"] <= 20:
        return seen
    row = budget.occupancy(ticket.run)
    launch = decode(pinned(where/"unit-launch.json"))
    choice = budget.decide(row, False, True, None, int(time.time()), ticket.opens+KILL_SECONDS)
    if choice is not None:
        budget.signal_unit(launch["unit"], launch["invocation_id"], choice[0])
    subprocess.run([UNIT, "--user", "restart", "--no-block", "--", ticket.run+"-rootwatch.service"],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=5, env=budget.ENV)
    return {"phase": "monitor-stale", "root": row, "host": budget.host_view(), "at": int(time.time())}


def result(where, ticket, observation):
    # The original @@RESULT_POLICY_NAME@@ verifier publishes this out of the work writer; never use bytes selected by the payload.
    raw = pinned(where/"result-custody.json", 32768)
    acceptance = decode(raw)
    business = decode(pinned(where/"business-acceptance.json", 32768))
    need(business["manifest_sha256"] == acceptance["manifest_sha256"], "business record for another manifest")
    witness = observation["owner"]
    need(matches(acceptance, {"run_id": ticket.run, "global_job_id": ticket.job,
                              "invocation_id": witness["invocation_id"], "source_writer": witness["writer"]})
         and type(acceptance["complete"]) is bool
         and (observation["finished_cleanly"] or not acceptance["complete"])
         and SHA.fullmatch(acceptance["manifest_sha256"]) and type(acceptance["result_bytes"]) is int
         and 0 <= acceptance["result_bytes"] <= 17179869184, "original out-of-band result acceptance not present")
    terminal = {"schema": "@@NAMESPACE@@.a2-native-result/1", "run_id": ticket.run, "global_job_id": ticket.job,
                "slot": LONG, "starts": 1, "contract_sha256": ticket.binding_hash,
                "invocation_id": witness["invocation_id"],
                "status": "complete" if acceptance["complete"] else "preserved-partial",
                "result_sha256": acceptance["manifest_sha256"], "result_bytes": acceptance["result_bytes"]}
    exported("terminal.json", terminal)
    return {"terminal": terminal, "manifest_sha256": acceptance["manifest_sha256"],
            "original_result": acceptance["source_writer"], "custody_sha256": sha256(raw).hexdigest(),
            "business_acceptance": business["state"], "unverified": [row["item"] for row in business["unverified"]]}


def dispatch(action, request):
    a, ep, where = exact_site(request["scope"], request.get("approval"))
    scope = request["scope"]
    if action == "prepare":
        inspect_ep(ep)
        baselines(where, ep)
        return {"nodeb_ep": ep["nodeb_ep"], "contract_sha256": scope["contract_sha256"],
                "staging_sha256": a["staging_sha256"], "reservation_sha256": a["reservation_sha256"],
                **boundary_pin()}
    t = Ticket(a["run"], scope["contract_sha256"], request["global_job_id"], a["priority"],
               a["opens"], a["locator_until"], a["window_until"])
    if action == "gate-close":
        change_gate(ep, CLOSED_LONG.encode())
        return {"closed": True, "global_job_id": t.job}
    if action == "confirm":
        return physical.confirm(where, t)
    if action == "usage":
        report = {}
        for name in ("usage.json", "root-watch.json", "root-stop-term.json", "root-stop-kill.json"):
            if (where/name).exists():
                report[name] = decode(pinned(where/name, 32768))
        if (where/"native-before.json").exists():
            report["native"] = native_growth(where, ep)
            report["host_logs"] = {**budget.host_logs(t.run), "at": int(time.time())}
        return report
    if action == "arm":
        export_directory(EXPORT)
        need(pinned(EP_GATE, 4096, 0o444) == CLOSED_LONG.encode(), "prior A2 gate not cold")
        actual = decode(pinned(where/"reservation-confirmed.json"))
        need(matches(actual, {"run_id":t.run, "global_job_id":t.job,
                              "scope_sha256":t.binding_hash, "return_by":t.opens+RETURN_SECONDS})
             and 0 <= time.time()-(where/"reservation-confirmed.json").stat().st_mtime <= 960,
             "physical reservation not bound to exact native Held id")
        retire_export(t.run)
        exported("grant.json", asdict(t))
        response = change_gate(ep, opened_long_gate(t, int(time.time())).encode())
        return {"armed": True, "global_job_id": t.job, "slot": response["a2_slot"]["Name"], **boundary_pin()}
    if action == "start":
        need(matches(request["claim"], {"state":"Running", "starts":1, "global_job_id":t.job,
                                       "run_id":t.run, "site":"nodeb", "slot":LONG}),
             "protected original native Running required")
        execution_window(t, request["claim"]["started_at"], int(time.time()))
        if os.path.lexists(where/"unit-intent.json"):
            return owner(where,t)
        actual_reservation = decode(pinned(where/"reservation-confirmed.json"))
        need(matches(actual_reservation, {"run_id": t.run, "global_job_id": t.job,
                                          "scope_sha256": t.binding_hash}),
             "physical reservation must be attached to the exact original native id")
        put(where/"native-running.json", request["claim"])
        put(where/"site-reservation.json", actual_reservation)
        command(["/usr/bin/python3", "-IBS", str(HERE/"a2-native-owner.py"), t.run,
                 "--after-native-attestation"], timeout=24)
        return owner(where,t)
    failure = abandoned(where, t.run, t.job)
    if failure is not None:
        need(action in ("seal", "observe", "result"), "a failed launch has no result archive")
        with sealing(where):
            custody = failed_terminal(where, t, failure)
        return custody if action != "observe" else {"phase": "launch-failed", "custody": custody,
                                                    "observed_at": int(time.time())}
    if action == "observe" and not (where/"runtime-check.json").exists():
        return {"phase": "starting", "observed_at": int(time.time())}
    observation = owner(where,t)
    if action == "seal":
        need(observation["phase"] == "terminal", "cannot seal an active writer")
        with sealing(where):
            return make_custody(where, t, observation, decode(pinned(where/"approved.json")))
    if action == "archive":
        need(observation["phase"] == "terminal", "cannot transfer an active writer")
        with sealing(where):
            receipt = result(where, t, observation)
        stream_archive(where, receipt, sys.stdout.buffer)
        return None
    if action == "observe":
        if observation["phase"] != "terminal":
            watch = monitor_fallback(where, t)
            host = {**watch["host"], "level": budget.memory_level(watch["host"])}
            return {**observation, "root": {**watch["root"], "at": watch["at"]}, "host": host}
        try:
            with sealing(where):
                custody = result(where,t,observation)
        except FileNotFoundError:
            return {**observation, "phase": "finished-awaiting-custody"}
        return {**observation, "custody": custody}
    if action == "result":
        need(observation["phase"] == "terminal", "A2 result unit has not settled")
        with sealing(where):
            return result(where,t,observation)
    raise ValueError("fixed NODEB action")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        data = sys.stdin.buffer.read(16385)
        need(len(sys.argv) == 2 and 0 < len(data) <= 16384, "bounded site invocation")
        response = dispatch(sys.argv[1], decode(data))
        if response is not None:
            sys.stdout.buffer.write(encoded(response))
    except (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError):
        sys.exit("NODEB protected A2 site operation declined")
