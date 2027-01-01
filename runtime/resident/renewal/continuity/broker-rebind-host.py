"""Host-side broker rotation for the exact commissioned broker user units."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

GEN = "@@GENERATION@@"
ROLES = {
    "mac": (int("@@MAC_OPERATOR_UID@@"), "@@NAMESPACE@@-prod-mac-broker-v2", "@@GUEST_HOME@@/@@GUEST_BROKER_DOTDIR@@",
            "broker-code/broker.py", "state/profile.json", "state/ep-bridge/request.sock", "5%", "96M",
            "50ms", "100663296", "state/spent.json",
            "@@PIN_MAC_BROKER_LEASE@@"),
    "nodeb": (int("@@REMOTE_OPERATOR_UID@@"), "@@NAMESPACE@@-prod-nodeb-broker-v1", "@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/@@GENERATION@@/nodeb",
             "code/broker.py", "profile.json", "ep-bridge/request.sock", "10%", "64M",
             "100ms", "67108864", "runs/@@REMOTE_PRIOR_RUN@@/result.json",
             "@@PIN_NODEB_BROKER_LEASE@@"),
}
CLOSED = b"@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n"
NODEB_CLOSED = CLOSED + (b"@@NAMESPACE_UPPER@@RunId = UNDEFINED\n@@NAMESPACE_UPPER@@JobGlobalId = UNDEFINED\n"
                        b"@@NAMESPACE_UPPER@@Cluster = -1\n")


def need(ok):
    if not ok:
        raise ValueError("fixed broker rebind refused")


def command(*args):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=True).stdout


def peer_socket(path, uid, pid):
    info = path.lstat()
    need(stat.S_ISSOCK(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o666)
    records = Path("/proc/net/unix").read_text().splitlines()[1:]
    inodes = set()
    for line in records:
        parts = line.split(None, 7)
        if (len(parts) == 8 and parts[7] == str(path) and parts[4] == "0005"
                and int(parts[3], 16) & 0x00010000):
            inodes.add("socket:[" + parts[6] + "]")
    for fd in (Path("/proc") / str(pid) / "fd").iterdir():
        try:
            if os.readlink(fd) in inodes:
                return
        except FileNotFoundError:
            continue
    raise ValueError("broker socket not held by read-back PID")


def main():
    site, batch, raw_end, expected_id = sys.argv[1:]
    bound = int(raw_end)
    need(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})", batch) and re.fullmatch(r"[0-9a-f]{64}", expected_id)
         and time.time() + 120 < bound <= time.time() + 86400)
    uid, label, folder, code, config, listener, cpu, mem, quota, memory, certificate, digest = ROLES[site]
    root = Path(folder)
    need(os.getuid() == os.geteuid() == uid and root.resolve(strict=True) == root)
    flags = root.lstat()
    need(stat.S_ISDIR(flags.st_mode) and flags.st_uid == uid and stat.S_IMODE(flags.st_mode) == 0o700)
    program = CALLBACK
    need(0 < len(program) <= 16384 and hashlib.sha256(program).hexdigest() == digest)
    profile = root / config
    socket = root / listener
    terminal = root / certificate
    terminal_info = terminal.lstat()
    need(stat.S_ISREG(terminal_info.st_mode) and terminal_info.st_uid == uid and terminal_info.st_nlink == 1)
    timeline = hashlib.sha256(terminal.read_bytes()).hexdigest()
    executable = root / code
    source = executable.lstat()
    need(executable.resolve(strict=True) == executable and stat.S_ISREG(source.st_mode)
         and source.st_uid == uid and source.st_nlink == 1 and stat.S_IMODE(source.st_mode) == 0o400)
    argv = ["/usr/bin/python3", "-IBS", str(executable), "serve", str(profile)]
    service = label + ".service"
    systemctl = ("/usr/bin/systemctl", "--user")

    def gates():
        need(not os.path.lexists(root / "STOP") and not os.path.lexists(profile.parent / "STOP"))
        expected = CLOSED if site == "mac" else NODEB_CLOSED
        need((root/"admission/99-gate.conf").read_bytes() == expected)

    def current_profile():
        info = profile.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= 4096)
        value = json.loads(profile.read_bytes())
        need(value["generation"] == GEN and value["ep_id"] == expected_id)
        return value

    def state(active):
        fields = "Id,LoadState,ActiveState,MainPID,ExecStart,Restart,CPUQuotaPerSecUSec,MemoryMax,FragmentPath"
        out = command(*systemctl, "show", service, "-p", fields)
        state_ = dict(line.split("=",1) for line in out.decode().splitlines() if "=" in line)
        need(state_["Id"] == service and state_["Restart"] == "no")
        pid = int(state_["MainPID"])
        if active:
            need(state_["LoadState"] == "loaded" and state_["ActiveState"] == "active" and pid > 0
                 and state_["CPUQuotaPerSecUSec"] == quota and state_["MemoryMax"] == memory
                 and state_["FragmentPath"] == f"/run/user/{uid}/systemd/transient/{service}"
                 and ("argv[]=" + " ".join(argv) + " ;") in state_["ExecStart"])
            actual = (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\x00")[:-1]
            need(actual == [item.encode() for item in argv] and (Path("/proc")/str(pid)).stat().st_uid == uid)
        else:
            need(pid == 0 and state_["ActiveState"] == "inactive")
        return pid

    gates()
    old_profile = current_profile()
    old_pid = state(True)
    peer_socket(socket, uid, old_pid)
    command(*systemctl, "stop", service)
    state(False)
    gates()
    command("/usr/bin/python3","-IBS","-c",program.decode(),str(root),str(bound),batch)
    new_profile = current_profile()
    need(new_profile == {**old_profile, "lease_end": bound}
         and hashlib.sha256(terminal.read_bytes()).hexdigest() == timeline)
    command("/usr/bin/systemd-run", "--user", "--unit=" + label, "--property=Type=exec",
            "--property=Restart=no", "--property=CPUQuota=" + cpu, "--property=MemoryMax=" + mem, *argv)
    end = time.monotonic() + 8
    while time.monotonic() < end:
        try:
            new_pid = state(True)
            need(new_pid != old_pid)
            peer_socket(socket, uid, new_pid)
            gates()
            print(json.dumps({"site":site, "generation":GEN, "batch":batch, "unit":service,
                              "ep_id":expected_id, "lease_end":bound, "old_pid":old_pid, "pid":new_pid,
                              "profile_sha256":hashlib.sha256(profile.read_bytes()).hexdigest(),
                              "terminal_sha256":timeline, "socket":str(socket), "observed_at":int(time.time())}))
            return
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            time.sleep(.2)
    raise ValueError("rebound broker PID/socket not independently verified")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        sys.exit(2)
