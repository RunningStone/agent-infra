"""Bounded, host-local operations for the exact two existing @@NAMESPACE_UPPER@@ transport roles."""
import errno
import socket
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import stat
import subprocess
import sys
import time

GEN = "@@GENERATION@@"
HOST = {"mac": (int("@@MAC_OPERATOR_UID@@"), "@@MAC_HOME@@"), "nodeb": (int("@@REMOTE_OPERATOR_UID@@"), "@@NODEB_HOME@@")}
ROLES = ("gateway", "tls")
SYSTEMCTL = "/usr/bin/systemctl"
LAUNCHCTL = "/bin/launchctl"
NODEB_LIMITS = {
    "gateway": {"TasksMax": "112", "CPUQuotaPerSecUSec": "100ms", "MemoryMax": "100663296"},
    "tls": {"TasksMax": "48", "CPUQuotaPerSecUSec": "100ms", "MemoryMax": "100663296"},
}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def read(path):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
          and stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= 16384, "sealed profile")
    return path.read_bytes()


def write(path, data, mode=0o400):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode), "wb") as fp:
        fp.write(data)
        fp.flush()
        os.fsync(fp.fileno())


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def command(argv, checked=True):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=10)
    check(not checked or result.returncode == 0, "service manager returned failure")
    return result


class Host:
    def __init__(self, site, batch):
        check(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})", batch), "rotation batch")
        self.site = site
        self.batch = batch
        uid, home = HOST[site]
        self.uid = uid
        self.home = Path(home)
        self.root = self.home / "@@RESIDENT_DOTDIR@@" / GEN / "transport"
        self.script = self.root / "relay-data-route.py"
        self.stop = self.root / "STOP"
        self.holding = self.root / ("rotation-" + self.batch)
        check(os.getuid() == os.geteuid() == uid, "physical operator UID")
        check(self.root.resolve(strict=True) == self.root, "physical route root")
        for path in (self.root, self.root.parent, self.root.parent.parent):
            info = path.lstat()
            check(stat.S_ISDIR(info.st_mode) and info.st_uid == uid
                  and stat.S_IMODE(info.st_mode) == 0o700, "route root ownership")
        info = self.script.lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
              and not info.st_mode & 0o022, "transport code ownership")
        self.script_sha256 = hashlib.sha256(self.script.read_bytes()).hexdigest()
        spec = importlib.util.spec_from_file_location("sealed_@@NAMESPACE@@_route", self.script)
        self.route = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.route)

    def args(self, role):
        return ["/usr/bin/python3", "-IBS", str(self.script), role, str(self.root / (role + ".json"))]

    def label(self, role):
        if self.site == "mac":
            return "local.@@ACCOUNT@@.@@NAMESPACE@@.production-mac-" + role
        return "@@NAMESPACE@@-prod-" + role + "-v1.service"

    def transient_argv(self, role):
        tasks_max = NODEB_LIMITS[role]["TasksMax"]
        return ["/usr/bin/systemd-run", "--user", "--unit=" + self.label(role),
                "--property=Type=exec", "--property=Restart=no", "--property=KillSignal=SIGTERM",
                "--property=SendSIGKILL=no", "--property=CPUQuota=10%", "--property=MemoryMax=96M",
                "--property=TasksMax=" + tasks_max, *self.args(role)]

    def state(self, role):
        limits = None
        label = self.label(role)
        expect = self.args(role)
        if self.site == "mac":
            plist = self.home / "Library/LaunchAgents" / (label + ".plist")
            info = plist.lstat()
            check(stat.S_ISREG(info.st_mode) and info.st_uid == self.uid
                  and not info.st_mode & 0o022, "LaunchAgent ownership")
            with plist.open("rb") as fp:
                opts = plistlib.load(fp)
            check(opts.get("Label") == label and opts.get("ProgramArguments") == expect
                  and not opts.get("KeepAlive"), "unexpected LaunchAgent identity")
            service = "gui/@@MAC_OPERATOR_UID@@/" + label
            result = command([LAUNCHCTL, "print", service])
            text = result.stdout.decode()
            pattern = r"\n\s*arguments\s*=\s*\{\s*\n(.*?)\n\s*\}"
            match = re.search(pattern, text, re.S)
            check(match and [line.strip() for line in match[1].splitlines()] == expect
                  and str(plist) in text, "loaded LaunchAgent identity")
            match = re.search(r"(?m)^\s*pid\s*=\s*([0-9]+)\s*$", text)
            pid = int(match[1]) if match else 0
            run = bool(re.search(r"(?m)^\s*state\s*=\s*running\s*$", text))
            code = re.search(r"(?m)^\s*last exit code\s*=\s*(-?[0-9]+)\s*$", text)
            active = "active" if run else "inactive"
            loaded = True
            last_exit = int(code[1]) if code else None
        else:
            props = ["Id", "LoadState", "ActiveState", "MainPID", "ExecStart", "Restart",
                     "FragmentPath", "ExecMainStatus", "ControlGroup", *NODEB_LIMITS[role]]
            result = command([SYSTEMCTL, "--user", "show", label, "-p", ",".join(props)])
            fields = dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)
            check(fields.get("Id") == label and fields.get("Restart") == "no", "unexpected systemd service")
            active = fields["ActiveState"]
            loaded = fields["LoadState"] == "loaded"
            if loaded:
                slot = "argv[]=" + " ".join(expect) + " ;"
                check(slot in fields.get("ExecStart", "") and fields.get("FragmentPath", "").startswith(
                    "/run/user/@@REMOTE_OPERATOR_UID@@/systemd/transient/"), "loaded transient unit identity")
                limits = {key: fields.get(key) for key in NODEB_LIMITS[role]}
                check(limits == NODEB_LIMITS[role], "production transient unit resource limits")
            else:
                check(fields["LoadState"] == "not-found" and active == "inactive", "unsafe absent unit state")
            pid = int(fields["MainPID"])
            last_exit = int(fields.get("ExecMainStatus", "0"))
        if pid:
            proc = command(["/bin/ps", "-ww", "-p", str(pid), "-o", "uid=,command="])
            row = proc.stdout.decode().strip().split(None, 1)
            known = [expect[0]]
            if self.site == "mac":
                known.append("@@MAC_PYTHON_BIN@@")
            check(len(row) == 2 and int(row[0]) == self.uid
                  and any(row[1] == " ".join([exe, *expect[1:]]) for exe in known),
                  "actual transport PID identity")
        check((active == "active" and pid > 0) or (active in {"inactive", "failed"} and pid == 0)
              or active in {"activating", "deactivating"},
              "transport unit in transition")
        result = {"label": label, "state": active, "loaded": loaded, "pid": pid, "last_exit": last_exit}
        if limits is not None:
            result["resource_limits"] = limits
            if active == "active":
                expected_group = f"/user.slice/user-@@REMOTE_OPERATOR_UID@@.slice/@@NODEB_USER_SERVICE@@/app.slice/{label}"
                check(fields.get("ControlGroup") == expected_group, "unexpected NODEB cgroup")
                group = Path("/sys/fs/cgroup" + expected_group)
                kernel = {name: (group / name).read_text().strip()
                          for name in ("pids.max", "cpu.max", "memory.max")}
                check(kernel == {"pids.max": limits["TasksMax"], "cpu.max": "10000 100000",
                                 "memory.max": limits["MemoryMax"]}, "effective NODEB cgroup resource limits")
                events = dict(line.split() for line in (group / "pids.events").read_text().splitlines())
                result["cgroup"] = {**kernel, "pids.current": int((group / "pids.current").read_text()),
                                    "pids.events.max": int(events["max"])}
        return result

    def old(self):
        snapshots = {}
        for role in ROLES:
            path = self.root / (role + ".json")
            data = read(path)
            fp = self.route.profile(path, role == "gateway")
            if role == "gateway":
                check(fp["script_sha256"] == self.script_sha256, "gateway code pin mismatch")
            snapshots[role] = {"sha256": hashlib.sha256(data).hexdigest(), "deadline": fp["not_after"],
                               "service": self.state(role)}
        check(not os.path.lexists(self.stop), "existing transport STOP")
        current = json.loads(read(self.root / "tls.json"))
        tls_batch = Path(current["key_file"]).parent.parent.name
        check(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})", tls_batch), "active TLS batch name")
        return {"site": self.site, "generation": GEN, "batch": tls_batch,
                "roles": snapshots, "observed_at": int(time.time())}

    def candidate(self, request):
        check(not os.path.lexists(self.holding), "existing rotation staging")
        old = self.old()
        check(all(old["roles"][role]["sha256"] == request["expected"][role] for role in ROLES),
              "active profile changed")
        check(int(time.time()) + 120 < request["not_after"], "insufficient renewed lifetime")
        tls = request["tls"]
        required = {"ca_file", "cert_file", "key_file", "peer_name", "peer_sha256"}
        check(set(tls) == required, "TLS public projection")
        self.holding.mkdir(mode=0o700)
        check(self.holding.resolve(strict=True) == self.holding, "rotation directory")
        for role in ROLES:
            path = self.root / (role + ".json")
            original = read(path)
            check(hashlib.sha256(original).hexdigest() == request["expected"][role], "active profile exchanged")
            write(self.holding / (role + ".original.json"), original)
            new = json.loads(original)
            new["not_after"] = request["not_after"]
            if role == "tls":
                new.update(tls)
            # Loader allows only the fixed folder and filename-relative STOP. Candidate lives in
            # that folder until the stock loader has independently checked ownership and paths.
            temporary = self.root / ("." + self.batch + "-" + role + ".json")
            write(temporary, encode(new))
            self.route.profile(temporary, role == "gateway")
            os.replace(temporary, self.holding / (role + ".new.json"))
        saved = {role: hashlib.sha256(read(self.holding / (role + ".new.json"))).hexdigest() for role in ROLES}
        write(self.holding / "candidate.json", encode({"old": request["expected"], "new": saved, "go": request["go"]}))
        sync_dir(self.holding)
        sync_dir(self.root)
        return saved

    def lock(self, go):
        write(self.stop, encode({"generation": GEN, "batch": self.batch, "go": go}))
        sync_dir(self.root)

    def check_stop(self, go):
        check(json.loads(read(self.stop)) == {"generation": GEN, "batch": self.batch, "go": go},
              "STOP does not belong to this rotation")

    def retire(self, go, cut_until):
        self.check_stop(go)
        def settling_state(role):
            for attempt in range(3):
                try:
                    return self.state(role)
                except (FileNotFoundError, ProcessLookupError):
                    if attempt == 2:
                        raise
                except ValueError as error:
                    if attempt == 2 or str(error) not in ("service manager returned failure",
                                                           "transport unit in transition"):
                        raise
                time.sleep(.15)

        previous = {}
        for role in reversed(ROLES):
            value = settling_state(role)
            pid = value["pid"]
            previous[role] = pid
            if pid:
                current = settling_state(role)
                if current["pid"] == 0:
                    check(current["state"] == "inactive", "transport exit failed after fence")
                    continue
                check(current["pid"] == pid, "PID changed during stop")
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        grace = 90 if self.site == "nodeb" else 12
        end = time.monotonic() + min(grace, max(0, cut_until - time.time() - 5))
        while time.monotonic() < end:
            states = {role: settling_state(role) for role in ROLES}
            if all(not item["pid"] and item["state"] in {"inactive", "failed"} for item in states.values()):
                check(all(item["state"] != "failed" for item in states.values()), "transport exit failed")
                return {"previous_pids": previous, "services": states}
            time.sleep(0.25)
        raise ValueError("graceful TERM pending")

    def commit(self, go):
        self.check_stop(go)
        check(all(not self.state(role)["pid"] for role in ROLES), "old service still running")
        facts = json.loads(read(self.holding / "candidate.json"))
        check(facts["go"] == go, "activation authorization mismatch")
        for role in ROLES:
            live = self.root / (role + ".json")
            original = read(live)
            candidate = read(self.holding / (role + ".new.json"))
            check(hashlib.sha256(original).hexdigest() == facts["old"][role]
                  and hashlib.sha256(candidate).hexdigest() == facts["new"][role], "profile changed after preflight")
        for role in ROLES:
            live = self.root / (role + ".json")
            swap = self.root / (".commit-" + self.batch + "-" + role)
            write(swap, read(self.holding / (role + ".new.json")))
            os.replace(swap, live)
            self.route.profile(live, role == "gateway")
        sync_dir(self.root)
        return facts["new"]

    def release(self, go):
        self.check_stop(go)
        item = json.loads(read(self.holding / "candidate.json"))
        check(item["go"] == go, "release binding")
        for role in ROLES:
            check(hashlib.sha256(read(self.root / (role + ".json"))).hexdigest() == item["new"][role],
                  "active profile not renewed")
        os.replace(self.stop, self.holding / "retired-STOP.json")
        sync_dir(self.root)
        sync_dir(self.holding)

    def wait_nodeb_listener_address(self, cut_until, *, seconds=66, interval=0.5):
        # The service binds without SO_REUSEADDR. After TERM, the kernel may
        # still hold this exact address in TIME_WAIT even with no listener.
        address = (self.route.UNDERLAY["nodeb"], self.route.HOST_PORT)
        end = time.monotonic() + min(seconds, max(0, cut_until - time.time() - 12))
        while time.monotonic() < end:
            check(not os.path.lexists(self.stop), "transport STOP in force")
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.bind(address)
                return
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                listeners = command(["/usr/bin/ss", "-H", "-lnt", "sport = :19641"]).stdout
                check(not listeners.strip(), "unexpected NODEB active listener")
                time.sleep(interval)
        raise ValueError("NODEB fixed listener address not ready before cut deadline")

    def start(self, role, cut_until):
        check(not os.path.lexists(self.stop), "transport STOP in force")
        value = self.state(role)
        check(value["pid"] == 0 and value["state"] != "failed", "transport already active or failed")
        if self.site == "nodeb" and role == "tls":
            self.wait_nodeb_listener_address(cut_until)
            check(not os.path.lexists(self.stop), "transport STOP in force")
            check(int(time.time()) < cut_until, "operator cut window ended")
        if self.site == "mac":
            command([LAUNCHCTL, "kickstart", "gui/@@MAC_OPERATOR_UID@@/" + self.label(role)])
        elif value["loaded"]:
            command([SYSTEMCTL, "--user", "start", self.label(role)])
        else:
            command(self.transient_argv(role))
        end = time.monotonic() + 8
        while time.monotonic() < end:
            try:
                new = self.state(role)
                if new["pid"] > 0:
                    return new
                check(new["state"] != "failed", "transport start failed")
            except ValueError:
                pass
            time.sleep(0.25)
        raise ValueError("transport start unverified")


def main():
    site, batch, action = sys.argv[1:]
    host = Host(site, batch)
    data = {}
    if action not in {"inspect", "health"}:
        data = json.loads(sys.stdin.buffer.read(32769))
        check(re.fullmatch(r"msg_[0-9a-f]{12}", data.get("go", "")), "live operator approval")
        check(int(time.time()) < data["cut_until"], "operator cut window ended")
    go = data.get("go")
    if action == "inspect":
        result = host.old()
    elif action == "prepare":
        result = host.candidate(data)
    elif action == "fence":
        host.lock(go)
        result = {"fenced": True}
    elif action == "fence-recovery":
        if not os.path.lexists(host.stop):
            host.lock(go)
        host.check_stop(go)
        result = {"fenced": True}
    elif action == "retire":
        result = host.retire(go, data["cut_until"])
    elif action == "commit":
        result = host.commit(go)
    elif action == "health":
        result = host.old()
        check(result["batch"] == host.batch
              and all(result["roles"][role]["service"]["state"] == "active" for role in ROLES),
              "renewed transport processes absent")
        path = Path(host.route.GATEWAY_SOCKETS[site])
        info = path.lstat()
        check(stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
              and info.st_uid == host.uid, "private gateway readiness")
        if site == "nodeb":
            sock = command(["/usr/bin/ss", "-H", "-lntp", "sport = :19641"]).stdout.decode()
            check("@@NODEB_ADDRESS@@:19641 " in sock
                  and f'pid={result["roles"]["tls"]["service"]["pid"]},' in sock, "exact NODEB listener")
        result["gateway_socket"] = str(path)
    elif action == "release":
        host.release(go)
        result = {"released": True}
    elif action in ("activate-gateway", "activate-tls"):
        result = host.start(action.split("-")[1], data["cut_until"])
    else:
        raise ValueError("unexpected transport command")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        # No exception strings from tools or parsed files are printed.
        print("host rotation closed (" + type(exc).__name__ + ")", file=sys.stderr)
        sys.exit(2)
