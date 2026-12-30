#!/usr/bin/python3 -IBS
"""One end of the pool after a restart. Two ways in:
reboot_host.py boot        On NODEB, from its boot unit. Containers and gateway only, once per boot, at most twice.
reboot_host.py seats       On NODEB, after a recovery: the site service of the developers' slot, if it is installed.
sent on standard input     From reboot_watch.py, for either end, with a last line that calls main(site, action, q).

look    What runs, what does not. Changes nothing.
up      Relay containers, execution container, gateway: each one only if it does not run. A dead TLS relay too, with the batch that it had, if that is still in force.
note    NODEB only: keeps what the boot unit needs to know.
tls     A dead TLS relay gets the new batch as its only identity and is started. One that runs is refused.

Never here: a gate, a broker, an identity, a stop file, a container of anybody else. A container is only started, never made, changed or removed.
Every wait has an end and nothing is tried twice in one call. Paths come from the account's home and from the sealed relay program."""
import contextlib, errno, fcntl, json, os, plistlib, pwd, re, runpy, socket, stat, subprocess, sys, time
from hashlib import sha256
from pathlib import Path
GEN = "@@GENERATION@@"
ROOT = Path(pwd.getpwuid(os.getuid()).pw_dir)/"@@RESIDENT_DOTDIR@@"/GEN
BASE = ROOT/"transport"
AGENT = "%s.@@NAMESPACE@@.production-mac-"                       # the first part is that of the one agent file that is there
UNIT = "@@NAMESPACE@@-prod-%s-v1.service"
TASKS = {"gateway": "112", "tls": "48"}
GATES = ("nodeb/admission", "nodeb/lf-dev-admission", "a2-ep-admission")
BOOTS = 2                                               # how often the boot unit may try in one boot


class Refused(ValueError):
    pass


def need(ok, words):
    if not ok:
        raise Refused(words)


def digest(data):
    return sha256(data).hexdigest()


def private(path):
    info = os.lstat(path)
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o022 and info.st_size <= 65536, "不是我们自己的文件："+Path(path).name)
    return Path(path).read_bytes()


def ask(*argv, ok=True, seconds=20, env=None):
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds, env=env)
    need(done.returncode == 0 or not ok, "%s 没成，退出码 %d" % (Path(argv[0]).name, done.returncode))          # not what it printed, that may carry more than it should
    return done.stdout.decode(errors="replace") if done.returncode == 0 else None


def shut(text):
    rows = dict(line.split(" = ", 1) for line in text.splitlines() if line.strip())
    asked = [value for name, value in rows.items() if name.endswith("Admission")]
    return bool(asked) and set(asked) == {"FALSE"} and all(value == "0" for name, value in rows.items() if name.endswith("Until")) and "TRUE" not in rows.values()


def until(seconds, words, probe, pause=1.0):
    end, last = time.monotonic()+seconds, "还没有"
    while True:
        try:
            got = probe()
            if got:
                return got
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            last = str(error)[:200] if isinstance(error, Refused) else type(error).__name__
        need(time.monotonic() < end, words+"："+last)
        time.sleep(pause)


def agent(role):
    """The label of our agent on the Mac, from the name of its one file."""
    found = [path.stem for path in (Path(pwd.getpwuid(os.getuid()).pw_dir)/"Library/LaunchAgents").glob((AGENT % "*")+role+".plist") if path.name[0] != "."]
    need(len(found) == 1, "%s 的启动项应该正好一份，现在是 %d 份" % (role, len(found)))
    return found[0]


class End:
    """This end, from its own sealed files."""

    def __init__(self, site, code=None):
        self.site = site
        info = os.lstat(BASE)
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, "中继目录的属主或权限不对")
        self.gate = json.loads(private(BASE/"gateway.json"))
        self.envelope = json.loads(private(BASE/"locator-envelope.json"))
        need(self.gate["site"] == self.envelope["site"] == site and self.gate["generation"] == GEN, "中继文件是另一端的")
        self.route_sha = digest(private(BASE/"relay-data-route.py"))
        need(self.route_sha == self.gate["script_sha256"], "中继程序和 gateway.json 登记的不一样")
        for name, want in (code or {}).items():
            need(digest(private(BASE/name if name == "relay-data-route.py" else BASE/"hot-code"/name)) == want, "中继程序和登记的不一样："+name)
        self.route = runpy.run_path(str(BASE/"relay-data-route.py"), run_name="reboot_route")
        self.socket = Path(self.route["GATEWAY_SOCKETS"][site])
        self.exe, self.engine = self.route["DOCKER"][site]
        self.images = self.route["IMAGE"][site]

    # ---- containers
    def docker(self, *args, ok=True, seconds=20):
        config = Path(self.gate["docker_config"])
        need(config.is_dir() and not any(config.iterdir()), "Docker 的空配置目录里有东西")
        return ask(self.exe, "--config", str(config), "--host", "unix://"+self.engine, *args, ok=ok, seconds=seconds, env={"PATH": "/usr/bin:/bin", "HOME": str(config), "LANG": "C"})

    def engine_up(self):
        return os.path.exists(self.engine) and stat.S_ISSOCK(os.stat(self.engine).st_mode) and self.docker("version", "--format", "{{.Server.Version}}", ok=False, seconds=8) is not None

    def box(self, ident):
        row, = json.loads(self.docker("container", "inspect", ident))
        need(row["Id"] == ident, "不是登记的那个容器："+row["Name"])
        return {"name": row["Name"].lstrip("/"), "running": row["State"]["Running"], "started": row["State"]["StartedAt"], "exit": row["State"]["ExitCode"], "status": row["State"]["Status"],
                "dev": any(mount["Destination"] == "/run/@@NAMESPACE@@/lf-dev-admission" for mount in row["Mounts"])}          # made with the slot of the developers: that can also be told while it does not run

    def boxes(self, ep):
        return {**{"relay-"+role: ident for role, ident in sorted(self.gate["relay_ids"].items())}, "ep": ep}

    def start_box(self, role, ident):
        seen = self.box(ident)
        if seen["running"]:
            return False
        need(seen["status"] in ("exited", "created"), "容器 %s 的状态是 %s" % (role, seen["status"]))
        self.docker("container", "start", ident, seconds=40)
        first = until(20, "容器 "+role+" 起不来", lambda: self.box(ident)["running"] and self.box(ident))
        time.sleep(6)                                   # both execution containers look at their gate first and leave if it is not closed
        now = self.box(ident)
        if not now["running"] or now["started"] != first["started"]:
            raise Refused("容器 %s 起来又退了，退出码 %s" % (role, now["exit"]))
        return True

    def gates(self):
        """On NODEB the gate files are on this disk: every admission FALSE, every end 0. The Mac's is in the guest, its execution container checks it itself."""
        if self.site != "nodeb":
            return {}
        return {folder+"/"+path.name: shut(path.read_text()) for folder in GATES for path in sorted((ROOT/folder).glob("*.conf"))}

    # ---- the two relays of the host
    def argv(self, role):
        return ["/usr/bin/python3", "-IBS", str(BASE/"hot-code/hot-relay.py"), role, str(BASE/("gateway.json" if role == "gateway" else "hot-epochs.json")),
                "--route-sha256", self.route_sha, "--locator-envelope", str(BASE/"locator-envelope.json"), "--execute"]

    def service(self, role):
        """(state, pid) of the one service that may run this relay."""
        want = self.argv(role)
        if self.site == "mac":
            label = agent(role)
            text = ask("/bin/launchctl", "print", "gui/%d/%s" % (os.getuid(), label), ok=False)
            if text is None:
                return "not loaded", 0
            block = re.search(r"\n\s*arguments = \{\s*\n(.*?)\n\s*\}", text, re.S)
            need(block and [line.strip() for line in block[1].splitlines()] == want, "加载着的 %s 启动项不是登记的那个" % role)
            pid = re.search(r"(?m)^\s*pid = (\d+)$", text)
            state, pid = ("active", int(pid[1])) if pid else ("inactive", 0)
        else:
            row = dict(line.split("=", 1) for line in ask("/usr/bin/systemctl", "--user", "show", UNIT % role, "-p", "LoadState,ActiveState,MainPID,ExecStart").splitlines() if "=" in line)
            need(row["LoadState"] == "not-found" or "argv[]="+" ".join(want)+" ;" in row["ExecStart"], "加载着的 %s 单元不是登记的那个" % role)
            state, pid = row["ActiveState"], int(row["MainPID"])
        if pid:
            line = (ask("/bin/ps", "-ww", "-p", str(pid), "-o", "uid=,command=") or "").strip().split(None, 1)
            need(len(line) == 2 and int(line[0]) == os.getuid() and line[1].endswith(" ".join(want[1:])), "进程 %d 不是我们的 %s" % (pid, role))
        return state, pid

    def start(self, role):
        state, pid = self.service(role)
        need(not pid and state in ("inactive", "failed", "not loaded"), "%s 的状态是 %s" % (role, state))
        need(state != "not loaded", "%s 的启动项没加载" % role)
        if self.site == "mac":
            plist = plistlib.loads(private(Path(pwd.getpwuid(os.getuid()).pw_dir)/("Library/LaunchAgents/%s.plist" % agent(role))))
            need(plist["ProgramArguments"] == self.argv(role) and not plist.get("KeepAlive"), "%s 的启动项文件不是登记的那份" % role)
            ask("/bin/launchctl", "kickstart", "gui/%d/%s" % (os.getuid(), agent(role)))
            return
        if state == "failed":
            ask("/usr/bin/systemctl", "--user", "reset-failed", UNIT % role)
        ask("/usr/bin/systemd-run", "--user", "--unit="+UNIT % role, "--property=Type=exec", "--property=Restart=no", "--property=KillSignal=SIGTERM", "--property=SendSIGKILL=no",
            "--property=CPUQuota=10%", "--property=MemoryMax=96M", "--property=TasksMax="+TASKS[role], *self.argv(role))

    def answers(self):
        """Somebody listens behind the gateway's socket."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as one:
            one.settimeout(2)
            try:
                one.connect(str(self.socket))
                return True
            except (FileNotFoundError, ConnectionRefusedError):
                return False

    def clear_socket(self):
        """A machine that lost its power leaves the socket file behind, and the gateway then refuses to start. Put aside only if nobody listens."""
        parent = self.socket.parent
        if not os.path.lexists(parent):
            parent.mkdir(mode=0o700)
        info = os.lstat(parent)
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, "网关套接字目录的属主或权限不对")
        if not os.path.lexists(self.socket):
            return False
        info = os.lstat(self.socket)
        need(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(), "网关套接字的位置上是别的东西")
        need(not self.answers(), "网关套接字还有人在听")
        os.replace(self.socket, self.socket.with_name("gateway.sock.left"))
        return True

    def gateway(self):
        if self.service("gateway")[1]:
            need(self.answers(), "网关在跑，但不应答")
            return False
        self.clear_socket()
        self.start("gateway")
        until(25, "网关起不来", lambda: self.service("gateway")[1] and self.answers())
        return True

    def loaded(self):
        with contextlib.suppress(OSError, ValueError):
            return json.loads(private(BASE/"hot-epochs.loaded.json"))
        return {}


def boot_of(site):
    if site == "mac":
        return {"id": ask("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid").strip().lower(), "at": int(re.search(r"sec = (\d+)", ask("/usr/sbin/sysctl", "-n", "kern.boottime"))[1])}
    return {"id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "at": int(re.search(r"(?m)^btime (\d+)$", Path("/proc/stat").read_text())[1])}


def look(site, q):
    end = End(site, q.get("code"))
    engine = end.engine_up()
    row = {"site": site, "boot": boot_of(site), "at": int(time.time()), "busy": False, "engine": engine, "gates": end.gates(), "stop": os.path.lexists(BASE/"STOP"), "locator_end": end.envelope["not_after"],
           "pointer": json.loads(private(BASE/"hot-epochs.json"))["active"], "socket": os.path.lexists(end.socket), "loaded": end.loaded(),
           "boxes": {role: end.box(ident) for role, ident in end.boxes(q["ep"]).items()} if engine else {}}
    for role in TASKS:
        row[role] = dict(zip(("state", "pid"), end.service(role)))
    with contextlib.suppress(FileNotFoundError):
        fd = os.open(BASE/".hot-rotation.lock", os.O_RDWR | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            row["busy"] = True
        finally:
            os.close(fd)
    if q.get("runs"):
        row["runs"] = sorted(os.listdir(ROOT/q["runs"][site]))
    if site == "nodeb" and os.path.lexists(ROOT/"eval-long"):
        row["long_empty"] = sorted(run.name for run in (ROOT/"eval-long/runs").iterdir() if run.is_dir() and not run.is_symlink() and not any(run.iterdir()))
    if q.get("broker") and site == "nodeb":
        shown = dict(line.split("=", 1) for line in ask("/usr/bin/systemctl", "--user", "show", q["broker"], "-p", "ActiveState,MainPID,ExecMainPID").splitlines() if "=" in line)
        row["broker"] = {"state": shown["ActiveState"], "pid": int(shown["MainPID"]) or int(shown["ExecMainPID"])}
    return row


@contextlib.contextmanager
def alone():
    fd = os.open(BASE/".hot-rotation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def counted():
    """The one execution container that counts on NODEB, by the station's own profile. After an exchange the old one lies there stopped, with the same address, and must not be started."""
    one = json.loads(private(ROOT/"nodeb/profile.json"))["ep_id"]
    need(re.fullmatch("[0-9a-f]{64}", one), "站点登记里没有执行容器")
    return one


def up(site, q):
    end, did = End(site, q.get("code")), []
    need(site == "mac" or q["ep"] == counted(), "NODEB 的执行容器和站点登记的不是同一个")
    need(not os.path.lexists(BASE/"STOP"), "中继立着停止标记")
    need(end.engine_up(), "Docker 不应答")
    with alone():
        gates = end.gates()
        need(all(gates.values()) and (gates or site == "mac"), "有闸门没关："+", ".join(name for name, ok in gates.items() if not ok))
        did += [role for role, ident in end.boxes(q["ep"]).items() if end.start_box(role, ident)]
        did += ["gateway"] if end.gateway() else []
        did += ["tls"] if again(end) else []
    return {**look(site, q), "started": did}


def again(end):
    """Its pointer still names a batch in force: then it needs nothing new. If it does not come up like this, `tls` with a new batch is the way."""
    try:
        if end.service("tls")[1]:
            return False
        pointer = json.loads(private(BASE/"hot-epochs.json"))
        epoch, = [e for e in pointer["epochs"] if e["batch"] == pointer["active"]]
        if epoch["transport_not_after"] <= time.time()+300 or digest(private(Path(epoch["pair"]))) != epoch["pair_sha256"]:
            return False
        end.start("tls")
        return until(25, "TLS 中继没认它原来那一批", lambda: end.service("tls")[1] and end.loaded().get("pid") == end.service("tls")[1])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return False


def note(site, q):
    """The boot unit runs with nobody to ask."""
    here = ROOT/"reboot"
    need(site == "nodeb" and here.is_dir() and set(q["facts"]) == {"ep", "code", "wait"} and re.fullmatch("[0-9a-f]{64}", q["facts"]["ep"]), "这一项不是给这一端的")
    data, temp = (json.dumps(q["facts"], sort_keys=True)+"\n").encode(), here/".facts"
    if not (here/"facts.json").exists() or private(here/"facts.json") != data:
        temp.unlink(missing_ok=True)
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, here/"facts.json")
    return {"site": site, "facts": digest(data)}


def tls(site, q):
    """The pointer cannot be changed by the relay's own program here: that one asks for a live relay. Same files, same shape, one epoch."""
    end = End(site, q.get("code"))
    batch, proof, now = q["batch"], q["pair"], int(time.time())
    need(re.fullmatch("b(?:[0-9]{6}|[0-9]{10})", batch) and proof["generation"] == GEN and proof["batch"] == batch and proof["port"] == end.route["HOST_PORT"] and proof["lanes"] == ["C", "S", "E"], "新批的通道和登记的不一样")
    need(now+120 < q["transport_end"] <= proof["not_after"] <= end.envelope["not_after"], "新批的期限不能用")
    with alone():
        state, pid = end.service("tls")
        need(not pid, "TLS 中继在跑，它自己会换批")
        need(not os.path.lexists(BASE/"STOP") and end.service("gateway")[1] and end.answers(), "网关没起来")
        pointer = BASE/"hot-epochs.json"
        old = json.loads(private(pointer))
        need(all(epoch["issued_at"] < q["issued_at"] or epoch["batch"] == batch for epoch in old["epochs"]), "不是更新的一批")
        where = BASE/("hot-"+batch)
        where.mkdir(mode=0o700, exist_ok=True)

        def keep(path, row):
            data = (json.dumps(row, sort_keys=True)+"\n").encode()
            if os.path.lexists(path):
                need(private(path) == data, "那里已经有另一份文件："+path.name)
                return
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())

        pair, profile, mine = where/"tls-pair.json", BASE/("hot-"+batch+".json"), proof["profiles"][site]
        keep(pair, proof)
        keep(profile, {**mine, "generation": GEN, "site": site, "tls_uid": os.getuid(), "gateway_uid": os.getuid(), "stop_file": str(BASE/"STOP"), "not_after": q["transport_end"]})
        keep(where/"reboot.json", {**old, "active": batch, "epochs": [{"batch": batch, "profile": str(profile), "issued_at": q["issued_at"], "expires_at": proof["not_after"], "transport_not_after": q["transport_end"],
                                                                      "pair": str(pair), "pair_sha256": digest(private(pair))}]})
        fresh = private(where/"reboot.json")
        if private(pointer) != fresh:
            runpy.run_path(str(BASE/"hot-code/phase-pointer.py"))["publish"](pointer, fresh, BASE/("hot-"+batch+"-reboot-prior.json"))
        if site == "nodeb":
            def address():
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    try:
                        probe.bind((end.route["UNDERLAY"][site], end.route["HOST_PORT"]))
                        return True
                    except OSError as error:
                        raise Refused({errno.EADDRINUSE: "端口还被占着", errno.EADDRNOTAVAIL: "Tailscale 还没有地址"}.get(error.errno, str(error))) from None
            until(70, "监听起不来", address)
        end.start("tls")

        def taken():
            pid, mark = end.service("tls")[1], end.loaded()
            return pid and mark.get("pid") == pid and mark.get("active") == batch and time.time()-mark["at"] <= 60
        until(25, "TLS 中继没认新批", taken)
    return {**look(site, q), "started": ["tls"]}


def main(site, action, q):
    need(action in ("look", "up", "tls", "note") and site in ("mac", "nodeb"), "what?")
    return {"look": look, "up": up, "tls": tls, "note": note}[action](site, q)


WANTS = Path(pwd.getpwuid(os.getuid()).pw_dir)/".config/systemd/user/default.target.wants"
UNITS = ("@@REMOTE_DOCKER_SERVICE@@", "@@NAMESPACE@@-boot.service")          # the first one is Docker itself, that all here share. What runs now under that name was started by hand and hides the file until the next boot
DOCKER = "docker-at-install.json"


def docker_now():
    """The Docker that runs: only read."""
    shown = dict(line.split("=", 1) for line in ask("/usr/bin/systemctl", "--user", "show", UNITS[0], "-p", "MainPID,ExecMainStartTimestampMonotonic").splitlines() if "=" in line)
    return {"boot": here_and_now(), "pid": shown["MainPID"], "started": shown["ExecMainStartTimestampMonotonic"]}


def here_and_now():
    """The boot id of NODEB, or a refusal. An empty one is no answer."""
    now = boot_of("nodeb")["id"]
    need(re.fullmatch("[0-9a-f-]{36}", now), "读回的开机编号是空的或不成样子")
    return now


def baseline(want=None):
    """The boot in which the units were put there. The user manager can start again without the machine: then this one is still running, and nothing is to be done."""
    path = ROOT/"reboot/installed-boot.json"
    if want is True:
        temp = path.with_name(".installed-boot")
        temp.unlink(missing_ok=True)
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as out:
            json.dump({"id": here_and_now()}, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    elif want is False:
        path.unlink(missing_ok=True)
        return None
    one = json.loads(private(path))["id"]
    need(re.fullmatch("[0-9a-f-]{36}", one), "安装时记下的开机编号不成样子")
    return one


def same_docker(keep=False):
    """Putting the links there must not disturb the Docker that runs: it is the same process as at the installation. Only for the installation. Taking the links away, and seeing that they are gone, must always be possible, whoever has restarted Docker since."""
    kept, now = ROOT/"reboot"/DOCKER, docker_now()
    if keep and (not kept.exists() or json.loads(private(kept))["boot"] != now["boot"]):
        temp = kept.with_name("."+DOCKER)
        temp.write_text(json.dumps(now, sort_keys=True)+"\n")
        temp.chmod(0o600)
        os.replace(temp, kept)
    was = json.loads(private(kept))
    need(was["boot"] != now["boot"] or was == now, "Docker 不是安装时那个进程了，先查清，不要自己改回")


def links(want):
    """The boot units are wanted by a link each. The user manager is not told: it reads them at its next start, and what runs now is left alone."""
    for name in UNITS:
        link, unit = WANTS/name, WANTS.parent/name
        if os.path.lexists(link):
            need(link.is_symlink() and os.readlink(link) == str(unit), "那里已经有另一个 "+name)
        if want is True and not os.path.lexists(link):
            need(unit.is_file(), "单元文件没放好："+name)
            WANTS.mkdir(mode=0o755, exist_ok=True)
            os.symlink(unit, link)
        elif want is False and os.path.lexists(link):
            os.unlink(link)
    return {name: os.path.lexists(WANTS/name) and (WANTS/name).is_file() for name in UNITS}


def companions():
    """Units of ours that nothing starts at a boot, because enabling one would make the user manager reload. The list lies beside this file; one that fails does not stop the others."""
    names, out = json.loads(private(ROOT/"reboot/boot-units.json"))["units"], {}
    need(type(names) is list and all(re.fullmatch("@@NAMESPACE@@-[a-z0-9-]+[.]service", name) for name in names) and len(set(names)) == len(names), "开机单元名单写得不对")
    for name in names:
        try:
            if ask("/usr/bin/systemctl", "--user", "is-active", name, ok=False) is None:
                need((WANTS.parent/name).is_file(), "单元文件不在")
                ask("/usr/bin/systemctl", "--user", "start", name, seconds=60)
            row = dict(line.split("=", 1) for line in ask("/usr/bin/systemctl", "--user", "show", name, "-p", "ActiveState,FragmentPath").splitlines() if "=" in line)
            need(row["ActiveState"] in ("active", "activating") and row["FragmentPath"] == str(WANTS.parent/name), "起来的不是这份文件的单元")
            out[name] = "started"
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            out[name] = str(error)[:200] if isinstance(error, Refused) else type(error).__name__
    return out


def seats():
    """The site service of the developers' slot. It keeps the start time of the execution container, so it comes after it and once more after each new start. Not installed: nothing to do. It opens nothing."""
    name, place = "lf-site.service", ROOT/"lf-site/code/nodeb_place.py"
    if not (WANTS.parent/name).is_file():
        return "没有装"
    ask("/usr/bin/systemctl", "--user", "restart", name, seconds=75)
    ask("/usr/bin/python3", "-IBS", str(place), "site-verify", seconds=60)
    return "起来了，核过"


def boot():
    """From the unit, with nobody there to answer. The file of this boot counts the tries; after the last one it stays as it is, closed."""
    here = ROOT/"reboot"
    now = here_and_now()
    if now == baseline():
        print(json.dumps({"ok": True, "started": [], "why": "机器没有重启过，只是用户管理器又起了一次，什么都不做"}, ensure_ascii=False, sort_keys=True))
        return 0
    q = json.loads(private(here/"facts.json"))
    mark = here/("boot-%s.json" % now)
    seen = json.loads(private(mark)) if mark.exists() else {"tries": 0}
    need(seen["tries"] < BOOTS and seen.get("ok") is not True, "这次开机的次数用完了")

    def write(row):
        temp = mark.with_name(".boot")
        temp.unlink(missing_ok=True)
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            json.dump(row, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, mark)

    row = {"tries": seen["tries"]+1, "at": int(time.time()), "ok": False}
    write(row)
    try:
        until(q["wait"], "Docker 不应答", End("nodeb", q["code"]).engine_up, 5.0)
        row.update(ok=True, started=up("nodeb", {**q, "ep": counted()})["started"])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        row["why"] = str(error)[:400] if isinstance(error, Refused) else type(error).__name__
    with contextlib.suppress(OSError, ValueError, KeyError):
        row["units"] = companions()
    write({**row, "done": int(time.time())})
    print(json.dumps(row, sort_keys=True))
    return 0 if row["ok"] else 1


if __name__ == "__main__" and sys.argv[1:] in (["link"], ["unlink"], ["linked"], ["unlinked"]):          # for the installer. systemctl is only asked, never told anything
    try:
        if sys.argv[1] == "link":
            baseline(True)                              # before the first link, so that it is there whenever one is
            same_docker(True)
        now = links({"link": True, "unlink": False}.get(sys.argv[1]))
        if sys.argv[1] in ("link", "linked"):
            same_docker()
            baseline()
        if sys.argv[1] == "unlink":
            baseline(False)
        if sys.argv[1].startswith("unlink") and (ROOT/"reboot"/DOCKER).exists():       # told, and nothing more: the way back does not wait for it
            try:
                same_docker()
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as other:
                print("注意，不挡退回："+(str(other)[:200] if isinstance(other, Refused) else "说不出 Docker 是不是安装时那个进程"), file=sys.stderr)
        print(json.dumps(now, sort_keys=True))
        sys.exit(0 if all(value == sys.argv[1].startswith("link") for value in now.values()) else 1)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        sys.exit("reboot: "+str(problem)[:300])
if __name__ == "__main__" and sys.argv[1:] in (["boot"], ["seats"]):
    os.umask(0o077)
    try:
        sys.exit(boot() if sys.argv[1] == "boot" else print(seats()))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        sys.exit("reboot: "+str(problem)[:300])
