#!/usr/bin/python3 -IBS
"""reboot_watch.py tick                  From the agent, every 5 minutes. All well: writes down what has to be the same after a restart. A machine restarted: closes, waits, recovers
reboot_watch.py check                 What it sees now, and whether a recovery could start. Changes nothing
reboot_watch.py recover --go msg_<order>   One recovery by hand, after a restart only: by the same proof as the timer. Ends with 0: seven green. 1: declined, nothing changed by it. 3: stopped on the way, still closed
reboot_watch.py forget                The restart on file is dealt with: the next tick starts anew

The Mac's Linux guest comes first: one that is surely dead is started again, at most twice in a day, and what follows is a restart like any other. That it is down is told by resident_notice.py, which looks every 10 seconds.
A restart means: the Mac, its Linux guest or NODEB has another boot id than when all was well. Anything else that is red is not for this program.
The order in authority.json says what it may do by itself: "watch" only closes and calls, "recover" also recovers, at most `tries` times for one restart.
It never tries again after that, and never when a person has to decide: a stop that somebody else has set, a renewal cut in half, a long ticket that was not closed, a ledger that lost something.
Then everything stays as it is and the alert stays up until `forget`.
Nothing is touched before three things are clear, in this order: the order still holds, every pause and stop is this restart's own, no switch-over is under way. For the last one it takes the live program's own locks.
A pause or stop that is refused is never moved, and a refusal closes nothing either: whoever set it goes on standing behind it.
Work that was under way is never submitted again: containers and relays come back so that it can end, the entry stays closed, and somebody is called at once.

It stands on cold_renewal.py: same order of steps, same locks, same records. New here: the containers and relays that a restart takes away, and the addresses and start times that change with it.
There is one way only. A relay that a restart took away comes back with the batch that it had while that one is in force; then a new batch is signed and put in place, in force or not."""
import contextlib, fcntl, json, os, re, runpy, shlex, subprocess, sys, time, traceback
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
HERE = Path(__file__).resolve().parent
HOST = "@@REBOOT_HOST_SHA256@@"
COLD = runpy.run_path(str(HERE/"cold_renewal.py"), run_name="reboot_cold")["main"].__globals__
LATE, WAIT, WHOLE, FRESH = 3600, 86400, 900, 120         # seconds: both machines should be there again, or it calls; it stops waiting; one recovery; how old a reading may be
START = 90                                              # seconds that an execution container has after its start to come to rest
WAKE, AGAIN = 2, 30                                     # how often a dead guest is started in a day; seconds between two looks at it
OFTEN, SELDOM = 6, 900                                  # a silent NODEB is asked every tick at first, then every 15 minutes
OWN = {"production plan validation failed", "native command failed", "native query timeout", "resident schedd changed", "station must advertise one native slot",
       "station route, identity, resources, or freshness differs", "native projection count", "native projection limit", "required native gate include did not become readable",
       "TimeoutExpired", "OSError", "FileNotFoundError", "JSONDecodeError", "KeyError", "TypeError"}    # what the supervisor writes when its world goes away while nothing runs
FAILURES = (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, AssertionError, subprocess.SubprocessError)
BROKER = {"mac": "@@NAMESPACE@@-prod-mac-broker-v2.service", "nodeb": "@@NAMESPACE@@-prod-nodeb-broker-v1.service"}
STATIONS = {"mac": ("@@LOCAL_MACHINE@@", "stock-ep-mac@compute.internal", ".4"), "nodeb": ("@@REMOTE_MACHINE@@", "legacy-ep-nodeb@compute.internal", ".5")}
clock = lambda t: time.strftime("%m-%d %H:%M:%SZ", time.gmtime(t))
why = lambda e: COLD["safe"](e)[:400]                     # words of foreign errors are not repeated, they may carry an identity


class No(COLD["Stop"]):
    """Words of this program itself."""


class Person(No):
    """Not for a program to decide."""


class Under(No):
    """Work is still under way. Waiting for it is no try."""


def need(ok, words, kind=No):
    if not ok:
        raise kind(words)


def digest(data):
    return sha256(data).hexdigest()


def one(pattern):
    """The one agent file of that name. Whose name comes first in it is the site's own business."""
    found = [path for path in (Path(os.path.expanduser("~"))/"Library/LaunchAgents").glob(pattern) if path.name[0] != "."]
    need(len(found) == 1, "启动项 %s 应该正好一份，现在是 %d 份" % (pattern[2:], len(found)))
    return found[0]


class Site:
    """Everything that is asked of the live side, in one place. The tests put their own in its stead."""

    def __init__(self):
        self.host_text, self.cold = (HERE/"reboot_host.py").read_text(), COLD
        need("sha256:"+digest(self.host_text.encode()) == HOST, "reboot_host.py 和 reboot_watch.py 不是一套")
        self.host = runpy.run_path(str(HERE/"reboot_host.py"), run_name="reboot_host")
        self.cold["locate"]()
        self.home = Path(self.host["ROOT"])
        self.sup, self.state = self.home/"supervisor-retry-02", self.home/"reboot"
        self.retry = self.cold["RETRY"]
        self.legacy = self.retry.with_name(self.retry.name+"-@@CHECKPOINT_DIR@@")/"bundle"
        self.identity, = self.retry.parent.parent.glob("production-identity-*/prod-v1")
        self.docker = ["@@DOCKER_BIN@@", "--config", str(self.sup/"docker-empty"), "--host", "unix://"+self.host["End"]("mac").engine]

    def program(self):
        """The live renewal program's own functions, once, only when a recovery begins."""
        self.order, self.w, self.hot, self.rebind, self.contract, self.fence = self.cold["program"]()

    # ---- questions
    def plan(self):
        return json.loads(self.cold["read"](self.sup/"plan.json"))

    def law(self):
        return json.loads(self.cold["read"](self.sup/"a2/hot-runtime.json"))

    def run(self, argv, seconds=15):
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds, env={"PATH": "@@LOCAL_BIN_DIR@@:/usr/bin:/bin", "HOME": os.path.expanduser("~"), "LANG": "C"})
        need(done.returncode == 0, "%s 没成，退出码 %d" % (Path(argv[0]).name, done.returncode))
        return done.stdout.decode(errors="replace")

    def inside(self, which, *args, seconds=15):
        plan = self.plan()
        if which == "cm":
            return self.run([*self.docker, "container", "exec", "--user", "0:0", plan["cm_container_id"], *args], seconds)
        return self.run([*self.docker, "container", "exec", "--user", "1000:1000", "--env", "CONDOR_CONFIG="+plan["submit_config"], "--env", "HOME=/home/submituser", "--env", "USER=submituser", "--env", "LOGNAME=submituser",
                         "--env", "LANG=C", plan["submit_container_id"], *args], seconds)

    def ledger(self):
        """What has to be the same afterwards. All of it is on disk, so a restart must not change it. The schedd's own counters start again at 0, they are not in here."""
        lines = lambda text: [line.split() for line in text.splitlines() if line.strip()]
        folders = {lane+"/"+path.name: sorted(os.listdir(path)) for lane in ("eval-declared", "eval-long") if (self.sup/lane/"runs").is_dir() for path in sorted((self.sup/lane/"runs").iterdir()) if path.is_dir()}
        return {"queue": lines(self.inside("submit", "/usr/bin/condor_q", "-allusers", "-nobatch", "-af", "GlobalJobId", "JobStatus", "NumJobStarts")),
                "history": lines(self.inside("submit", "/usr/bin/condor_history", "-af", "GlobalJobId", "JobStatus", "NumJobStarts", "ExitCode")),
                "journal": sorted(os.listdir(self.sup/"journal")), "ready": sorted(os.listdir(self.sup/"ready")), "runs": folders}

    def guest_boot(self):
        """The guest and its containers have one kernel."""
        ident, rest = self.inside("cm", "/bin/cat", "/proc/sys/kernel/random/boot_id", "/proc/stat").split("\n", 1)
        return {"id": ident.strip(), "at": int(re.search(r"(?m)^btime (\d+)$", rest)[1])}

    def guest_broker(self):
        """The process of the Mac's broker, or the one that ended last. It lives in the guest as a unit of its user."""
        text = "import json, subprocess\nrow = dict(line.split('=', 1) for line in subprocess.run(['/usr/bin/systemctl', '--user', 'show', %r, '-p', 'MainPID,ExecMainPID'], stdout=subprocess.PIPE, check=True).stdout.decode().splitlines())\nprint(json.dumps({'pid': int(row['MainPID']) or int(row['ExecMainPID'])}))" % BROKER["mac"]
        return self.cold["far"]("mac", "", text, 25, self.contract, (self.rebind.MAC_GUEST, self.rebind.MAC_GUEST_ENV))["pid"]

    def guest(self):
        """"up", "coming", "dead" or "away": see there. It raises if that cannot be told."""
        m = runpy.run_path(str(self.home/"resident-health-v1/mac_guest.py"))
        try:
            return m["guest"]()
        except m["Unsure"] as error:
            raise No(str(error)) from None

    def wake(self):
        """Only a dead guest, and that is asked once more right here: -k ends what its agent runs, and a guest that is alive goes down with that. Without -k nothing happens, because the agent outlives its guest and launchd calls it running."""
        need(self.guest() == "dead", "刚要拉起，它已经不是停着的，没有动它")
        subprocess.run(["/bin/launchctl", "kickstart", "-k", "gui/%d/%s" % (os.getuid(), one("*.colima-default.plist").stem)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=150)     # it waits for the old one to end, which may take the 120 seconds of its plist
        COLD["patiently"](150, "拉过了，Docker 还没应答", lambda: self.guest() == "up")

    def under(self):
        """How many jobs the queue still has. The question is answered without any identity of the stations."""
        return len(self.inside("submit", "/usr/bin/condor_q", "-allusers", "-af", "GlobalJobId").split())

    def gate_open(self):
        """The native gate file as the container reads it, against the one text that means open."""
        policy = json.loads(self.cold["read"](self.legacy/"live-policy.json"))
        return self.inside("submit", "/usr/bin/sha256sum", "/run/@@NAMESPACE@@-admission/gate.conf").split()[0] == policy["gate_sha256"]

    def green(self, opened):
        checks = json.loads(self.run(["/usr/bin/python3", "-IBS", str(self.home/"resident-health-v1/check.py"), "--read-only"], 45))["checks"]
        need(set(checks) >= self.cold["CHECKS"] and all(ok for name, ok in checks.items() if opened or name != "intake"), "红的是 "+"、".join(sorted(name for name, ok in checks.items() if not ok)))
        return checks

    def mac_boot(self):
        return self.host["boot_of"]("mac")

    def q(self):
        law = self.law()
        return {"code": law["code"], "runs": {"mac": "supervisor-retry-02/eval-declared/runs", "nodeb": "nodeb-eval/runs"}}

    def host_do(self, site, action, extra=None, seconds=25):
        q = {**self.q(), "ep": self.law()["ep_containers"][site], "broker": BROKER[site], **(extra or {})}
        argv = ["/usr/bin/python3", "-IBS", "-"]
        if site == "nodeb":
            argv = [*self.ssh(), shlex.join(argv)]
        text = self.host_text+"\ntry:\n    print(json.dumps(main(%r, %r, json.loads(%r)), sort_keys=True))\nexcept Refused as no:\n    sys.exit('refused: '+str(no)[:300])\nexcept Exception as error:\n    sys.exit('refused: '+type(error).__name__)\n" % (site, action, json.dumps(q))
        done = subprocess.run(argv, input=text.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds)
        need(done.returncode != 255 or site == "mac", "NODEB 登录不上：没开机、磁盘密码没输，或要主人在 Tailscale 点一次")
        said = [line[9:] for line in done.stderr.decode(errors="replace").splitlines() if line.startswith("refused: ")]          # only its own words, see the last line
        need(done.returncode == 0 and done.stdout, "%s %s：%s，退出码 %d" % (site, action, (said or ["没有说原因"])[-1][:300], done.returncode))
        return json.loads(done.stdout.decode().splitlines()[-1])

    def ssh(self):
        """The line that the renewal program itself uses for NODEB, from its own contract file."""
        return runpy.run_path(str(self.identity/"contract.py"))["SSH"]

    def reading(self):
        return json.loads((self.sup/"active-readback.json").read_bytes())

    def marks(self):
        """Every pause and stop that is there, with its bytes: {name: (path, bytes, or None if they cannot be read)}."""
        there = {"supervisor": self.sup/"STOP", "entry": self.legacy/"STOP", "pause": self.sup/"ROTATION-PAUSE", "relays": self.home/"transport/STOP", "identities": self.identity/"REVOKED.json"}
        out = {}
        for name, path in there.items():
            if os.path.lexists(path):
                try:
                    out[name] = path, path.read_bytes()
                except OSError:
                    out[name] = path, None
        return out

    def fences(self):
        return {name: said(raw) for name, (_, raw) in self.marks().items()}

    def supervisor_pid(self):
        """0 as well if its agent is not loaded: an installer takes it away like that."""
        text = subprocess.run(["/bin/launchctl", "print", "gui/%d/%s" % (os.getuid(), self.supervisor_label())], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        if text.returncode == 113 and b"Could not find service" in text.stderr:
            return 0
        need(text.returncode == 0, "launchctl 说不清监督器在不在")
        pid = re.search(r"(?m)^\s*pid = (\d+)$", text.stdout.decode())
        return int(pid[1]) if pid else 0

    def supervisor_on(self):
        """Loading it starts it, and so does the second call if it was loaded already."""
        plist, gui, quiet = one("*.@@NAMESPACE@@.production-supervisor-retry-02.plist"), "gui/%d" % os.getuid(), dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        if subprocess.run(["/bin/launchctl", "print", gui+"/"+plist.stem], **quiet).returncode:
            need(subprocess.run(["/bin/launchctl", "bootstrap", gui, str(plist)], **quiet).returncode == 0, "监督器的启动项加载不上")
        need(subprocess.run(["/bin/launchctl", "kickstart", gui+"/"+plist.stem], **quiet).returncode == 0, "监督器拉不起来")

    @staticmethod
    def supervisor_label():
        return one("*.@@NAMESPACE@@.production-supervisor-retry-02.plist").stem

    # ---- calls
    def post(self, firing, words, since):
        now = time.time()
        stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
        body = [{"labels": {"alertname": "ComputeRebootNotRecovered", "job": "agent-infra-reboot", "severity": "critical"}, "annotations": {"summary": words[:300]}, "startsAt": stamp(since), "endsAt": stamp(now+900 if firing else now)}]
        self.run([*self.docker, "container", "exec", "@@COMPOSE_PROJECT@@-alertmanager-1", "/bin/wget", "-qO-", "-T", "5", "--header", "Content-Type: application/json",
                  "--post-data", json.dumps(body), "http://127.0.0.1:9093/api/v2/alerts"])

    def phase(self):
        """"handed-over" only if the one file that says so can be read and is right in every field, by the same rule as `valid` in integration/phase.py. Everything else is the trial."""
        try:
            row = json.loads((self.home/"phase.json").read_bytes())
        except (OSError, ValueError):
            return "trial"
        good = (type(row) is dict and set(row) == {"schema", "phase", "allow", "changed_at", "go"} and row["schema"] == "agent-infra.phase/1" and row["phase"] == "handed-over"
                and type(row["allow"]) is list and all(type(key) is str and key for key in row["allow"]) and type(row["changed_at"]) is int and type(row["go"]) is str and row["go"] != "")
        return "handed-over" if good else "trial"

    def order_to(self, host, argv, seconds):
        done = subprocess.run([*self.ssh(), shlex.join(argv)] if host == "nodeb" else argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=seconds)
        said = done.stderr.decode(errors="replace").strip()
        tail = "：" + said.splitlines()[-1][:200] if said else ""
        need(done.returncode == 0, "退出码 %d%s" % (done.returncode, tail))

    def on_screen(self, words):
        """The last way out when Docker is not there: one line on this Mac's own screen."""
        subprocess.run(["/usr/bin/osascript", "-e", "on run a", "-e", "display notification (item 1 of a) with title \"Agent-Infra\"", "-e", "end run", words[:180]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


# ---- what is known from tick to tick
def load(path, plain):
    return json.loads(path.read_bytes()) if path.exists() else plain


def store(path, row):
    temp = path.with_name("."+path.name)
    temp.unlink(missing_ok=True)
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as out:
        json.dump(row, out, ensure_ascii=False, sort_keys=True)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    os.replace(temp, path)


def authority(s):
    row = json.loads(s.cold["read"](s.state/"authority.json"))
    need(set(row) == {"go", "mode", "tries", "not_after"} and re.fullmatch("msg_[0-9a-f]{12}", row["go"]) and row["mode"] in ("watch", "recover") and row["tries"] in (1, 2) and type(row["not_after"]) is int, "authority.json 不是给这个程序的授权")
    return row


def well(s):
    """None if all is well, or else what is not. No question goes to NODEB here."""
    try:
        fences = s.fences()
        need(not fences, "立着停止或暂停："+"、".join(sorted(fences)))
        seen = s.host_do("mac", "look")
        need(seen["engine"] and all(box["running"] for box in seen["boxes"].values()), "Mac 有容器没在跑")
        need(seen["gateway"]["pid"] and seen["tls"]["pid"], "Mac 有中继没在跑")
        now = s.reading()
        need(0 <= time.time()-now["observed_at"] <= FRESH and now["schedd"] and now["sites"], "监督器读不到两站")
        need(s.supervisor_pid(), "监督器没在跑")
        need((s.cold["agent"]() or (0,))[0], "续期程序没在跑")
        return None
    except FAILURES as error:
        return why(error)


def known(boot):
    """An empty or odd boot id is no answer. It must never pass for another one."""
    need(type(boot["id"]) is str and re.fullmatch("[0-9A-Za-z-]+", boot["id"]) and type(boot["at"]) is int, "读回的开机编号是空的或不成样子")
    return boot


def moved(s, good, ask_nodeb):
    """Which machine has another boot id than when all was well: {"mac": {"id", "at"}, …}, and which did not answer. A silent machine has not moved as far as we know."""
    out, silent = {}, []
    asks = {"mac": s.mac_boot, "guest": s.guest_boot, "nodeb": lambda: s.host_do("nodeb", "look")["boot"]}
    for name, ask in asks.items():
        if name != "nodeb" or ask_nodeb:
            try:
                boot = known(ask())
                if boot["id"] != good["boots"][name]:
                    out[name] = boot
            except FAILURES:
                silent.append(name)
    return out, silent


def evidence(s, st, good, now, ask_nodeb):
    """The one proof of a restart, for the timer and by hand: another boot id than when all was well. It goes into the case. Returns (what has moved, who was silent)."""
    what, silent = moved(s, good, ask_nodeb)
    if what:
        st["case"] = st["case"] or {"since": now, "tries": 0, "state": "waiting", "why": "", "what": {}}
        st["case"]["what"].update(what)
    return what, silent


def compare(old, new):
    """(what is lost, what came on top) between the last good reading and now."""
    lost, more = [], []
    before, now = old["history"], new["history"]        # newest first
    if len(now) < len(before) or now[len(now)-len(before):] != before:
        lost.append("历史原有 %d 条，现在 %d 条或内容不同" % (len(before), len(now)))
    else:
        more += [row[0] for row in now[:len(now)-len(before)]]
    for name in ("journal", "ready"):
        gone = sorted(set(old[name])-set(new[name]))
        lost += ["%s 少了 %s" % (name, "、".join(gone[:5]))] if gone else []
        more += sorted(set(new[name])-set(old[name]))
    for run, files in old["runs"].items():
        if run not in new["runs"] or set(files)-set(new["runs"][run]):
            lost.append("运行目录 "+run)
    more += sorted(set(new["runs"])-set(old["runs"]))
    known = {row[0] for row in now} | {row[0] for row in new["queue"]}
    lost += ["作业不见了 "+row[0] for row in old["queue"] if row[0] not in known]
    return lost, more


def said(raw):
    """What a mark says, or nothing if that cannot be told."""
    try:
        row = json.loads(raw)
        return row if type(row) is dict else {}
    except (ValueError, TypeError):
        return {}


def judge(s, since, order_go, case):
    """Every pause and stop that is there has to be this restart's own. Returns the stops that may be put aside at the end, with the bytes that were judged."""
    aside, marks = [], s.marks()
    for name in ("relays", "identities"):
        need(name not in marks, "有人停了%s，不是重启造成的" % {"relays": "中继", "identities": "身份"}[name], Person)
    need(all(raw is not None for _, raw in marks.values()), "停止标记或暂停在那里，却读不出", Person)
    if "pause" in marks:                                 # ours is on file before it stands, with the order and the boot ids of this very restart
        need(case.get("pause") and marks["pause"][1] == case["pause"].encode(), "有一张不是这次恢复立的 ROTATION-PAUSE：续期断在半路，或有人立了暂停", Person)
    if "supervisor" in marks:
        row = said(marks["supervisor"][1])
        need(set(row) == {"reason", "utc", "generation"} and type(row["utc"]) is int and row["utc"] >= since and row["reason"] in OWN, "监督器的 STOP 不是这次重启留下的", Person)
        aside.append(marks["supervisor"])
    if "entry" in marks:
        row = said(marks["entry"][1])
        need(set(row) == {"generation", "authority", "closed_at", "reason"} and type(row["closed_at"]) is int and row["closed_at"] >= since and row["authority"] == order_go, "入口的 STOP 不是这次重启留下的", Person)
        aside.append(marks["entry"])
    return aside


def only(s, aside, pause):
    """Asked again before anything is opened: exactly the marks that were judged are there, byte for byte."""
    now = sorted((str(path), raw) for path, raw in s.marks().values())
    need(now == sorted((str(path), raw) for path, raw in [*aside, (s.sup/"ROTATION-PAUSE", pause)]), "停止标记或暂停在恢复途中多了、少了或被换过，没有动它们", Person)


def put_aside(path, raw, name):
    """Moved in one step, and then looked at: if it is not the one that was judged it goes back."""
    away = path.with_name(name)

    def same(where):
        try:
            return where.read_bytes() == raw
        except OSError:
            return False
    need(not os.path.lexists(away) and same(path), path.name+" 和判断时的不是同一份，或读不出，没有动它", Person)
    os.rename(path, away)
    if not same(away):
        os.link(away, path)
        os.unlink(away)
        raise Person(path.name+" 刚被人换过，已放回去")


# ---- the live program's own exclusion
def grip(s, entry, queue, signing):
    """The live switch-over signs under "native" and then "tls", and cuts under both and the queue's lock. Short jobs are handed out under the queue's lock and their own. While these four are held nothing of that is under way, and nothing of it can begin."""
    until, later = time.monotonic()+12, s.cold["Later"]
    for stack, path in ((queue, s.home/"supervisor/queue-mutation.lock"), (entry, s.sup/"eval-declared/drive.lock")):
        stack.callback(os.close, s.cold["lock"](path, until))
    for name in ("native", "tls"):
        try:
            signing.enter_context(s.w["single_operator"](name))
        except BlockingIOError:
            raise later("续期程序正在签发或换批，等它做完") from None


def sound(s, case, since):
    """With those locks held. No mark of anybody else, and no switch-over that broke off. It only reads. Returns the stops to put aside, and the batch in force."""
    aside, last = judge(s, since, s.order["go"], case), s.cold["newest"]()
    torn = []
    for path in s.cold["BATCHES"].glob("b*/a2-hot-attempt.json"):
        where = path.parent
        whole = (where/"a2-hot-cut-complete.json").exists() and (where/"activation.json").exists() or (where/"a2-hot-rollback-verified.json").exists()
        if not whole and (where.name == last["batch"] or json.loads(path.read_bytes())["at"] > last["activated_at"]):
            torn.append(where.name)
    need(not torn, "有一次续期断在换批的半路："+"、".join(sorted(torn)), Person)
    return aside, last


def close(s, go, case, save):
    """Only after `sound`, under the locks of `grip`. The pause keeps the entry and the supervisor closed whatever else happens; the renewal program is taken away before it can fail."""
    if not os.path.lexists(s.sup/"ROTATION-PAUSE"):
        if not case.get("pause"):
            case["pause"] = s.cold["encode"]({"reason": "reboot", "go": go, "at": int(time.time()), "boots": {name: boot["id"] for name, boot in case["what"].items()}}).decode()
            save()                                      # on file before it stands: that is how it is told from anybody else's
        try:
            s.cold["claim"](case["pause"].encode())
        except s.cold["Stop"] as error:
            raise Person(str(error)) from None
    away(s)


def away(s):
    if s.cold["agent"]() is not None:
        subprocess.run(["/bin/launchctl", "bootout", "gui/%d/%s" % (os.getuid(), s.cold["AGENT"])], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        s.cold["patiently"](20, "续期程序撤不下来", lambda: s.cold["agent"]() is None)


def shut_door(s, go, good, case, save):
    """For the timer, at once and again on every tick: the entry is closed and the renewal program away, whatever it is still waiting for. Refused means that nothing was touched."""
    with contextlib.ExitStack() as held:
        s.program()
        grip(s, held, held, held)
        sound(s, case, earliest(good, case["what"]))
        close(s, go, case, save)


# ---- the recovery
def queue_pins(s, plan, policy):
    """The queue has a new address and start time after its container restarted. It is the same queue if name, identity, network place and its own address file agree."""
    ad, = json.loads(s.inside("cm", "/usr/bin/condor_status", "-schedd", "-json", "-attributes", "Name,MyAddress,DaemonStartTime,AuthenticatedIdentity"))
    file = s.run([*s.docker, "container", "exec", "--user", "0:0", plan["submit_container_id"], "/bin/cat", s.inside("submit", "/usr/bin/condor_config_val", "SCHEDD_ADDRESS_FILE").strip()])
    need(ad["Name"] == "submit@submit" and ad["AuthenticatedIdentity"] == plan["schedd_subject"] and re.fullmatch(r"<@@POOL_SUBMIT_REGEX@@:19619\?[A-Za-z0-9:.;_,%+?&=@/-]+>", ad["MyAddress"]) and "CCBID" not in ad["MyAddress"]
         and file.splitlines()[0].strip() == ad["MyAddress"] and type(ad["DaemonStartTime"]) is int and 0 < ad["DaemonStartTime"] <= time.time()+3, "应答的队列不是登记的那个，或还没起好")
    return {**plan, "schedd_address": ad["MyAddress"], "schedd_start": ad["DaemonStartTime"]}, {**policy, "schedd_address_sha256": digest(file.encode())}


def station_pins(s, plan):
    """The same for the two execution stations. A new address is taken only from the right machine under the right identity, closed and idle."""
    rows = json.loads(s.inside("cm", "/usr/bin/condor_status", "-json", "-attributes", "Name,Machine,State,Activity,@@NAMESPACE_UPPER@@Admission,AuthenticatedIdentity,LastHeardFrom,DaemonStartTime,MyAddress"))
    out = {**plan, "sites": {}}
    for site, (machine, subject, place) in STATIONS.items():
        found = [row for row in rows if row["Name"] == "slot1@"+machine]
        need(len(found) == 1, site+" 没有报到")
        row, = found
        need(row["Machine"] == machine and row["AuthenticatedIdentity"] == subject and re.fullmatch(r"<@@POOL_IPV4_PREFIX_REGEX@@"+re.escape(place)+r":19620\?[A-Za-z0-9:.;_,%+?&=@/-]+>", row["MyAddress"]) and "CCBID" not in row["MyAddress"]
             and (row["State"], row["Activity"], row["@@NAMESPACE_UPPER@@Admission"]) == ("Unclaimed", "Idle", False) and 0 <= time.time()-row["LastHeardFrom"] < 45, site+" 不是关着、空闲、刚报到的样子")
        out["sites"][site] = {**plan["sites"][site], "address": row["MyAddress"], "daemon_start": row["DaemonStartTime"]}
    return out


def settled(s, prod, site):
    """Nothing runs in the station but its own programs, and its gates are shut. Just after its start it does not answer yet, and then its own benchmark runs: that was over 36 and 42 seconds after the start on the two stations."""
    until = time.monotonic()+START
    while True:
        try:
            s.cold["quiet"](prod, (site,))
            return s.cold["shut"](prod, (site,))
        except FAILURES:
            if time.monotonic() >= until:
                raise
        time.sleep(2)


def resting(s, last, good):
    """No job, no ticket that was not closed, nothing missing from the ledger, both stations idle. It only asks, and it asks the supervisor's papers, not the supervisor. Returns the ledger, and what came on top."""
    m, now = s.cold, s.ledger()
    need(not now["queue"], "队列里有 %d 个作业" % len(now["queue"]), Under)
    prod = m["production"](s.w, {"go": s.order["go"], "not_after": int(time.time())+120, "ep_containers": s.order["ep_containers"]}, last["batch"], {}, m["BATCHES"], int(time.time())+1800)[1]
    seen = {site: s.host_do(site, "look") for site in STATIONS}
    try:
        need(prod.supervisor.pending() is None, "有一张短票没收尾")
        m["tickets"](s.contract, prod.supervisor, seen["nodeb"].get("long_empty", ()))
        m["undeveloped"](prod.supervisor)
    except FAILURES as error:
        raise Person("重启前"+why(error)+"，要人按收尾步骤处理") from None
    lost, more = compare(good["ledger"], now)
    need(not lost, "账本和重启前比少了东西："+"；".join(lost[:5]), Person)
    for site in STATIONS:
        need(seen[site]["engine"], site+" 的 Docker 没起来")
        if seen[site]["boxes"]["ep"]["running"]:        # one that the restart took away runs nothing
            try:
                settled(s, prod, site)
            except m["Later"] as error:
                raise Under(str(error)) from None
        else:                                           # it cannot say how many slots it has, but it was made with the third or without it
            (m["FEWER"].discard if seen[site]["boxes"]["ep"]["dev"] else m["FEWER"].add)(site)
    sites_fit(s, prod, seen)
    return now, more


def sites_fit(s, prod, seen):
    """The questions that would otherwise stop it half-way, asked while nothing is changed yet. They are asked again on the way. What can only be asked there needs something that this makes: a station that the restart took away has to run
    again, a new address and an idle station have to be told under the new identity, and the relays, the brokers, the supervisor and the renewal program have to say themselves that they took it over."""
    m, law, brokers = s.cold, s.law(), {}
    s.hot.check_native_recovery(prod)
    for site in STATIONS:
        need(not seen[site]["stop"], site+" 的中继立着停止标记")
        need(all(box["running"] or box["status"] in ("exited", "created") for box in seen[site]["boxes"].values()), site+" 有容器起不了")
    gates = seen["nodeb"]["gates"]
    need(gates and all(gates.values()), "NODEB 有闸门没关："+"、".join(name for name, ok in gates.items() if not ok))
    m["patiently"](90, "队列没有报到", lambda: queue_pins(s, s.plan(), json.loads(m["read"](s.legacy/"live-policy.json"))))
    m["moved"](m["free"]())
    for site in STATIONS:
        brokers[site] = seen["nodeb"]["broker"]["pid"] if site == "nodeb" else s.guest_broker()
        m["broker"](site, "b000000", int(time.time())+2900, {**law, "short_broker_pids": brokers}, True, s.rebind, s.contract)


def recover(s, go, good, case, note, save):
    """One try. Returns what it did, or raises. First every question, under the locks; until all are answered nothing is touched. From then on everything is closed until the last three steps."""
    m, begun, limit = s.cold, time.time(), int(time.time())+WHOLE
    s.program()
    w, hot, rebind, contract, order = s.w, s.hot, s.rebind, s.contract, s.order
    with contextlib.ExitStack() as entry, contextlib.ExitStack() as queue, contextlib.ExitStack() as window, contextlib.ExitStack() as signing:
        grip(s, entry, queue, signing)
        aside, last = sound(s, case, earliest(good, case["what"]))
        now, more = resting(s, last, good)
        note("暂停和停止标记都是这次重启的，没有换批在进行，队列空，票都收尾，两站空闲")
        close(s, go, case, save)
        s.changed = True                                # from here on a failure closes everything again
        ours = case["pause"].encode()
        try:
            window.enter_context(w["single_operator"]("rotation-window"))      # a renewal program holds this one for as long as it runs
        except BlockingIOError:
            raise No("续期程序撤了，却还有一个在跑") from None
        signing.close()                                 # signing takes these two itself
        room = s.retry/("a2-reboot-%s-%s" % (go, time.strftime("%m%dT%H%M%S", time.gmtime())))
        room.mkdir(mode=0o700)
        keep = lambda name, row: m["swap"](room/name, m["encode"](row))
        # the supervisor reads its plan only at its start: it has to be away before the plan changes
        if s.supervisor_pid():
            subprocess.run(["/bin/launchctl", "kill", "SIGTERM", "gui/%d/%s" % (os.getuid(), s.supervisor_label())], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True)
            m["patiently"](30, "监督器退不下来", lambda: not s.supervisor_pid())
        plan_at, policy_at = s.sup/"plan.json", s.legacy/"live-policy.json"
        plan, policy = s.plan(), json.loads(m["read"](policy_at))
        for name, row in (("prior-plan.json", plan), ("prior-live-policy.json", policy), ("prior-hot-runtime.json", s.law())):
            keep(name, row)
        plan, policy = m["patiently"](90, "队列没有报到", lambda: queue_pins(s, plan, policy))
        hot.put(plan_at, plan, replace=True)
        hot.put(policy_at, policy, replace=True)
        request = {"go": go, "not_after": limit, "ep_containers": order["ep_containers"]}
        prod = m["production"](w, request, last["batch"], {}, m["BATCHES"], int(time.time())+1800)[1]
        hot.check_native_recovery(prod)
        s.fence.NativeGate(prod, limit).close(room)
        note("原生入口已关，队列现在的地址已登记")
        before, now = now, s.ledger()                   # once more, now that nobody can write to it
        need(not now["queue"], "停监督器的时候进来了 %d 个作业" % len(now["queue"]), Under)
        lost, late = compare(before, now)
        need(not lost, "停下监督器前后账本少了东西："+"；".join(lost[:5]), Person)
        more += late
        keep("before.json", {"last_good": good, "now": now, "more": more})
        note("队列空，历史 %d 条，和重启前一样%s" % (len(now["history"]), "，另有 %d 项是重启前几分钟新添的" % len(more) if more else ""))
        # containers and gateways, then a new batch, then the TLS relays
        with ThreadPoolExecutor(2) as pool:
            jobs = {site: pool.submit(s.host_do, site, "up", None, 240) for site in STATIONS}
            seen = {site: job.result() for site, job in jobs.items()}
        keep("up.json", seen)
        note("容器和网关在：Mac 新起 %s，NODEB 新起 %s" % tuple("、".join(seen[site]["started"]) or "无" for site in ("mac", "nodeb")))
        due = int(time.time())
        batch = w["batch_name"](due)
        where = m["BATCHES"]/batch
        w["stage"](where, {**order, "go": go, "not_after": w["INFRASTRUCTURE_CEILING"]}, last["batch"], due)
        _, release, review, pair, ready, _ = w["controller"]()["staged"](batch)
        end, lease = ready["common_not_after"], ready["common_not_after"]-m["SHORT"]
        note("新批 %s 已签，到期 %s" % (batch, clock(end)))
        prod = m["production"](w, request, batch, release, where, lease)[1]
        hot.check_native_recovery(prod)
        law = s.law()
        fresh = {"batch": batch, "pair": pair, "issued_at": release["not_before"], "transport_end": end-60}
        for site in ("nodeb", "mac"):                    # NODEB listens, the Mac calls
            if not seen[site]["tls"]["pid"]:
                seen[site] = s.host_do(site, "tls", fresh, 130)
        law = {**law, "gateway_pids": {site: seen[site]["gateway"]["pid"] for site in STATIONS}, "tls_pids": {site: seen[site]["tls"]["pid"] for site in STATIONS}}
        q = {**fresh, "end": limit, "code": law["code"], "return_by": law["locator_until"], "gateway_pids": law["gateway_pids"], "tls_pids": law["tls_pids"], "runs": m["RUNS"]}
        with w["single_operator"]("native"), w["single_operator"]("tls"):
            keep("batch.json", {"batch": batch, "lease": lease, "until": end})
            for site, row in m["ends"]("select", q, contract).items():      # a relay that was started above has this batch already, one that ran on takes it now
                keep("pointer-"+site+".json", row)
            hot.await_contexts(q, batch, [batch])
            note("两端中继都在新批上")
            hot.deliver_native(prod, batch, release, review, where)
            keep("native.json", m["patiently"](90, "两站还不认新身份", lambda: hot.native_permissions(prod)))
            plan = m["patiently"](180, "两站没有回来", lambda: station_pins(s, plan))
            hot.put(plan_at, plan, replace=True)
            prod = m["production"](w, request, batch, release, where, lease)[1]
            hot.check_native_recovery(prod)
            m["patiently"](60, "两站不空闲", lambda: m["idle"](prod.supervisor) or True)
            for site in STATIONS:
                settled(s, prod, site)
            note("两站新身份已认，都关着、空闲")
            pids = {}
            for site in ("nodeb", "mac"):
                was = s.host_do("nodeb", "look")["broker"]["pid"] if site == "nodeb" else s.guest_broker()
                pids[site] = m["broker"](site, batch, lease, {**law, "short_broker_pids": {**law["short_broker_pids"], site: was}}, False, rebind, contract)["pid"]
            note("两端 broker 已起，到 "+clock(lease))
            runtime = m["encode"]({**law, "short_broker_pids": pids})
            m["swap"](s.sup/"a2/hot-runtime.json", runtime)
            hot.put(plan_at, hot.update_supervisor_plan(prod, lease, good["open"]), replace=True)
            hot.put_whole(where/"activation.json", {"generation": contract.GENERATION, "change_ref": contract.CHANGE, "go": go, "batch": batch, "common_not_after": end, "renew_at": end-1200, "transport_stop": end-60,
                                                    "activated_at": int(time.time()), "hot": True})
        new = m["free"]()
        m["successor"](new, go, batch, runtime, order)
        note("期限和新批已登记，续期程序 "+new.name)
        # from here on it opens again, one after the other. The pause is the last to go
        only(s, aside, ours)
        for path, raw in aside:
            put_aside(path, raw, "STOP.archived-%s-%s" % (go, room.name[-11:]))
        at = int(time.time())
        s.supervisor_on()
        reads = lambda: s.supervisor_pid() and s.reading()["observed_at"] >= at and {k: v["lease_end"] for k, v in s.reading()["sites"].items()} == {site: lease for site in STATIONS}
        m["patiently"](60, "监督器读不到两站", reads)
        gate = s.fence.NativeGate(prod, limit)
        only(s, [], ours)
        if good["open"]:
            hot.reopen_native(gate, gate.entry["N"].OPEN)
        note("监督器读到两站，原生入口%s，暂停还在" % ("按原文打开" if good["open"] else "重启前就关着，不打开"))
        need(s.ledger() == now, "恢复过程中账本变了")
        window.close()                                  # the new renewal program takes both of these itself
        queue.close()
        m["swap"](room/"agent.plist", m["PLIST"].read_bytes())
        m["agent_on"](m["moved"](new))
        mark = new/("release/continuity/window-"+go)

        def taken():
            need(not os.path.lexists(mark/"FAILED.json"), "新的续期程序自己记了失败")
            return (mark/"resident-controller-started.json").is_file() and (m["agent"]() or (0,))[0]
        m["patiently"](90, "新的续期程序没有接手", taken)
        only(s, [], ours)
        try:
            m["lift"](ours, room)
        except m["Unsure"] as error:
            raise Person(str(error)) from None
        checks = m["patiently"](90, "健康没有全绿", lambda: s.green(good["open"]))
        m["whole"](m["ends"]("look", q, contract), q, batch, end)
        final = s.ledger()
        need(final["history"][-len(now["history"]):] == now["history"] if now["history"] else True, "最后核对时历史变了")
        note("七项健康全绿，队列、历史、运行目录和重启前一致")
        row = {"batch": batch, "until": end, "renewal": new.name, "checks": checks, "history": len(final["history"]), "more": more, "seconds": int(time.time()-begun), "room": room.name}
        keep("done.json", row)
        return row


def shut_again(s, go, case, save):
    """After a try that had begun to change things and did not end well. The pause may be gone already and the gate open again: put both back, and say what could not be read back. A pause of somebody else's stays and does the same."""
    said = []
    try:
        if os.path.lexists(s.sup/"ROTATION-PAUSE"):
            away(s)
        else:
            close(s, go, case, save)
    except FAILURES as error:
        said.append("暂停或续期程序："+why(error))
    try:
        limit = int(time.time())+60
        prod = s.cold["production"](s.w, {"go": go, "not_after": limit, "ep_containers": s.order["ep_containers"]}, s.cold["newest"]()["batch"], {}, s.cold["BATCHES"], int(time.time())+1800)[1]
        s.fence.NativeGate(prod, limit).close(s.state)
    except FAILURES as error:
        said.append("原生入口没有读回关闭："+why(error))
    return "；".join(said)


def attempt(s, go, good, case, note, save):
    """(state, words): done, person, under, busy, or failed. A refusal has touched nothing, so nothing is closed after it either."""
    s.changed = False
    try:
        row = recover(s, go, good, case, note, save)
        return "done", "批次 %s，到期 %s，续期程序 %s，用时 %d 秒" % (row["batch"], clock(row["until"]), row["renewal"], row["seconds"])
    except FAILURES as error:
        store(s.state/"last-stack.json", {"at": int(time.time()), "kind": type(error).__name__, "stack": [[f.filename, f.lineno, f.name] for f in traceback.extract_tb(error.__traceback__)]})
        left = shut_again(s, go, case, save) if s.changed else ""
        kind = "person" if isinstance(error, Person) else "under" if isinstance(error, Under) else "busy" if isinstance(error, s.cold["Later"]) and not s.changed else "failed"
        return kind, why(error)+("。"+left if left else "")


def earliest(good, what):
    """A stop counts as left behind by the restart if it is younger than the last good reading and not much older than the restart."""
    return max([good["at"]]+([min(boot["at"] for boot in what.values())-900] if what else []))


def remember(s, now, old=None):
    """The last good reading. NODEB is asked for its boot once a day, or after a recovery."""
    boots = {"mac": known(s.mac_boot())["id"], "guest": known(s.guest_boot())["id"]}
    if old and now-old["nodeb_at"] < 86400:
        boots["nodeb"], at = old["boots"]["nodeb"], old["nodeb_at"]
    else:
        boots["nodeb"], at = known(s.host_do("nodeb", "look")["boot"])["id"], now
    facts = {"ep": s.law()["ep_containers"]["nodeb"], "code": s.law()["code"], "wait": 900}
    if (old or {}).get("facts") != facts or at == now:      # NODEB's own boot unit has nobody to ask, so what it needs lies there already
        s.host_do("nodeb", "note", {"facts": facts})
    store(s.state/"last-good.json", {"at": now, "boots": boots, "nodeb_at": at, "open": s.gate_open(), "ledger": s.ledger(), "facts": facts})


def call(s, case, now):
    """An alert that has to be up is sent again every tick; it goes away by itself 15 minutes after the last one."""
    words = "机器重启后没有恢复，统一入口关着。"+case["why"]
    try:
        s.post(True, words, case["since"])
        case["called"] = now
    except FAILURES as error:
        case["call_error"] = why(error)
        case.setdefault("call_failed", now)
        if not case.get("called") and not case.get("shown") and now-case["call_failed"] >= 600:
            case["shown"] = now                         # written down first by the caller's store; once for one restart
            s.on_screen(words)


def afterwards(s, case, now):
    """What nothing starts at a boot by itself and does not belong to the pool. Each is asked for once, and can be asked for twice without harm. One that fails is told, it does not undo the recovery."""
    out, phase = {}, s.phase()
    for row in load(HERE/"after-boot.json", []):
        hosts = row["host"] if isinstance(row["host"], list) else [row["host"]]
        if row["phase"] in ("any", phase) and any(host in case["what"] for host in hosts):
            target = row["host"] if isinstance(row["host"], str) else hosts[0]
            try:
                s.order_to(target, row["argv"], row["timeout"])
                out[row["id"]] = "ok"
            except FAILURES as error:
                out[row["id"]] = why(error)
    bad = {name: words for name, words in out.items() if words != "ok"}
    if bad:
        with contextlib.suppress(*FAILURES):
            s.post(True, "机器重启后池子已恢复，但这几件没起来："+"；".join("%s %s" % one for one in bad.items()), now)
    return out


def settle(s, st, words):
    """A restart that is over goes into the log, and its alert away."""
    case = st["case"]
    case["afterwards"] = afterwards(s, case, int(time.time()))
    with open(s.state/"cases.log", "a") as out:
        out.write(json.dumps({**case, "over": words, "at": int(time.time())}, ensure_ascii=False, sort_keys=True)+"\n")
    st["case"] = None
    if case.get("called") and all(value == "ok" for value in case["afterwards"].values()):
        try:
            s.post(False, words, case["since"])
        except FAILURES:
            pass                                        # it goes away by itself


def look(s):
    """(what the guest is, why that cannot be told): only what two looks in a row have said. That it is up, or that somebody is at it, needs no second look."""
    was = None
    for _ in range(4):
        try:
            now = s.guest(), ""
        except FAILURES as error:
            now = "", why(error)
        if now[0] in ("up", "coming") or was and now[0] == was[0]:
            return now
        was = now
        time.sleep(AGAIN)
    return "", "每次看到的都不一样"


def guest(s, st, order, now, save):
    """A guest that is surely dead is started again: True. In every other case, and after two of them in a day, it is left to a person."""
    seen, words = look(s)
    if seen in ("up", "coming"):
        return
    st["woken"] = [at for at in st.get("woken", []) if now-at < 86400]
    if seen == "away":
        words = "它停着，启动项也没加载，多半是有人停的"
    elif seen == "dead" and (order["mode"] != "recover" or now >= order["not_after"]):
        words = "它停了，现在的授权不许自动拉起"
    elif seen == "dead" and len(st["woken"]) >= WAKE:
        words = "它停了，一天里已经拉过 %d 次" % WAKE
    if words:
        say("虚拟机："+words+"。没有动它")
        return
    st["woken"].append(now)
    save()                                              # counted before it begins, so that a crash counts too
    try:
        s.wake()
        say("虚拟机：它停了，拉起来了")
    except FAILURES as error:
        say("虚拟机：它停了，第 %d 次没拉起来：%s" % (len(st["woken"]), why(error)))
    return True


def tick(s, now=None):
    now, plain = int(now or time.time()), {"case": None, "asked": 0, "silent": 0}
    st, order, good = {**plain, **load(s.state/"state.json", {})}, authority(s), load(s.state/"last-good.json", None)
    st["bad"], st["at"] = well(s), now
    save = lambda: store(s.state/"state.json", st)
    if st["bad"] is None:                               # whoever has done it
        if st["case"]:
            settle(s, st, "一切正常，已由人恢复")
        remember(s, now, None if st["silent"] else good)
        st.update(asked=0, silent=0)
        save()
        return st
    if guest(s, st, order, now, save):
        return st                                       # Docker may answer and then be restarted once more by Colima. A recovery in that gap would be a try for nothing, so the next tick does it
    if good is None or st["case"] and st["case"]["state"] != "waiting":
        if st["case"]:
            call(s, st["case"], now)
        save()
        return st
    due = st["silent"] < OFTEN or now-st["asked"] >= SELDOM
    _, silent = evidence(s, st, good, now, due)
    if due:
        st.update(asked=now, silent=st["silent"]+1 if "nodeb" in silent else 0)
    case = st["case"]
    save()
    if not case:
        return st                                       # red, but no restart: the health check has its own alerts

    def end(state, words):
        case.update(state=state, why=words, ended=now)

    def leave(calls):
        if calls:
            call(s, case, now)
        save()
        return st
    # the order first; then whose pause and stops there are; then whether a switch-over is under way. Only then is anything touched
    if now >= order["not_after"]:
        end("gave up", "授权已到期 "+clock(order["not_after"]))
        return leave(True)
    if case["tries"] >= order["tries"]:
        end("gave up", "第 %d 次没有写回结果就断了" % case["tries"])
        return leave(True)
    try:
        shut_door(s, order["go"], good, case, save)
        case.pop("held_up", None)
    except FAILURES as error:
        case["why"] = why(error)+"。什么都没动"
        if isinstance(error, Person):
            end("person", case["why"])
        else:                                           # a switch-over or a short job ends by itself within minutes. If it does not, somebody has to know
            case.setdefault("held_up", now)
        return leave(isinstance(error, Person) or now-case["held_up"] >= 600)
    missing = "" if order["mode"] == "watch" else there(s, silent, due)
    under = 0 if missing or order["mode"] == "watch" else s.under()
    if order["mode"] == "watch":
        end("person", "重启过："+"、".join(sorted(case["what"]))+"。授权只到关门和告警")
    elif missing:
        case["why"] = missing
        if now-case["since"] >= WAIT:
            end("gave up", "等了一天，"+missing)
    elif under:
        bridge(s, case, under, now)
        if now-case["since"] >= WAIT:
            end("person", "等了一天，"+case["why"])
    else:
        case["tries"] += 1
        save()                                          # counted before it begins, so that a crash counts too
        begun = time.monotonic()
        state, words = attempt(s, order["go"], good, case, say, save)
        now += int(time.monotonic()-begun)
        if state == "done":
            st["silent"] = 0
            case.update(state="done", why=words, ended=now, recovered={"go": order["go"], "at": now, "guest_before": good["boots"]["guest"]})
            save()
            settle(s, st, words)
            remember(s, now)
        elif state in ("under", "busy"):
            case["tries"] -= 1                              # it came while this began, and nothing was touched
            case["why"] = words
        elif state == "person" or case["tries"] >= order["tries"]:
            end("person" if state == "person" else "gave up", "第 %d 次：%s" % (case["tries"], words))
        else:
            case["why"] = "第 %d 次没成，还剩 %d 次：%s" % (case["tries"], order["tries"]-case["tries"], words)
    if st["case"] and (case["state"] != "waiting" or now-case["since"] >= LATE or case.get("under")):
        call(s, case, now)
    save()
    return st


def bridge(s, case, under, now):
    """Work that was under way when the machine went. Containers and relays come back, so that a job which survived on the other machine can report. Nothing is submitted again: every gate is closed, and a job whose machine is gone stays where it is."""
    words = []
    for site in ("nodeb", "mac"):
        try:
            words += [site+" "+"、".join(s.host_do(site, "up", None, 240)["started"] or ["不用起"])]
        except FAILURES as error:
            words += [site+" 没接上："+why(error)]
    case.update(under=under, why="重启时有 %d 个作业没结束。容器和中继：%s。入口关着，作业不会重投，等它自己结束或由人处理" % (under, "；".join(words)))


def say(words):
    print(clock(time.time())+" "+words, flush=True)


def there(s, silent=(), ask=True):
    """Empty if a recovery can start, or what it waits for. Waiting changes nothing and is no try."""
    try:
        s.guest_boot()
        s.inside("submit", "/usr/bin/condor_q", "-allusers", "-af", "GlobalJobId")
    except FAILURES as error:
        return "Mac 的 Docker 或队列还没起来（"+why(error)[:120]+"）"
    if "nodeb" in silent or not ask:
        return "NODEB 没有应答：没开机、磁盘密码还没输，或要主人在 Tailscale 点一次"
    try:
        seen = s.host_do("nodeb", "look")
        need(seen["engine"], "Docker 没起来")
        need(not seen["busy"], "它自己的开机单元还在做")
    except FAILURES as error:
        return "NODEB 还不能用（"+why(error)[:120]+"）"
    return ""


def loaded():
    done = subprocess.run(["/bin/launchctl", "print", "gui/%d/%s" % (os.getuid(), one("*.@@NAMESPACE@@.reboot-watch.plist").stem)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
    need(done.returncode == 0 or done.returncode == 113 and b"Could not find service" in done.stderr, "launchctl 说不清这个启动项在不在")
    return done.returncode == 0


PAUSED = "立着停止或暂停：pause"


def looked(st, good, now):
    """It has looked for itself and found all well. While the installer still holds the pause, that pause may be all that it finds; the first good reading, and the word to NODEB's boot unit, then come by themselves within 5 minutes after the pause is gone."""
    return now-600 < st.get("at", 0) and st.get("case") is None and (st.get("bad", "?") is None and bool(good) or st.get("bad") == PAUSED)


def agent(what):
    """For the installer. Each of them may be asked again."""
    gui, plist = "gui/%d" % os.getuid(), one("*.@@NAMESPACE@@.reboot-watch.plist") if what != "gone" or list((Path(os.path.expanduser("~"))/"Library/LaunchAgents").glob("*.@@NAMESPACE@@.reboot-watch.plist")) else None
    if what == "gone":
        return plist is None or not loaded()
    if what == "on" and not loaded():
        need(subprocess.run(["/bin/launchctl", "bootstrap", gui, str(plist)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30).returncode == 0, "启动项加载不上")
    if what == "off" and loaded():
        subprocess.run(["/bin/launchctl", "bootout", gui+"/"+plist.stem], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        COLD["patiently"](20, "启动项撤不下来", lambda: not loaded())
    if what == "seen":
        COLD["patiently"](150, "它还没有看过一次，或看到的不是一切正常", lambda: loaded() and looked(load(HERE/"state.json", {}), load(HERE/"last-good.json", None), time.time()))
    return True


def main(args):
    if len(args) == 2 and args[0] == "agent" and args[1] in ("on", "off", "seen", "gone"):
        return 0 if agent(args[1]) else 1
    need(args in (["tick"], ["check"], ["facts"], ["forget"]) or len(args) == 3 and args[:2] == ["recover", "--go"] and re.fullmatch("msg_[0-9a-f]{12}", args[2]), __doc__)
    s = Site()
    if args == ["facts"]:
        law = s.law()
        print(json.dumps({"ep": law["ep_containers"]["nodeb"], "code": law["code"], "wait": 900}, sort_keys=True))
        return 0
    fd = os.open(s.state/"lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("另一次还在跑")
        return 0 if args == ["tick"] else 1
    good = load(s.state/"last-good.json", None)
    if args == ["tick"]:
        st = tick(s)
        print(json.dumps({"at": clock(st["at"]), "bad": st["bad"], "case": st["case"]}, ensure_ascii=False, sort_keys=True))
        return 0
    if args == ["forget"]:
        st = load(s.state/"state.json", {})
        need(st.get("case") and st["case"]["state"] != "waiting", "没有等人处理的重启")
        settle(s, st, "已由人处理")
        store(s.state/"state.json", st)
        return 0
    if args == ["check"]:
        what = moved(s, good, True)[0] if good else {}
        print(json.dumps({"bad": well(s), "last_good": good and clock(good["at"]), "moved": what, "fences": s.fences(), "waits_for": there(s), "ledger": good and dict(zip(("lost", "more"), compare(good["ledger"], s.ledger())))},
                         ensure_ascii=False, indent=1, sort_keys=True))
        return 0
    return by_hand(s, args[2], good)


def by_hand(s, go, good, now=None):
    """The same proof as the timer, and then the same way. No restart: nothing happens."""
    now, order = int(now or time.time()), authority(s)
    need(good, "没有重启前的记录可比，见 docs/REBOOT.md")
    need(now < order["not_after"], "授权已到期 "+clock(order["not_after"]))
    st = {"case": None, "asked": 0, "silent": 0, **load(s.state/"state.json", {})}
    what, silent = evidence(s, st, good, now, True)
    need(not silent, "、".join(silent)+" 没有应答，说不清哪台重启过")
    need(what, "三个开机编号都和一切正常时一样，没有机器重启过，什么都没动")
    save = lambda: store(s.state/"state.json", st)
    save()
    state, words = attempt(s, go, good, st["case"], say, save)
    print(words, file=sys.stdout if state == "done" else sys.stderr)
    save()
    return 0 if state == "done" else 3 if s.changed else 1


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except FAILURES as error:
        print("没有开始："+why(error), file=sys.stderr)
        sys.exit(1)
