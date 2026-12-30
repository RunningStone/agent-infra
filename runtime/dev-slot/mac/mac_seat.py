"""The development seat of the Mac: the @@DEVSLOT_OWNER@@ Runner that is there already, written into the ledger of the Mac.

    mac_seat.py see | start | started | stop | stopped   the installation and its way back: our row in the ledger and the launchd entry
    mac_seat.py tick                                      one look, every 20 seconds by launchd
    mac_seat.py on | off | ready                          the steps of the hand-over; `on` and `ready` only check
    mac_seat.py tell                                      send @@REMOTE_NODE@@ its copy of the switch now; the looks repeat it every five minutes
    mac_seat.py show                                      what it sees now
    withheld()                                            for the general jobs: what a running @@DEVSLOT_OWNER@@ task may still take

During the trial it keeps the row and does nothing else: no call to the platform, the Runner claims as ever. After the hand-over the gate of the
platform (/api/runners/development-slots/mac) is shut after 30 minutes without work and opened when there is work. A shut gate has an end of its
own and is renewed at every look, so if this program is gone, the Runner claims again by itself. There is one Runner with one identity on both
sides of the gate, so no task can be claimed twice.

Whoever opens a gate that we shut asks Seat.judged() first, also after an error. After the hand-over it may be opened when the general jobs of the Mac
have given everything back, or when both fit below the protected share. On the way back and in the trial only when everything is given back: seen in the
ledger and in the list of containers, never guessed from the time. What cannot be seen counts as held. `off` and `stop` refuse until then.
Nothing here sends a signal to a process or restarts the Runner; of Docker it only reads the list of containers."""
import contextlib
import fcntl
import functools
import importlib.util
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
NAME, OWNER, FULL = "@@DEV_WORKLOAD_PREFIX@@-mac", "@@DEVSLOT_OWNER@@", {"cpus": 4.0, "memory_mib": 6144}
LABEL = "local.%s.@@NAMESPACE@@.dev-slot-mac" % pwd.getpwuid(os.getuid()).pw_name
COUNTS = ("residentActiveTasks", "dedicatedActiveTasks", "residentWaitingTasks", "anyWaitingTasks")


class Refused(RuntimeError):
    """Not as it has to be; nothing was changed."""


class NoGate(Refused):
    """This @@DEVSLOT_OWNER@@ has no gate for the Mac, so nothing can be shut."""


def setting():
    s = json.loads((HERE / "seat.json").read_bytes())
    s["jobs"], s["base"] = Path(s["jobs"]), Path(s["base"])
    s["state"] = s["base"] / "dev-slot-mac/state"
    return s


def module(path):
    about = importlib.util.spec_from_file_location("seat_" + path.stem, path)
    made = importlib.util.module_from_spec(about)
    about.loader.exec_module(made)
    return made


class Book:
    """Our one row in the ledger of the general jobs. Read when it is asked for: a gate that is shut is renewed also when this cannot be read."""
    def __init__(self, s):
        self.jobs = s["jobs"]
        self.want = {"kind": "dev-slot", "owner": OWNER, "cpus": s["cpus"], "memory_mib": s["memory_mib"], "disk_mib": 0, "until": None,
                     "note": "the @@DEVSLOT_OWNER@@ Runner of the Mac, a program without kernel limits: agreed numbers"}

    @functools.cached_property
    def ledger(self):
        return module(self.jobs / "ledger.py")

    @functools.cached_property
    def state(self):
        return os.path.expanduser(json.loads((self.jobs / "settings.json").read_bytes())["state"])

    def row(self):
        return self.ledger.rows(self.state).get(NAME)

    def put(self):
        if self.row() != self.want:
            self.ledger.put(self.state, NAME, self.want)

    def drop(self):
        self.ledger.drop(self.state, NAME, OWNER)


# ---- what can be seen of the Mac -----------------------------------------------------------------------------------------------------------
def call(*words):
    return subprocess.run(words, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)


def in_use(label):
    """(cores, MiB, number of descendants) of a launchd program and everything below it. A program that does not run uses nothing. Raises if unknown."""
    told = call("/bin/launchctl", "list", label)
    if told.returncode == 113:                              # launchd does not know this name
        return 0.0, 0, 0
    if told.returncode:
        raise OSError("launchctl list: %d" % told.returncode)
    pid = [line.split("=")[1].strip(" ;") for line in told.stdout.splitlines() if line.strip().startswith('"PID"')]
    if not pid:
        return 0.0, 0, 0
    table = call("/bin/ps", "-axo", "pid=,ppid=,rss=,pcpu=")
    if table.returncode:
        raise OSError("ps: %d" % table.returncode)
    below, use = {}, {}
    for one, parent, rss, cpu in (line.split() for line in table.stdout.splitlines()):
        below.setdefault(parent, []).append(one)
        use[one] = float(cpu.replace(",", ".")) / 100, int(rss) / 1024
    if pid[0] not in use:
        raise OSError("the Runner ended while we looked")
    mine, todo = [], list(pid)
    while todo:
        one = todo.pop()
        if one not in mine:
            mine.append(one)
            todo += below.get(one, [])
    return sum(use[one][0] for one in mine), int(sum(use[one][1] for one in mine)), len(mine) - 1


def switch(s):
    """The one switch for everything, by the rule of integration/phase.py. None: not there, not readable or not in its form, which means the trial."""
    try:
        told = json.loads((s["base"] / "phase.json").read_text(encoding="utf-8"))
        good = (set(told) == {"schema", "phase", "allow", "changed_at", "go"} and told["schema"] == "agent-infra.phase/1" and told["phase"] in ("trial", "handed-over", "returning")
                and type(told["allow"]) is list and all(type(key) is str and key for key in told["allow"]) and type(told["changed_at"]) is int
                and (type(told["go"]) is str and told["go"] if told["phase"] == "handed-over" else told["go"] is None))
        return told if good else None
    except (OSError, ValueError, TypeError):
        return None


def handed_over(s):
    return (switch(s) or {}).get("phase") == "handed-over"


def withheld():
    """{"cpus", "memory_mib", "busy", "why"}: the agreed share less what the Runner and its tasks use, which is in every reading of the Mac already."""
    share = FULL
    try:
        s = setting()
        share = {"cpus": float(s["cpus"]), "memory_mib": int(s["memory_mib"])}
        cores, mib, below = in_use(s["runner"])
        if not below and not (s["count_idle"] or handed_over(s) and Book(s).row()):
            return {"cpus": 0.0, "memory_mib": 0, "busy": False, "why": "the @@DEVSLOT_OWNER@@ Runner has no task"}
        return {"cpus": round(max(0.0, share["cpus"] - cores), 2), "memory_mib": max(0, share["memory_mib"] - mib), "busy": bool(below),
                "why": "the @@DEVSLOT_OWNER@@ seat, %.1f cores and %d MiB of it in use" % (cores, mib)}
    except Exception as problem:
        return {**share, "busy": True, "why": "the whole @@DEVSLOT_OWNER@@ seat, its use cannot be seen: " + type(problem).__name__}


def mac_is_full(s):
    seen = module(s["jobs"] / "host.py").reading(str(s["base"]))
    return max(seen["cpu_busy"], seen["memory_used"] / seen["memory"]) * 100 >= s["protected_percent"] or seen["pressure"] >= 4


def general_containers(s):
    """Names of the containers of general jobs in any state, also one that has not begun yet. Read only; raises if Docker does not answer."""
    node = module(s["jobs"] / "node.py")
    return set(node.Node(node.setting()).docker("ps", "--all", "--filter", "label=agent-infra.job=1", "--format", "{{.Names}}", timeout=10).decode().split())


def room_for_both(s, jobs):
    """Does the Mac stay below the protected share with the whole share of @@DEVSLOT_OWNER@@ and of these jobs on top of what is used now? What a job uses
    already is counted twice; that errs to the safe side."""
    host, rules = module(s["jobs"] / "host.py"), json.loads((s["jobs"] / "settings.json").read_bytes())
    want = {"disk_mib": 0, **{name: s[name] + sum(row[name] for row in jobs) for name in ("cpus", "memory_mib")}}
    return not host.refusals(want, host.reading(str(s["base"])), {**rules, "disk_floor_gib": 0})


# ---- the gate of the platform --------------------------------------------------------------------------------------------------------------
class Platform:
    """Two addresses of @@DEVSLOT_OWNER@@ on this Mac. The key is a file of its own, readable by us only; it is never shown."""
    def __init__(self, s):
        self.s = s

    def ask(self, method, path, body=None):
        key = self.s["state"] / "platform.key"
        if key.stat().st_mode & 0o077:
            raise Refused("others may read " + key.name)
        request = urllib.request.Request(self.s["platform"] + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": "Bearer " + key.read_text().strip(), "Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=10) as reply:
                return json.loads(reply.read(4 * 2 ** 20))
        except urllib.error.HTTPError as problem:
            if problem.code == 404:
                raise NoGate("@@DEVSLOT_OWNER@@ has no gate for the Mac") from None
            raise Refused("@@DEVSLOT_OWNER@@ answered %d to %s" % (problem.code, method)) from None

    def checked(self, told):
        if not (told.get("id") == self.s["slot"] and told.get("mode") in ("resident", "closed") and "closedUntil" in told and told.get("residentRunnerId")
                and type(told["closedUntil"]) in (int, type(None)) and all(type(told.get(k)) is int and told[k] >= 0 for k in COUNTS)):
            raise Refused("this @@DEVSLOT_OWNER@@ does not have the gate we need")
        return told

    def look(self):
        return self.checked(self.ask("GET", "/api/runners/development-slots/" + self.s["slot"]))

    def move(self, expected, mode, hold=None):
        body = {"expected": expected, "mode": mode, **({"holdSeconds": hold} if mode == "closed" else {})}
        told = self.checked(self.ask("PUT", "/api/runners/development-slots/" + self.s["slot"], body))
        if told["mode"] != mode:
            raise Refused("the gate did not move")
        return told

    def queued_runs(self, runner):
        """Runs that wait for this machine and have no task yet. Also shows that the gate is the one of the Mac's own Runner."""
        mine = [row for row in self.ask("GET", "/api/runners?mine=1") if row.get("id") == runner and row.get("name") == self.s["runner_name"]]
        if len(mine) != 1:
            raise Refused("the gate is not the one of the Mac's Runner")
        return int((mine[0].get("load") or {}).get("queuedRuns", 0))


# ---- one look ------------------------------------------------------------------------------------------------------------------------------
class Seat:
    def __init__(self, s, book=None, platform=None, clock=time.time, use=in_use, full=mac_is_full):
        self.s, self.book, self.platform, self.clock, self.use, self.full = s, book or Book(s), platform or Platform(s), clock, use, full
        self.shut, self.busy, self.waiting, self.unclear, self.foreign, self.copied = (
            s["state"] / name for name in ("shut", "last-work", "waiting", "unclear", "foreign", "copied.json"))

    def save(self, path, text):
        new = path.with_name(path.name + ".new")
        new.write_text(text)
        os.replace(new, path)

    def reopen(self):
        """Back to the way it was before: the Runner claims by itself. Only if we may have shut the gate, and only after the judge; safe to repeat. A
        platform that has no gate any more (404) does not hold up the way back: nothing is borrowed, and a shut gate ends by itself."""
        if self.shut.exists():
            try:
                if self.platform.look()["mode"] == "closed":
                    self.platform.move("closed", "resident")
            except NoGate:
                pass
            self.shut.unlink()

    def idle_since(self, now):
        try:
            return min(now, int(self.busy.read_text()))
        except (OSError, ValueError):
            self.save(self.busy, str(now))                  # the first look after the hand-over: 30 minutes from here
            return now

    def tick(self):
        if handed_over(self.s):
            try:
                return self.steer()
            except Exception:
                with self.judged() as why, contextlib.suppress(Exception):      # the Runner goes on claiming unless somebody borrows its share
                    if why:
                        self.keep_shut(why)
                    else:                                   # never open without our row in the ledger
                        self.book.put()
                        self.reopen()
                raise
        with self.judged() as why:
            if why:
                self.keep_shut(why)
                return "still shut: " + why
            self.book.put()
            self.busy.unlink(missing_ok=True)
            self.reopen()
            self.waiting.unlink(missing_ok=True)
            self.foreign.unlink(missing_ok=True)
        return "trial: written down, the Runner claims as ever"

    def keep_shut(self, why):
        """Shut for another five minutes, and written down for whom. A task that the Runner has already goes on; it only gets no other one. When the
        platform does not answer, also with 404, this fails and our mark stays, so the next look renews again."""
        try:
            gate = self.close(self.platform.look(), self.s["hold_seconds"])
        finally:
            with contextlib.suppress(OSError):              # only words for a person
                self.save(self.waiting, why)
        if gate["residentActiveTasks"]:
            self.book.put()

    @contextlib.contextmanager
    def judged(self):
        """The one judge of every opening: yields "" when the gate may be opened, else for whom it stays shut. worker.lock stays in our hand until the block
        ends, so no general job can begin between the answer and what is done with it. Our own row is in the ledger before the answer is "". A gate that we
        did not shut is not asked about."""
        if not self.shut.exists():
            self.unclear.unlink(missing_ok=True)
            yield ""
            return
        fd = None
        try:
            try:
                fd = os.open(self.s["base"] / "jobs/worker.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    why = self.held(True)
                except BlockingIOError:
                    why = self.held(False)
                if not why:
                    self.book.put()
                self.unclear.unlink(missing_ok=True)
            except Exception as problem:
                why = "Mac 上的通用作业看不清，或账本写不进（%s: %s），当作还占着，要人看" % (type(problem).__name__, str(problem)[:200])
                with contextlib.suppress(OSError):
                    if not self.unclear.exists():           # since when; the general jobs' own program raises the alarm
                        self.save(self.unclear, "%d %s" % (self.clock(), why))
            yield why
        finally:
            if fd is not None:
                os.close(fd)

    def held(self, alone):
        """alone: worker.lock is ours, so no general job is on its way to its start. A row leaves the ledger only after its container is gone. Raises when something cannot be seen."""
        over, ledger = handed_over(self.s), Path(self.book.state) / "ledger.json"
        if not ledger.is_file():
            raise Refused("账本不在：" + str(ledger))
        jobs = {name: row for name, row in self.book.ledger.rows(self.book.state).items() if row["kind"] == "job"}
        if jobs or not alone:
            most = json.loads((self.s["jobs"] / "settings.json").read_bytes())["limits"]
            if not over or not room_for_both(self.s, jobs.values() or [most]):
                return self.who(jobs) + ("，两边一起会超过 Mac 的上限" if over else "")
        odd = general_containers(self.s) - set(jobs)
        if odd:
            raise Refused("账上没有、容器还在：" + "、".join(sorted(odd)))
        return ""

    def who(self, jobs):
        if not jobs:
            return "通用提交正在推作业，占用这会儿看不准，下一次再看"
        last = max((row["until"] or 0) for row in jobs.values())
        left = last - int(self.clock())
        when = "最晚 %s UTC 停，约还要 %d 分钟，停后再清场" % (time.strftime("%m-%d %H:%M", time.gmtime(last)), -(-left // 60)) if left > 0 else "已经到时，正在清场；几分钟后还在就要人看"
        return "Mac 上的通用作业 %s 还没归还，%s" % ("、".join(sorted(jobs)), when)

    def steer(self):
        now, gate = int(self.clock()), self.platform.look()
        work = self.work(gate)
        opened = gate["mode"] == "resident" or gate["closedUntil"] is not None and gate["closedUntil"] <= now
        if not opened and not self.shut.exists():           # our own closing always leaves its mark first
            if not self.foreign.exists():                   # since when; the general jobs' own program raises the alarm
                self.save(self.foreign, str(now))
            raise Refused("the gate is shut, and not by us, or our mark is lost; it is left as it is until somebody has looked or it ends by itself")
        self.foreign.unlink(missing_ok=True)
        if work:
            self.save(self.busy, str(now))
        why = "Mac 的 CPU 或内存已到上限，@@DEVSLOT_OWNER@@ 的任务在排队" if work else ""
        if opened and (work or now - self.idle_since(now) < self.s["idle_minutes"] * 60) or work and (gate["residentActiveTasks"] or not self.full(self.s)):
            with self.judged() as why:
                if not why:
                    return self.open(gate, ("open, " if opened else "opened, ") + ("work" if work else "waiting for work"))
        if why:
            self.save(self.waiting, why)
        else:
            self.waiting.unlink(missing_ok=True)
        gate = self.close(gate, self.s["hold_seconds"])
        if gate["residentActiveTasks"]:                     # the Runner was faster
            self.save(self.busy, str(now))
            with self.judged() as why:
                if not why:
                    return self.open(gate, "open, a task came in between")
            self.book.put()
            self.save(self.waiting, why)
            return "shut, but the task that the Runner has goes on: " + why
        if self.use(self.s["runner"])[2]:
            return "shut, the last processes are ending; the share is still held"
        self.book.drop()
        return "shut: " + why if why else "shut and given back"

    def close(self, before, hold):
        """Shut, and the answer says so: the same Runner, and an end of its own when we asked for it. Anything else is an error, and the caller opens again."""
        if not self.shut.exists():
            self.save(self.shut, "0")                       # written first: whoever finds it knows that the gate may be shut
        gate, now = self.platform.move(before["mode"], "closed", hold), self.clock()
        if gate["residentRunnerId"] != before["residentRunnerId"]:
            raise Refused("the gate belongs to another Runner now")
        if gate["closedUntil"] is None or not now < gate["closedUntil"] <= now + hold + 10:
            raise Refused("the closed gate has no end of its own, or not the one we asked for")
        self.save(self.shut, str(int(now)))                 # when this last went well; the general jobs' own program raises the alarm when it gets old
        return gate

    def work(self, gate):
        return (gate["residentActiveTasks"] + gate["residentWaitingTasks"] + gate["anyWaitingTasks"] + self.platform.queued_runs(gate["residentRunnerId"])) > 0

    def open(self, gate, told):
        """The share is in the ledger before the Runner may claim."""
        self.book.put()
        if gate["mode"] != "resident":
            self.platform.move("closed", "resident")
        self.shut.unlink(missing_ok=True)
        self.waiting.unlink(missing_ok=True)
        return told

    def tell(self):
        """@@REMOTE_NODE@@ cannot see the switch, so it gets a copy: what it says, its version, which only grows, and when this was written. @@REMOTE_NODE@@ takes no older
        version, and its watcher believes no copy that is older than 15 minutes. Written down here before it goes out, for its answer may get lost: as
        long as copied.json is there, @@REMOTE_NODE@@ may have been told something else than the trial."""
        now, told, last = int(self.clock()), switch(self.s), self.last_copy()
        if told is None:
            raise Refused("the switch cannot be read; the copy on @@REMOTE_NODE@@ ends by itself")
        copy, trial = {"schema": "agent-infra.phase-copy/1", "phase": told["phase"], "version": told["changed_at"], "written_at": now}, told["phase"] == "trial"
        note = {**copy, "taken": False, "since": last["since"] if last and not last["taken"] else now}
        if last or not trial:
            self.save(self.copied, json.dumps(note))
        self.send(json.dumps(copy) + "\n")
        if trial:
            self.copied.unlink(missing_ok=True)
        else:
            self.save(self.copied, json.dumps({**note, "taken": True, "since": now}))
        return "@@REMOTE_NODE@@ knows: " + told["phase"]

    def last_copy(self):
        try:
            last = json.loads(self.copied.read_text())
            if type(last["taken"]) is not bool or not all(type(last[name]) is int for name in ("version", "written_at", "since")):
                raise ValueError("copied.json")
            return {name: last[name] for name in ("phase", "version", "written_at", "taken", "since")}
        except FileNotFoundError:
            return None
        except (OSError, ValueError, KeyError, TypeError):  # something went out once; what it was is not known any more
            return {"phase": None, "version": None, "written_at": 0, "taken": False, "since": int(self.clock())}

    def tell_when_due(self):
        """After the hand-over at every change and every five minutes. On the way back, and in the trial after it, at every look until @@REMOTE_NODE@@ has taken it. Never in a trial before any hand-over."""
        told, last = switch(self.s), self.last_copy()
        if told is None or told["phase"] == "trial" and not last:
            return
        if (not last or not last["taken"] or last["version"] != told["changed_at"]
                or told["phase"] == "handed-over" and not 0 <= self.clock() - last["written_at"] < self.s["copy_seconds"]):
            self.tell()

    def send(self, text):
        done = subprocess.run(["/usr/bin/ssh", "-oBatchMode=yes", "-oClearAllForwardings=yes", "-oConnectTimeout=5", "-oServerAliveInterval=5", "-T", self.s["nodeb"], self.s["copy_to"]],
                              input=text, capture_output=True, text=True, timeout=20)
        if done.returncode:
            raise Refused("@@REMOTE_NODE@@ did not take the copy of the switch: " + (done.stderr.strip() or "exit %d" % done.returncode)[-200:])

    def ready(self):
        """May the hand-over be done? Changes nothing."""
        for name in ("STOP", "supervisor-retry-02/STOP", "supervisor-retry-02/ROTATION-PAUSE"):
            if os.path.lexists(self.s["base"] / name):
                raise Refused(name + " is set")
        if self.book.row() != self.book.want:
            raise Refused("the ledger does not have our row")
        gate = self.platform.look()
        if gate["mode"] != "resident" and not self.shut.exists():
            raise Refused("somebody else has shut the gate")
        self.platform.queued_runs(gate["residentRunnerId"])
        self.use(self.s["runner"])
        return "ready"


def locked(s, seconds=60):
    s["state"].mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(s["state"] / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    until = time.monotonic() + seconds
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= until:
                raise Refused("another call is at work") from None
            time.sleep(.2)


def process():
    """The process of our own launchd entry, 0 when it does not run just now, None without an entry. The Runner's entry is never touched."""
    told = call("/bin/launchctl", "list", LABEL)
    if told.returncode == 113:                              # launchd does not know this name; anything else says nothing
        return None
    if told.returncode:
        raise OSError("launchctl list: %d" % told.returncode)
    return next((int(line.split("=")[1].strip(" ;")) for line in told.stdout.splitlines() if line.strip().startswith('"PID"')), 0)


def loaded():
    return process() is not None


def alive(pid):
    told = call("/bin/ps", "-p", str(pid), "-o", "pid=")
    if told.returncode not in (0, 1):
        raise OSError("ps: %d" % told.returncode)
    return told.returncode == 0


def start(seat):
    seat.book.put()
    if not loaded():
        plist = Path(pwd.getpwuid(os.getuid()).pw_dir) / "Library/LaunchAgents" / (LABEL + ".plist")
        told = call("/bin/launchctl", "bootstrap", "gui/%d" % os.getuid(), str(plist))
        if told.returncode:
            raise Refused("launchd did not take it: " + told.stderr.strip()[-200:])
    return started(seat)


def started(seat):
    if seat.book.row() != seat.book.want or not loaded():
        raise Refused("our row or our launchd entry is missing")
    return "written down and looked after"


def stop(seat):
    """Only in the trial, or if there never was a switch. Without our looks the gate opens by itself within five minutes, beside whoever borrows the share.
    So the gate is opened first. Our row goes only after the entry and its process are both gone, for a look that is still waiting would write it again."""
    if os.path.lexists(seat.s["base"] / "phase.json") and (switch(seat.s) or {}).get("phase") != "trial":
        raise Refused("nothing was taken out: the switch does not say trial; run python3 -m integration.phase back-to-trial first")
    with seat.judged() as why:                              # no general job can begin before all of this is done
        if why:
            raise Refused("nothing was taken out: " + why)
        seat.reopen()
        now = pid = process()
        if now is not None:
            told = call("/bin/launchctl", "bootout", "gui/%d/%s" % (os.getuid(), LABEL))
            if told.returncode not in (0, 36):              # 36: it is still ending
                raise Refused("launchd did not let it go: %d" % told.returncode)
            until = time.monotonic() + 40
            while now is not None or pid and alive(pid):    # the name may go before the process
                if time.monotonic() >= until:
                    raise Refused("our launchd entry or its process is still there after 40 seconds; the gate is open, our row stays")
                time.sleep(.25)
                now = process()
                pid = now or pid
        seat.book.drop()
    return stopped()


def stopped():
    if loaded():
        raise Refused("our launchd entry is still there")
    return "gone; the Runner was not touched"


def off(seat):
    if handed_over(seat.s):
        raise Refused("the switch still says handed over; use python3 -m integration.phase back-to-trial")
    told = seat.tick()
    if seat.shut.exists():                                  # the looks go on and open the gate by themselves as soon as they may
        raise Refused(told)
    return told


def look(seat):
    """One look by launchd, which shows nobody what we print: the last trouble is kept in state/trouble until a look goes well."""
    trouble, told, problems = seat.s["state"] / "trouble", None, []
    for act in (seat.tick, seat.tell_when_due):             # a gate that does not answer does not keep @@REMOTE_NODE@@ from hearing of the switch
        try:
            told = act() or told
        except Exception as problem:
            problems.append(problem)
    if problems:
        seat.save(trouble, "%d %s\n" % (seat.clock(), "; ".join("%s: %s" % (type(one).__name__, str(one)[:300]) for one in problems)))
        raise problems[0]
    trouble.unlink(missing_ok=True)
    return told


VERBS = {"start": start, "started": started, "stop": stop, "tick": look, "on": Seat.ready, "ready": Seat.ready, "off": off, "tell": Seat.tell}


def main(argv):
    if len(argv) != 1 or argv[0] not in (*VERBS, "see", "stopped", "show"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        s = setting()
        if argv[0] == "see":                                # these two also run from the repository, where the places are not filled in
            told = "the Runner uses %.2f cores and %d MiB, with %d processes below it" % in_use(s["runner"])
        elif argv[0] == "stopped":
            told = stopped()
        elif argv[0] == "show":
            told = json.dumps({"handed_over": handed_over(s), "row": Book(s).row(), "in_use": in_use(s["runner"]), "withheld": withheld(), "shut": (s["state"] / "shut").exists(),
                               "waiting": (s["state"] / "waiting").read_text().strip() if (s["state"] / "waiting").exists() else None,
                               "trouble": (s["state"] / "trouble").read_text().strip() if (s["state"] / "trouble").exists() else None})
        else:
            lock = locked(s)                                # held until this call ends
            told = VERBS[argv[0]](Seat(s))
            os.close(lock)
        print(told)
        return 0
    except Exception as problem:
        print("%s: %s" % (type(problem).__name__, str(problem)[:300]), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
