#!/usr/bin/python3 -IBS
"""One specification (agent-infra.job/1), seven operations. Every answer is one JSON object on one line.

job.py check FILE              can it run, where, and is there room now; reserves nothing
job.py submit FILE             take the job in; the same key and content again only returns the job that is already there
job.py status RUN
job.py extend RUN [--minutes N] [--finish-by UTC-SECONDS]      only before it starts, within its authority
job.py cancel RUN              only before it starts
job.py fetch RUN               the returned files, their digests checked again
job.py retention RUN [FILE]    show or register how long its products are kept; deletes nothing

job.py work                    one round of the background program that launchd starts; not for teams
job.py storage-evidence        local evidence for the storage scheduler; not for teams"""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import phase_switch
import spec as S
from nodeb_login import LoginWait, PAUSE, dial

ROOT = HERE.parents[1]                              # ~/@@RESIDENT_DOTDIR@@/<generation>
HOME = ROOT / "jobs"
ADMIN = ROOT / "supervisor-retry-02"
SHORT, LONG = ADMIN / "eval-declared", ADMIN / "eval-long"
RECEIPTS = ROOT / "usage-receipts-v1/code/usage_receipt.py"
HOST = "@@NODEB_SSH@@"
SSH = ("/usr/bin/ssh", "-oBatchMode=yes", "-oClearAllForwardings=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=5", "-oControlPath=" + str(HOME / "mux"),
       "-oControlMaster=auto", "-oControlPersist=75", "-oServerAliveInterval=15", "-oServerAliveCountMax=3", "-T", HOST)
FAR = "/usr/bin/python3 -IBS @@RESIDENT_DOTDIR@@/" + ROOT.name + "/jobs/code/receive.py "
PYTHON = ("/usr/bin/python3", "-IBS")
WORKFLOW, SIGNER = "declared-command", "agent-infra"
STANDING = "@@MSG_GENERIC_STANDING@@"                       # the order by which specifications within the limits are signed without asking
PASSED = 180                                        # seconds after which what a ticket waited for is no longer told as what it waits for
AGAIN = 60                                          # seconds between two attempts to start a waiting job, and between two looks at a Mac job
SOON = 30                                           # and between two looks at the shared booking table of NODEB after one that brought nothing
DONE = ("returned", "failed", "cancelled", "withdrawn")
STORAGE_GUARD = "nodeb-cleanup-guard.json"
STORAGE_GUARD_SECONDS = 20
WITHDRAWN = "没有起跑，因为退回测试期被撤回，请用新的业务键和 Run 重新提交"
TRIAL_ELSEWHERE, TRIAL_LIMIT = "测试期，请走原入口", "测试期内不支持"
WAITS = "NODEB 登录在等主人到 Tailscale 点一次"
LOGIN = WAITS + "，点过以后自己接着走"             # said of a job that was taken in; one that was not goes on by nobody
UNSURE = "有作业的记录读不出，占用算不准，先不开新单："
UNREAD = "现在读不到 %s 的余量。这一单没有收下，业务键没有用掉，恢复以后同一份再交就行。原因："
STALE = "fresh signed-off shared bookings"          # the words of booked() on NODEB, whichever lane's copy of it is asked
ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


class Later(Exception):
    """Nothing was started and nothing is wrong. The text says what the job waits for."""


class Stuck(Exception):
    """What this job holds cannot be given back without a person. The round raises the alarm."""


def need(ok, why):
    if not ok:
        raise S.Refused(why)
    return ok


# ---------------------------------------------------------------- records

def load(path, default=None):
    try:
        return S.decode(Path(path).read_bytes())
    except FileNotFoundError:
        return default


def store(path, value, once=False):
    """Written whole or not at all. With once, a file that is already there wins and is an error."""
    raw, path = value if type(value) is bytes else S.encode(value), Path(path)
    part = path.with_name(".%s.%d" % (path.name, os.getpid()))
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.link(part, path) if once else os.replace(part, path)
    finally:
        if part.exists():
            part.unlink()
    folder = os.open(path.parent, os.O_RDONLY)
    os.fsync(folder)
    os.close(folder)


def locked(name, wait=0):
    fd, end = os.open(HOME / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600), time.monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= end:
                os.close(fd)
                return None
            time.sleep(.3)


class Job:
    def __init__(self, run):
        need(S.text(run, S.RUN), "Run name")
        self.run, self.path = run, HOME / "runs" / run
        need((self.path / "job.json").exists(), "no such job here: " + run)
        self.row = load(self.path / "job.json")     # spec (as text), site, lane, queued_at; replaced only by extend
        self.raw = self.row["spec"].encode()
        self.s = S.parse(self.raw)

    def state(self):
        now = load(self.path / "state.json", {"state": "waiting", "reason": "just taken in"})
        need(type(now) is dict and type(now.get("state")) is str, "its state.json names no state")
        return now

    def note(self, state, reason=None, **more):
        old = self.state()
        new = {**{name: value for name, value in old.items() if name != "waiting"}, **more, "state": state, "reason": reason}
        if new != old:
            store(self.path / "state.json", {**new, "at": int(time.time())})
        return new

    def view(self):
        now = self.state()
        row = {"run": self.run, "key": self.s["key"], "state": now["state"], "reason": now.get("reason"), "site": self.row["site"], "lane": self.row["lane"], "job": now.get("job"),
               "queued_at": self.row["queued_at"], "started_at": now.get("started_at"), "stops_at": now.get("stops_at"), "finish_by": self.s["finish_by"],
               "outputs": now.get("outputs", []), "folder": str(self.path / "returned") if now["state"] in DONE else None, "usage": now.get("usage"),
               "retention": load(self.path / "retention.json", {}).get("retention", self.s["retention"])}
        if now.get("stops_at") and now["state"] == "running":
            row["save_checkpoint_before"] = now["stops_at"] - 30
        if now.get("waiting"):
            row["waiting" if time.time() - now["waiting"]["at"] < PASSED else "waited"] = now["waiting"]        # not looked at for a while: it is about the past
        cleaned = self.cleanup_view()
        if cleaned:
            row["nodeb_cleanup"] = cleaned
        return row

    def cleanup_view(self):
        if self.row["site"] != "NODEB":
            return None
        try:
            report = load(ROOT / "storage/reports/jobs" / (self.run + ".json"), {})
            if (report.get("spec_sha256"), report.get("lane")) != (S.digest(self.raw), self.row["lane"]):
                return None
            files = report["files"]
            return {"state": "removed", "reason": "NODEB 产物已按约定清理", "utc": max(row["utc"] for row in files),
                    "count": len(files), "size_bytes": sum(row["size_bytes"] for row in files), "files": files}
        except (AttributeError, *ERRORS):
            return None


def listed():
    """(the jobs that can be read, {Run: (why, has it ended?)} of those that cannot). Each is read on its own: a damaged one holds back no other that is under way."""
    found, broken = [], {}
    for path in (HOME / "runs").iterdir():
        if path.name.startswith(".") or not path.is_dir():
            continue
        try:
            job = Job(path.name)
            job.state()
            need(job.s["run"] == job.run and job.row["site"] in ("NODEB", "Mac") and type(job.row["lane"]) is str and type(job.row["queued_at"]) is int, "its job.json is not complete")
            found.append(job)
        except Exception as why:                    # whatever is wrong with it
            broken[path.name] = (words_of(why), over(path))
    return sorted(found, key=lambda job: (-job.s["priority"], job.row["queued_at"], job.run)), broken


def words_of(why):
    return (type(why).__name__ + ": " + str(why))[:300]


def over(path):
    """True when a damaged job is known to have ended all the same: its receipt is written after the site has let go of it."""
    try:
        return (path / "receipt.json").exists() or load(path / "state.json", {}).get("state") in DONE
    except Exception:
        return False


def certain(broken=None):
    """Before anything new begins: nobody knows what a damaged job still occupies."""
    unsure = sorted(run for run, (_, ended) in (listed()[1] if broken is None else broken).items() if not ended)
    if unsure:
        raise Later(UNSURE + ", ".join(unsure)[:300])


def seat_troubles():
    """{alarm: (why, True)} about the program of the Mac's development seat (mac_seat.py), read from the files it leaves: it may be the one that has stopped."""
    state, now, found = ROOT / "dev-slot-mac/state", time.time(), {}

    def told(name, read):
        try:
            return read(state / name)
        except FileNotFoundError:
            return None
        except Exception:                           # there, but not readable: as if nothing had been done since then
            return {}

    def copied(path):
        row = S.decode(path.read_bytes())
        need(type(row["taken"]) is bool and row["phase"] in ("trial", "handed-over", "returning") and type(row["written_at"]) is type(row["since"]) is int, "copied.json")
        return row

    def borrowed():
        try:
            book = Path(load(HERE / "mac/settings.json")["state"]).expanduser() / "ledger.json"
            return any(row["kind"] == "job" for row in load(book)["rows"].values())
        except Exception:
            return True
    shut = told("shut", lambda path: {"at": int(path.read_text())})
    if shut is not None and shut.get("at", 1) and now - shut.get("at", 0) > 60 and borrowed():
        found["MacGateNotRenewed"] = ("the gate of @@DEV_SLOT_OWNER@@ on the Mac was not renewed for more than 60 seconds, while a general job borrows its share; it opens by itself after 300", True)
    for name, kind, why in (("unclear", "MacGeneralJobsCannotBeSeen", "nobody can tell what the general jobs on the Mac hold, or its ledger cannot be written, so the gate of @@DEV_SLOT_OWNER@@ stays shut"),
                            ("foreign", "MacGateShutByAnother", "the gate of @@DEV_SLOT_OWNER@@ on the Mac is shut and we have no record of shutting it; it is left as it is")):
        since = told(name, lambda path: {"since": int(path.read_text().split()[0])})
        if since is not None and now - since.get("since", 0) >= 180:
            found[kind] = (why, True)
    copy = told("copied.json", copied)
    if copy is not None:
        over, taken = copy.get("phase") == "handed-over", copy.get("taken")
        if now - copy.get("written_at" if taken else "since", 0) >= (900 if taken else 600) and (over or not taken):
            found["NODEBSeatWaitsForSwitchCopy" if over else "NODEBDidNotHearOfTheWayBack"] = ("NODEB has not taken the copy of the switch: " + (copy.get("phase") or "unknown, copied.json cannot be read"), True)
    return found


def alarm(broken, file="attention.json", name=lambda run: ("GenericJobUnreadable", run)):
    """Tell the steward once about each trouble, a job that cannot be carried above all, and once when it is over. The file shows them. Holds nothing back."""
    try:
        path, now = HOME / file, int(time.time())
        try:
            old = {run: row for run, row in load(path, {}).items() if row["since"] and row["state"]}
        except Exception:
            old = {}
        rows = {}
        for run, (why, ended) in broken.items():
            before = old.get(run) if old.get(run, {}).get("state") == "firing" else {"since": now, "seen": now, "told": None, "tried": 0}
            rows[run] = {**before, "state": "firing", "reason": why, "stops_new_starts": not ended, "seen": now if now - before["seen"] >= AGAIN else before["seen"]}
        for run, row in old.items():
            if run not in broken and (row["told"] or now - row["seen"] < 600):      # ten quiet minutes, so that one that comes and goes is told once
                rows[run] = {**row, "state": "resolved" if now - row["seen"] >= 600 else row["state"]}
        for run, row in list(rows.items()):
            if row["told"] != row["state"] and now - row["tried"] >= AGAIN and RECEIPTS.exists():
                row["tried"] = now
                kind, word = name(run)
                word = word if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", word) else "unnamed-job"
                code, _, _ = tool(RECEIPTS, "alert", seconds=10, data=S.encode({"name": kind, "site": word, "started_at": row["since"], "state": row["state"], "remaining_seconds": None}))
                row["told"] = row["state"] if code == 0 else row["told"]
            if row["told"] == row["state"] == "resolved":
                del rows[run]
        if rows != old:
            store(path, rows)
    except Exception as why:
        print("the alarm could not be raised: " + words_of(why), file=sys.stderr, flush=True)


# ---------------------------------------------------------------- rules

def catalogue():
    """The installed limits. A long job is never longer than the long ticket that is installed allows, with its 900 s to start and 60 s to stop."""
    rows = S.decode((HERE / "catalog.json").read_bytes())
    try:
        text = re.search(r"(?m)^MAX_WALL = ([0-9]+)(?:\*([0-9]+))?$", (ADMIN / "a2-v2/long_ticket.py").read_text())
        longest = int(text[1]) * int(text[2] or 1) - 960
    except (OSError, TypeError):
        longest = 0
    for lane in rows["lanes"]:
        if (lane["site"], lane["name"]) == ("NODEB", "long"):
            lane["limits"]["seconds"] = min(lane["limits"]["seconds"], longest)
    return rows


def phase():
    return phase_switch.read(ROOT / "phase.json")


def budget():
    """(cpus, MiB) that the unified entry may use on NODEB together during the trial. The numbers are those of trial_budget.py and nobody else's."""
    try:
        text = (ADMIN / "a2-v2/trial_budget.py").read_text()
        cpus, memory = (int(re.search(r"(?m)^%s\s*=\s*([0-9]+)\s*(?:#.*)?$" % name, text)[1]) for name in ("CPUS", "MEMORY_MIB"))
    except (OSError, TypeError) as why:
        raise S.Unsupported([TRIAL_LIMIT + ": the trial budget cannot be read"]) from why
    return cpus, memory


def beyond(jobs):
    """Do these jobs together need more on NODEB than the trial gives: (cpus, MiB) of the ceiling, or None when they fit. Only a job that does not
    fit into the trial's own numbers asks NODEB, where the ceiling can be lifted for a time; without a clear answer the trial's numbers stand."""
    cpus, memory = (sum(one["resources"][name] for one in jobs) for name in ("cpus", "memory_mib"))
    most = budget()
    if cpus <= most[0] and memory <= most[1]:
        return None
    try:
        said = ask("budget")["ceiling"]
        if said is None:
            return None
        if all(type(said[name]) is int and said[name] > 0 for name in ("cpus", "memory_mib")):
            most = said["cpus"], said["memory_mib"]
    except (Later, *ERRORS):
        pass
    return None if cpus <= most[0] and memory <= most[1] else most


def beside(job):
    """During the trial: wait while the jobs of this entry that are already on NODEB leave no room for this one. NODEB asks again at every start, also for the development seat."""
    mine, broken = listed()
    certain(broken)
    if not phase()[0]:
        return
    others = [one for one in mine if one.run != job.run and one.row["site"] == "NODEB" and one.state()["state"] not in DONE and started(one)]
    if beyond([one.s for one in (job, *others)]):
        raise Later("测试期总量不足，等待归还：" + ", ".join(one.run for one in others))


def where(s, now):
    """(site, lane) that takes this job, or Unsupported with every gap. During the trial nothing above the shared trial budget is supported on NODEB."""
    rows = catalogue()
    if phase()[0] and s["node"] != "Mac":
        most = beyond([s])
        if most:
            raise S.Unsupported([f"{TRIAL_LIMIT}: NODEB {most[0]} cpus and {most[1]} MiB together"])
    return S.place(s, rows, now)


def admitted(s):
    trial, allowed = phase()
    need(not trial or s["key"] in allowed, TRIAL_ELSEWHERE)


def known_key(s):
    """An order with this business key, or this Run name, that came through an older way in."""
    for base in (SHORT, LONG):
        for path in (base / "authority/approvals").glob("*/request.json"):
            if path.parent.name == s["run"] or load(path, {}).get("key") == s["key"]:
                return path.parent.name
        if (base / "runs" / s["run"]).exists():
            return s["run"]
    return None


# ---------------------------------------------------------------- the two sites

def held_up(look=False):
    """Does NODEB's login wait for the owner? Kept in login-wait.json, so that every round of the background program knows it at once and
    asks again only after a pause. Without that file nothing is asked, unless a step has just failed and look is set."""
    path = HOME / "login-wait.json"
    try:
        since = load(path, {"at": None})["at"]
        if since and 0 <= time.time() - since < PAUSE:
            return True
    except (ValueError, KeyError, TypeError):
        since = True
    if not since and not look:
        return False
    try:                                            # a login of its own: a connection that is still open proves nothing about the next one
        dial([word if not word.startswith(("-oControlMaster=", "-oControlPath=")) else word.partition("=")[0] + ("=no" if "Master" in word else "=none") for word in SSH])
    except LoginWait:
        store(path, {"at": int(time.time())})
        return True
    except TimeoutError:                            # something else is wrong, and the usual way says so
        pass
    path.unlink(missing_ok=True)
    return False


def connect():
    """The shared connection to NODEB, logged in before anything is asked over it. So a login that hangs costs seconds, not the time that a
    long transfer may take, and NODEB has begun nothing."""
    if subprocess.run([*SSH[:-2], "-O", "check", HOST], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5).returncode == 0:
        return
    if held_up():
        raise Later(LOGIN)
    try:
        dial(SSH, 10)
    except LoginWait:
        store(HOME / "login-wait.json", {"at": int(time.time())})
        raise Later(LOGIN) from None
    except TimeoutError as why:
        raise Later("NODEB cannot be reached: " + str(why)) from None


def far(words, data=b"", out=None, seconds=120):
    """Ask the receiver on NODEB. Its refusal is a ValueError with its own words; no answer at all is Later, since nothing depends on it yet."""
    connect()
    ssh = [SSH[0], "-oProxyCommand=/usr/bin/false", *(word if word != "-oControlMaster=auto" else "-oControlMaster=no" for word in SSH[1:])]       # over that connection or not at all
    done = subprocess.run([*ssh, FAR + " ".join(words)], input=None if hasattr(data, "read") else data, stdin=data if hasattr(data, "read") else None,
                          stdout=out or subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds)
    said = done.stderr.decode("utf-8", "replace").strip()[-1500:]
    if done.returncode == 255:
        raise Later("NODEB cannot be reached: " + said[-200:])
    if done.returncode:
        raise S.Refused(said or "NODEB did not answer")
    return None if out else done.stdout


def ask(verb, **q):
    seconds = {"open": 1900, "accept": 1900, "seal": 600}.get(verb, 120)
    return S.decode(far([verb], S.encode(q), seconds=seconds))


def tool(path, *words, data=b"", seconds=300):
    """One of the installed programs. (exit code, its JSON answer or None, its words on standard error)"""
    done = subprocess.run([*PYTHON, str(path), *words], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=seconds)
    try:
        answer = S.decode(done.stdout) if done.stdout.strip() else None
    except ValueError:
        answer = None
    errors = done.stderr.decode("utf-8", "replace")
    if path in (SHORT / "code/entry.py", ADMIN / "a2-v2/long_operator.py") and len(words) >= 3:
        # These clients run behind a captured stderr. Relay only their
        # per-Run seat notice to the agent, not arbitrary child diagnostics.
        kept = []
        for line in errors.splitlines(keepends=True):
            if line.startswith("@@NAMESPACE_UPPER@@_ALERT "):
                try:
                    event = json.loads(line[len("@@NAMESPACE_UPPER@@_ALERT "):])
                except ValueError:
                    event = None
                if isinstance(event, dict) and event.get("event") == "eval-seat-wait" and event.get("run") == words[2]:
                    print(line.rstrip(), file=sys.stderr, flush=True)
                    continue
            kept.append(line)
        errors = "".join(kept)
    return done.returncode, answer, errors.strip()[-600:]


def entry(verb, run):
    code, answer, said = tool(SHORT / "code/entry.py", verb, "eval-nodeb-declared-v1", run)
    if code == 3:
        return {"state": "attention", "reason": said}
    if code or answer is None:
        raise Later(LOGIN if blocked() else said or "the short entry gave no answer")
    return answer


def blocked(looked=[-PAUSE]):
    """After a lane that has its own logins gave no answer: was it the login? Asked at most twice a minute."""
    look = time.monotonic() - looked[0] >= PAUSE
    if look:
        looked[0] = time.monotonic()
    return held_up(look)


def operator(verb, run, *more):
    return tool(ADMIN / "a2-v2/long_operator.py", verb, "eval-nodeb-long-v1", run, *more)


def node(verb, raw, *more):
    code, answer, said = tool(HERE / "mac/node.py", verb, *more, data=raw, seconds=600)
    if answer is None:
        raise Later("the Mac runner gave no answer: " + said[-200:])
    return answer


# ---------------------------------------------------------------- papers

def orders(job, now):
    """request and approval, which both lanes have. They repeat the specification; the standing order is what allows this program to sign them."""
    s, r = job.s, job.s["resources"]
    limits = {name: r[name] for name in ("cpus", "memory_mib", "disk_mib", "seconds")}
    begin = max(s["authority"]["not_before"], now - 5)
    request = {"team": "@@DEFAULT_TEAM@@", "requester": SIGNER, "key": s["key"], "run": s["run"], "workflow": WORKFLOW, "limits": limits, "retention": s["retention"],
               "parameters": {"spec_sha256": S.digest(job.raw), "catalogue_sha256": S.digest((HERE / "catalog.json").read_bytes())}}
    approval = {"team": "@@DEFAULT_TEAM@@", "requester": SIGNER, "authenticated_as": SIGNER, "request_ref": s["authority"]["request_ref"], "business_ref": s["authority"]["business_ref"],
                "key": s["key"], "run": s["run"], "not_before": begin, "priority": s["priority"]}
    return request, approval, begin


def short_papers(job, now):
    request, approval, begin = orders(job, now)
    files = [{"path": "spec.json", "bytes": len(job.raw), "sha256": S.digest(job.raw)}] + [{"path": "in/" + r["path"], "bytes": r["bytes"], "sha256": r["sha256"]} for r in job.s["inputs"]]
    request.update(schema="@@NAMESPACE@@.eval-order/1", environment="declared-command-1", output_dir="job", input_sha256=S.digest(S.encode({"schema": "@@NAMESPACE@@.eval-input/1", "files": files})))
    order = S.encode(request)
    end = min(job.s["finish_by"], begin + 86400)
    limits = request["limits"]
    if limits["disk_mib"] > 4096 or limits["seconds"] > 1260:
        # The sealed renewal reader still uses the old order envelope. Drain
        # these native tickets before even the first possible early rotation.
        batch = renewal()
        activated, expires = batch["activated_at"], batch["common_not_after"]
        need(type(activated) is int and type(expires) is int and activated <= now < expires
             and batch["renew_at"] == expires - 1200, "the active identity window is unreadable")
        earliest = min(batch["renew_at"], expires - min(4 * 3600, (expires - activated) // 3))
        end = min(end, earliest - 300)
        if now + limits["seconds"] + 160 >= end:
            raise Later("the expanded short ticket must finish and return before the next identity cut")
    approval.update(schema="@@NAMESPACE@@.eval-approval/1", order_sha256=S.digest(order), not_after=end)
    return {"request.json": order, "approval.json": S.encode(approval)}


def renewal():
    """When the identities now in use are renewed. A long job must have started 300 seconds before."""
    name = load(ROOT / "transport/hot-epochs.json")["active"]
    base = ROOT.parents[1] / "Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-identity-20261228/prod-v1"
    return load(base / name / "activation.json")


def long_papers(job, now, seen):
    s, r = job.s, job.s["resources"]
    batch, route = renewal(), load(ADMIN / "a2/hot-runtime.json")["locator_until"]
    cutoff = min(now + 900, batch["renew_at"] - 300)
    if now < batch["activated_at"] + 90 or cutoff < now + 240:
        raise Later("too close to an identity renewal")
    term = cutoff + r["seconds"]
    back = term + 60 + 900
    if back > min(route, s["finish_by"]):
        raise Later("its hand-back at %d would lie after %s" % (back, "finish_by" if back > s["finish_by"] else "the end of the present routes"))
    request, approval, begin = orders(job, now)
    accept = S.encode({"schema": "agent-infra.accept/1", "run": s["run"], "outputs": s["outputs"]})
    tools = (HERE / "catalog.json").read_bytes()
    request.update(schema="@@NAMESPACE@@.eval-long/1", input_sha256=S.digest(job.raw), acceptance_sha256=S.digest(accept))
    order = S.encode(request)
    approval.update(schema="@@NAMESPACE@@.eval-approval/1", order_sha256=S.digest(order), not_after=min(s["finish_by"], begin + 86400))
    signed = S.encode(approval)
    reservation = {"schema": "@@NAMESPACE@@.long-reservation/1", "run": s["run"], "limits": request["limits"], "exclusive": True, "exclusive_scope": "cores", "coexist": ["short"], "swap": False,
                   "until": back, "peer_clearance": seen["peer_clearance"], "disk_peak_mib": r["disk_mib"], "cores": seen["cores"], "protected_threads": []}
    if not seen["same_device"]:
        reservation["root_mib"] = 64
    reservation = S.encode(reservation)
    # A generic job has no predecessor. The team's own word in the specification is what stands for it.
    before = S.encode({"schema": "@@NAMESPACE@@.long-precondition/1", "for_run": s["run"], "workflow": WORKFLOW, "passed": True, "writer_gone": True, "released": True,
                       "proof_sha256": S.digest(job.raw), "release_sha256": S.digest(tools), "authority": s["authority"]["business_ref"]})
    flow = load(LONG / "authority/long-policy.json")["workflows"][WORKFLOW]
    grant = {"schema": "@@NAMESPACE@@.long-grant/1", "generation": ROOT.name, "site": "nodeb", "slot": "slot2@@@REMOTE_MACHINE@@", "run": s["run"], "go": STANDING, "approval_sha256": S.digest(signed), "carry": True,
             "opens": now, "cutoff": cutoff, "term": term, "hard_until": term + 60, "return_by": back, "locator_until": route, **flow,
             "reservation_sha256": S.digest(reservation), "prerequisite_sha256": S.digest(before)}
    return {"request.json": order, "approval.json": signed, "long-grant.json": S.encode(grant), "input.json": job.raw, "acceptance.json": accept, "reservation.json": reservation,
            "prerequisite.json": before, "environment.json": tools}


def place_papers(job, base, papers):
    """The Mac copy, the same bytes as on NODEB. Replaced only while the entry has never begun with this Run."""
    need(not (base / "runs" / job.run).exists(), "the entry has begun with this Run; its papers stay as they are")
    folder = base / "authority/approvals" / job.run
    folder.mkdir(mode=0o700, exist_ok=True)
    for name, text in papers.items():
        store(folder / name, text)


def send_inputs(job):
    lane, given = job.row["lane"], job.s["inputs"]
    for number in ask("open", spec=base64.b64encode(job.raw).decode(), lane=lane)["missing"]:
        row = given[number]
        with open(job.path / "in" / row["path"], "rb") as stream:
            far(["put", job.run, str(number)], stream, seconds=3600)


# ---------------------------------------------------------------- one step of one job

def waits(view):
    """(the words, the fields) for a ticket that waits for NODEB: at which step, what was short and when NODEB said so, and until when that same
    ticket waits. While nobody can ask NODEB because its login waits for the owner, nothing is short now; what was before is kept as earlier."""
    if not (view and view.get("cutoff") and (view.get("gaps") or view.get("login"))):
        return None, {}
    kept = {"login": False, "at": int(time.time()), **{name: view[name] for name in ("step", "gaps", "login", "cutoff", "at", "earlier") if view.get(name) is not None}}
    clock = lambda at: time.strftime("%m-%d %H:%M:%S UTC", time.gmtime(at))
    short = lambda row: "NODEB had no room at %s: %s" % (clock(row["at"]), ", ".join(row["gaps"]))
    words = short(kept) if kept["gaps"] else "not checked now, " + WAITS + (kept.get("earlier") and "; before that " + short(kept["earlier"]) or "")
    return words + "; this ticket may still start until " + clock(kept["cutoff"]), {"waiting": kept}


def short_step(job):
    run, native = job.run, SHORT / "runs" / job.run
    if (native / "finished.json").exists():
        return give_back(job)
    if not native.exists():
        return start_short(job)
    if held_up() and not starting(job):             # its lane would only wait for the same login, and hold back the others meanwhile
        raise Later(LOGIN)
    if not (native / "native-held.json").exists():
        view = entry("submit", run)                 # it only looks: this Run's folder is there
        if view.get("state") not in ("held", "completed", "removed"):
            return job.note("queued", "the submission is still being confirmed: " + str(view.get("state")))
    # That the cancel was asked for or answered ends nothing: lane.py writes unstarted.json, and until then the same is asked again.
    if not (native / "unstarted.json").exists():
        view = entry("cancel" if (job.path / "cancel.json").exists() and not (native / "release-intent.json").exists() else "drive", run)
    gone = load(native / "unstarted.json")
    if gone:
        if (native / "withdrawn.json").exists():
            return ended(job, "withdrawn", WITHDRAWN, gone["job"])
        mine = (job.path / "cancel.json").exists()
        return ended(job, "cancelled" if mine else "failed", "cancelled before it started" if mine else "it never started; the queue removed it", gone["job"])
    row, sent, begun = view.get("native") or {}, load(native / "release-intent.json"), load(native / "payload-started.json")
    if view.get("state") == "removed" and row.get("numjobstarts"):
        return ended(job, "failed", "the queue removed it after it had begun", row.get("globaljobid"))
    if (native / "finished.json").exists():
        return give_back(job)
    if view.get("state") == "attention":
        return job.note("running", view["reason"], job=row.get("globaljobid"))
    if begun:
        start = int((native / "payload-started.json").stat().st_mtime)
        return job.note("running", None, job=row.get("globaljobid"), started_at=start, stops_at=start + job.s["resources"]["seconds"])
    words, more = waits(view)
    if row.get("numjobstarts") or view.get("step") == "start":      # it has its slot, only its command has not begun
        more["begun"] = True
    return job.note("held" if not sent else "queued", words or ", ".join(view.get("gaps") or []) or view.get("reason"), job=row.get("globaljobid") or job.state().get("job"), **more)


def in_the_way(job):
    """A short job in the queue that is cancelled, or that the switch does not let go, is out of it within seconds (eval/lane.py). Why a person has to look
    when that has not worked for three minutes, else "". One that was let go and that nobody cancelled is awaited as usual, and so is one that began after all."""
    now, native = job.state(), SHORT / "runs" / job.run
    if (not native.exists() or now["state"] == "running" or now.get("begun")
            or any((native / name).exists() for name in ("finished.json", "start-intent.json", "payload-started.json"))):
        return ""
    since = [path.stat().st_mtime for path in (job.path / "cancel.json", native / "cancel-intent.json", native / "withdrawn.json") if path.exists()]
    try:
        if not since:
            if not any(native.glob("release-intent*.json")):
                admitted(job.s)
            return ""
    except S.Refused:                               # refused since the later of the two: the switch turned, or it came into the queue
        since = [max((path.stat().st_mtime for path in (ROOT / "phase.json", native / "submit-intent.json") if path.exists()), default=0)]
    return "已经撤销或总开关不放行，又撤不出短票通道，后面的票被它挡着，要人看：" + str(now.get("reason")) if time.time() - min(since) >= 180 else ""


def start_short(job):
    now = int(time.time())
    busy = [path.parent for path in (SHORT / "runs").glob("*/submit-intent.json") if not (path.parent / "finished.json").exists() and not (path.parent / "unstarted.json").exists()
            and path.parent.name != "@@LEGACY_BATCH_PREFIX@@3-legacy-09-@@RETRY_APPROVAL_REF@@"]
    if busy:
        raise Later("the short lane is taken by " + busy[0].name + (", which is cancelled, but not proved to be gone: entry.py drive goes on with it" if (busy[0] / "cancel-intent.json").exists() else ""))
    beside(job)
    send_inputs(job)
    papers = short_papers(job, now)
    ask("seal", run=job.run, lane="short", papers={name: text.decode() for name, text in papers.items()})
    place_papers(job, SHORT, papers)
    peer = (load(ADMIN / "active-readback.json") or {}).get("peer")
    # A seat-only heartbeat has no long ticket to co-sign.
    if peer and set(peer) != {"development"}:
        ask("share", run=job.run, peers=[{"role": "long", **{name: peer[name] for name in ("run", "job", "contract")}}])
    view = entry("submit", job.run)
    if view.get("state") == "held":
        return job.note("held", None, job=view["native"]["globaljobid"])
    if (SHORT / "runs" / job.run).exists():
        return job.note("queued", "the submission is still being confirmed: " + str(view.get("state")))
    raise Later(str(view.get("reason") or view.get("state")))


def long_step(job):
    native = LONG / "runs" / job.run
    if (native / "retired.json").exists():
        return give_back(job)
    if not native.exists():
        return start_long(job)
    held = load(native / "native-held.json")
    if held is None:
        operator("submit", job.run)                 # it sends nothing twice: with this Run's folder there it only recovers the answer
        return job.note("queued", "the submission is still being confirmed")
    seen, trouble = load(native / "observed.json"), load(native / "attention.json")
    until = time.strftime("%H:%M:%SZ", time.gmtime(load(LONG / "authority/approvals" / job.run / "long-grant.json")["cutoff"]))
    # The supervisor releases nothing that carries one of these two marks, and removes the job itself once its start window has passed.
    if (job.path / "cancel.json").exists() and not (native / "arm-intent.json").exists():
        if not trouble:
            store(native / "attention.json", {"job": held["job"], "reason": "cancelled-by-team", "at": int(time.time()), "retry": False}, once=True)
        return job.note("held", "cancelled; it leaves the queue after its start window, " + until, job=held["job"])
    if (native / "withdrawn.json").exists():
        return job.note("held", "总开关不放行，已经撤回，不会再起跑；起跑窗 %s 过后离开队列" % until + ("；needs a person: " + trouble["reason"] if trouble else ""), job=held["job"])
    if seen is None:
        words, more = waits(load(native / "waiting.json")) if not trouble else ("needs a person: " + trouble["reason"], {})
        return job.note("queued" if (native / "arm-intent.json").exists() else "held", words, job=held["job"], **more)
    start = seen["owner"]["started_at"]
    stop = min(load(LONG / "authority/approvals" / job.run / "long-grant.json")["term"], start + job.s["resources"]["seconds"])
    remind(job, stop)
    return job.note("running", trouble and "needs a person: " + trouble["reason"], job=held["job"], started_at=start, stops_at=stop)


def start_long(job):
    now = int(time.time())
    busy = [path.parent.name for path in (LONG / "runs").glob("*/native-held.json") if not (path.parent / "retired.json").exists()]
    if busy:
        raise Later("the long lane is taken by " + busy[0])
    beside(job)
    send_inputs(job)
    seen = ask("survey", cpus=job.s["resources"]["cpus"])
    papers = long_papers(job, int(time.time()), seen)
    ask("seal", run=job.run, lane="long", papers={name: text.decode("ascii") for name, text in papers.items()})
    place_papers(job, LONG, papers)
    ledger = LONG / "connections" / job.run
    ledger.mkdir(mode=0o700, exist_ok=True)
    os.close(os.open(ledger / "logins", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
    for verb in ("check", "submit"):
        code, answer, said = operator(verb, job.run)
        if (answer or {}).get("phase") == "waiting":        # NODEB said what is short, and nothing was handed in
            words, more = waits(answer)
            return job.note("waiting", words, **more)
        if verb == "check" and (code or not (answer or {}).get("ready")):
            raise Later(LOGIN if blocked() else "the long lane is not free or gave no clear answer: " + str((answer or {}).get("reason") or said or "nothing said"))
    if not (LONG / "runs" / job.run).exists():
        raise Later("the long entry did not take it now: " + str((answer or {}).get("reason") or said or "nothing said"))
    held = load(LONG / "runs" / job.run / "native-held.json")
    return job.note("held" if held else "queued", None if held else "the submission is still being confirmed", job=held and held["job"])


NOT_STARTED = (["this run was never submitted here"], ["prepared, but not started"])     # what mac/node.py says when it has looked and there is no start


def untouched(job):
    """True as long as the Mac runner was never asked to take this job."""
    return not (job.path / "handed.json").exists()


def give_way_back(job):
    """It was cut off on the Mac between its row in the ledger and its start, and may not start now: what it holds goes back, and it waits on."""
    told = node("unprepare", job.raw)
    if told["state"] != "waiting" or told.get("gaps") != NOT_STARTED[1]:
        why = "还没起跑，但占着的归还不了，要人看：" + ("; ".join(told.get("gaps") or []) or told["state"])
        job.note("waiting", why[:600])
        raise Stuck(why)


def mac_step(job):
    old = job.state()
    if time.time() - old.get("checked", 0) < AGAIN and old["state"] != "waiting":
        return old
    late = time.time() + job.s["resources"]["seconds"] + 160 > job.s["finish_by"]
    if old["state"] != "waiting" or not untouched(job):
        view = node("status", job.raw)              # it was handed over; perhaps this program stopped before it could write that down
        if view["state"] == "waiting" and view.get("gaps") in NOT_STARTED:     # any other waiting only says that it is not known just now
            if (job.path / "cancel.json").exists() or late:
                view = node("cancel", job.raw)
            else:
                try:
                    admitted(job.s)                 # it waited for room there; the switch may have gone back since
                except S.Refused:
                    if view["gaps"] == NOT_STARTED[1]:
                        give_way_back(job)
                    raise
                certain()
                view = node("submit", job.raw, "--inputs", str(job.path / "in"))
    elif (job.path / "cancel.json").exists():
        return ended(job, "cancelled", "cancelled before it started")
    else:
        if late:
            return ended(job, "failed", "it could not start in time for finish_by; nothing was run")
        admitted(job.s)
        certain()
        store(job.path / "handed.json", {"at": int(time.time())})
        view = node("submit", job.raw, "--inputs", str(job.path / "in"))
    if view["state"] in ("waiting", "unsupported"):
        raise Later("; ".join(view.get("gaps") or []) or str(view.get("reason") or "the Mac has no room now"))
    more = {"job": view.get("job"), "checked": time.time(), "outputs": view.get("outputs") or [], "usage": view.get("usage")}
    if view["state"] == "returned":
        need(view.get("folder"), "the Mac runner named no folder")
        if not (job.path / "returned").exists():
            (job.path / "returned").symlink_to(view["folder"])
    return job.note(view["state"], view.get("reason") or "; ".join(view.get("gaps") or []) or None, **more)       # its usage receipt is written by the Mac runner


def remind(job, stop):
    """One word to the team before a long job is stopped, so that it can save a checkpoint."""
    left, seconds = stop - time.time(), job.s["resources"]["seconds"]
    if 0 < left <= min(3600, max(1200, seconds // 10)) and not (job.path / "reminded.json").exists() and RECEIPTS.exists():
        text = "%s 将在 UTC %s 停止，起跑后不能加时长。请在这之前保存检查点，要接着跑请用新的业务键提交。" % (job.run, time.strftime("%m-%d %H:%M:%S", time.gmtime(stop)))
        try:
            code, _, _ = tool(RECEIPTS, "notice", seconds=20, data=S.encode({"run": job.run, "team": job.s["team"], "requester": job.s["requester"], "kind": "ending-soon", "text": text, "at": int(time.time())}))
        except ERRORS:
            return
        if code == 0:
            store(job.path / "reminded.json", {"at": int(time.time()), "stops_at": stop})


def receipt(job, state, reason, native=None, **measured):
    """What the usage receipt is made from. What was not measured is null. The first one stands."""
    r = job.s["resources"]
    row = {"spec": S.decode(job.raw), "site": job.row["site"], "lane": job.row["lane"], "job": native, "state": state, "queued_at": job.row["queued_at"], "started_at": None, "ended_at": None,
           "requested": {name: r[name] for name in ("cpus", "memory_mib", "disk_mib", "minutes")}, "returned": [], "exit_code": None, "reason": reason,
           "usage": dict.fromkeys(("memory_peak_bytes", "cpu_seconds", "wall_seconds", "disk_peak_bytes", "reclaimed_bytes")), **measured}
    if not (job.path / "receipt.json").exists():
        store(job.path / "receipt.json", row)


def ended(job, state, reason, native=None):
    """The end of a job that never started."""
    receipt(job, state, reason, native, ended_at=int(time.time()))
    return job.note(state, reason, job=native)


def give_back(job):
    """The site has let go of the job. Read its outputs, compare every digest, then report the usage once."""
    lane, run = job.row["lane"], job.run
    if lane == "short":
        end = load(SHORT / "runs" / run / "finished.json")
        ok, reason, starts, native = end["state"] == "verified", (end.get("report") or {}).get("reason") or (end.get("removed") or {}).get("reason"), end["starts"], end["job"]
    else:
        end = load(LONG / "runs" / run / "retired.json")
        ok, reason, starts, native = end["technical_ok"] is True, None, end["result"]["starts"], end["result"]["job"]
    left = ask("state", run=run, lane=lane)
    if ok and lane == "long":
        left = ask("accept", run=run)
        ok = left["accepted"] is True
    used, home = left["usage"], job.path / "returned"
    home.mkdir(mode=0o700, exist_ok=True)
    if starts and not (home / "job.log").exists():
        with open(home / ".log", "wb") as stream:
            far(["log", run, lane], out=stream)
        os.replace(home / ".log", home / "job.log")
    outputs = left["files"] if ok else []
    for row in outputs:
        path = home / "files" / S.relative(row["path"], "output")
        if row["return"] and not os.path.lexists(path):
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, part = tempfile.mkstemp(prefix=".return-", dir=job.path)
            try:
                with open(fd, "wb") as stream:
                    far(["get", run, lane, row["path"]], out=stream, seconds=3600)
                    stream.flush()
                    os.fsync(stream.fileno())
                need(os.path.getsize(part) == row["bytes"] and S.file_digest(part) == row["sha256"], "returned file differs from its digest: " + row["path"])
                os.chmod(part, 0o400)
                os.link(part, path)                 # never over a file that is already there
            finally:
                os.unlink(part)
    for row in outputs:                             # all of them once more, now that every file lies in its place
        need(not row["return"] or S.file_digest(home / "files" / row["path"]) == row["sha256"], "another file lies where this output belongs, both are kept: " + row["path"])
    if not ok:
        reason = reason or left.get("reason") or ("it never started" if not starts else "the command ended with exit " + str(used.get("exit_code")))
    begin = used.get("started_at") or used.get("started_ms") and used["started_ms"] // 1000
    ended_at = used.get("ended_at") or used.get("ended_ms") and used["ended_ms"] // 1000
    old = job.state()
    state = "returned" if ok else "failed"
    if not ok and not starts:
        if (job.path / "cancel.json").exists():
            state = "cancelled"
        elif ((SHORT if lane == "short" else LONG) / "runs" / run / "withdrawn.json").exists():
            state, reason = "withdrawn", WITHDRAWN
    usage = {name: used.get(name) for name in ("memory_peak_bytes", "cpu_seconds", "wall_seconds", "disk_peak_bytes")}
    usage["reclaimed_bytes"] = None
    begin = begin or old.get("started_at")
    receipt(job, state, reason, native, started_at=begin, ended_at=ended_at, usage=usage, exit_code=used.get("exit_code"),
            returned=[{name: row[name] for name in ("path", "bytes", "sha256")} for row in outputs if row["return"]])
    return job.note(state, reason, job=native, started_at=begin, ended_at=ended_at, usage=usage, outputs=outputs, exit_code=used.get("exit_code"))


def report(job):
    """Hand the usage receipt over, again and again until it is taken. Whatever happens here holds back nothing else. The Mac runner reports its own jobs."""
    if not (job.path / "receipt.json").exists() or (job.path / "receipt-sent.json").exists() or not RECEIPTS.exists():
        return
    try:
        code, _, said = tool(RECEIPTS, "record", data=(job.path / "receipt.json").read_bytes(), seconds=20)
        if code in (0, 3):                          # 3: another receipt for this Run is already kept there
            store(job.path / "receipt-sent.json", {"exit": code, "said": said, "at": int(time.time())})
    except ERRORS:
        pass


def step(job):
    """Carry one job as far as it can go now. Whatever goes wrong before its start leaves it waiting, with the reason."""
    old = job.state()                               # read under worker.lock: another call may have ended this job since it was listed
    if old["state"] in DONE:
        return old
    try:
        mac, base, unwanted = job.row["site"] == "Mac", SHORT if job.row["lane"] == "short" else LONG, (job.path / "cancel.json").exists()
        if not mac and not (base / "runs" / job.run).exists():
            if unwanted:
                return ended(job, "cancelled", "cancelled before it started")
            need(old["state"] == "waiting", "the lane has no record of this job although it was handed over; it is not submitted again")
        if mac:
            return mac_step(job)
        if old["state"] == "waiting" and not unwanted and not (base / "runs" / job.run).exists():
            admitted(job.s)
            if time.time() + job.s["resources"]["seconds"] + 160 > job.s["finish_by"]:
                return ended(job, "failed", "it could not start in time for finish_by; nothing was run")
        return short_step(job) if job.row["lane"] == "short" else long_step(job)
    except (Later, *ERRORS) as why:
        return job.note(old["state"], (str(why) or type(why).__name__)[:600])


def bookings():
    """Have NODEB count its shared booking table again when it is time, and write down for the health check what came of it. Holds nothing back."""
    try:
        path, now, old = HOME / "bookings.json", int(time.time()), {}
        try:
            old = load(path, {})
            if old["at"] <= now < old["again_at"]:
                return
        except Exception:
            pass
        try:
            new = {"ok": True, **ask("bookings")}
            new["again_at"] += 0
        except (Later, *ERRORS) as why:
            new = {"ok": False, "reason": words_of(why), "again_at": now + SOON}
            if type(old) is dict and type(old.get("closing")) is dict:
                kept = {k: v for k, v in old["closing"].items() if type(k) is str and type(v) is int}
                if kept:
                    new["closing"] = kept
        store(path, {**new, "at": now})
    except Exception:
        pass


def starting(job):
    """A released short job whose command has not begun and still may. The site gives it 45 seconds, and only the next drive starts it.
    Never raises: a folder that cannot be looked into is no reason to stop the round, and the alarm names it."""
    native = SHORT / "runs" / job.run
    try:
        if (job.row["site"], job.row["lane"]) != ("NODEB", "short") or any((native / name).exists() for name in ("payload-started.json", "finished.json")):
            return False
        released = (native / "release-intent.json").stat().st_mtime
    except OSError:
        return False
    try:
        until = load(native / "release-intent.json")["ticket"]["starts_by"] + 0
    except Exception:                               # not readable: the same time, counted from when it was written
        until = released + 60
    return time.time() < until


def work():
    """launchd starts this every 30 seconds. It ends at once when nothing is under way, and stays while a short job needs it."""
    lock = locked("worker.lock")
    if lock is None:
        return
    drive = None
    try:
        while True:
            try:
                troubles = seat_troubles()
            except Exception as why:                # whatever it is, the jobs go on
                troubles = {"MacSeatCannotBeSeen": (words_of(why), True)}
            alarm(troubles, "seat-attention.json", lambda kind: (kind, "NODEB" if kind.startswith("NODEB") else "Mac"))
            active, waiting, slow, (mine, broken) = False, [], [], listed()
            for job in mine:                        # first the short jobs that need this program for their start; only here are they released
                state = None
                try:                                # each on its own: what goes wrong with one holds back no other
                    state = job.state()["state"]
                    if (job.row["site"], job.row["lane"]) == ("NODEB", "short") and (state not in ("waiting", *DONE) or starting(job)) and not (SHORT / "runs" / job.run / "finished.json").exists():
                        drive = drive or drive_lock()
                        if drive is None:
                            job.note(state, "another program is driving the short lane")
                        else:                           # one that waits for NODEB's login keeps this program from nothing else; launchd starts it again soon
                            state = step(job)["state"]
                            active = state not in DONE and (starting(job) or not held_up()) or active
                        why = state not in DONE and in_the_way(job)
                        if why:
                            broken[job.run] = (why, True)
                    else:
                        (waiting if state == "waiting" else slow).append(job)
                except Exception as why:
                    broken[job.run] = (words_of(why), state in DONE)
            if any(starting(job) for job in mine):  # nothing else is done until its command has begun or its time is over
                time.sleep(1)
                continue
            if drive is not None and (slow or broken):      # whatever else drives this lane does not wait for a long transfer
                os.close(drive)
                drive = None
            if not (ADMIN / "ROTATION-PAUSE").exists():
                bookings()
            for job in slow:
                state = None
                try:
                    state = job.state()["state"]
                    report(job) if state in DONE else step(job)
                except Exception as why:
                    broken[job.run] = (words_of(why), state in DONE)
            alarm(broken)
            unsure = any(not ended for _, ended in broken.values())
            if not active and not (ADMIN / "ROTATION-PAUSE").exists():      # an installation or a renewal: what runs is still followed, nothing is begun
                # a job that was released needs its start within seconds, so nothing slow happens beside it
                for job in waiting:
                    try:
                        if unsure and not started(job) and not (job.path / "cancel.json").exists():
                            job.note("waiting", UNSURE + ", ".join(sorted(run for run, (_, ended) in broken.items() if not ended))[:300])
                            continue
                        if time.time() - load(job.path / "tried.json", {"at": 0})["at"] < AGAIN:
                            continue
                        if job.row["lane"] == "short" and job.row["site"] == "NODEB":
                            drive = drive or drive_lock()
                            if drive is None:
                                job.note("waiting", "another program is driving the short lane")
                                continue
                        store(job.path / "tried.json", {"at": int(time.time())})
                        if step(job)["state"] not in ("waiting", *DONE) or starting(job):
                            active = job.row["lane"] == "short" and job.row["site"] == "NODEB"
                            break
                    except Exception as why:        # it may have begun; nothing else begins in this round
                        broken[job.run] = (words_of(why), False)
                        alarm(broken)
                        break
            if not active:
                return
            time.sleep(1)
    finally:
        for fd in (drive, lock):
            if fd is not None:
                os.close(fd)


def drive_lock():
    """The lock of eval-declared/code/drive.py: only one program carries short jobs through their start."""
    fd = os.open(SHORT / "drive.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None


# ---------------------------------------------------------------- the seven operations

def room(s, raw, site):
    """(is there room now, or None when nobody can say; what stands in the way). Reserves nothing."""
    try:
        if site == "NODEB":
            seen = ask("survey", cpus=s["resources"]["cpus"], memory_mib=s["resources"]["memory_mib"])
            if seen["full"]:                        # trial_budget counts what it cannot read as taken; that is not the same as taken
                return None if "占用读不出" in seen["full"] else False, [seen["full"]]
            return seen["memory_free_mib"] >= s["resources"]["memory_mib"], []
        view = node("check", raw)
        gaps = view.get("gaps") or []
        if any(gap.startswith(("not known just now", "another call is at work here")) for gap in gaps):
            return None, gaps
        return view["state"] != "unsupported" and not gaps, gaps
    except (Later, *ERRORS) as why:
        said = str(why)[:300]
        if STALE in said:
            said = "NODEB 共用预约表过期或不合格，要等它刷新（" + STALE + "）"
        said = WAITS if said == LOGIN else said
        return False if "idle-physical-cores" in said else None, [said]


def check(raw):
    s = S.parse(raw)
    try:
        site, lane = where(s, int(time.time()))
    except S.Unsupported as why:
        return {"state": "unsupported", "gaps": why.gaps, "reserved": False}
    answer = {"state": "supported", "site": site, "lane": lane, "reserved": False, "room_now": None, "gaps": []}
    trial, allowed = phase()
    if trial and s["key"] not in allowed:
        answer["gaps"].append(TRIAL_ELSEWHERE)
    answer["room_now"], gaps = room(s, raw, site)
    answer["gaps"] += gaps
    return answer


def submit(raw):
    s = S.parse(raw)
    lock = locked("submit.lock", 60)
    need(lock is not None, "another submission is still being taken in; try again")
    try:
        entry_of_key = HOME / "keys" / (hashlib.sha256(s["key"].encode()).hexdigest() + ".json")
        first = load(entry_of_key)
        if first:                                   # the first submission stands, whatever has become of it
            job = Job(first["run"]) if (HOME / "runs" / first["run"] / "job.json").exists() else None
            same = first["spec_sha256"] == S.digest(raw)
            if job is None and same:
                return take_in(s, raw, first, gather(s))
            need(same, "this business key was already submitted with other content, as " + first["run"])
            need(job.s["key"] == s["key"] and job.run == s["run"], "the record of this key names another job")
            return {**job.view(), "already": True}
        admitted(s)
        old = known_key(s)
        need(old is None and not (HOME / "runs" / s["run"]).exists(), f"this key or Run is already known here, as {old or s['run']}")
        need(all(load(path)["run"] != s["run"] for path in (HOME / "keys").glob("*.json")), "this Run belongs to another business key")
        try:
            site, lane = where(s, int(time.time()))
        except S.Unsupported as why:
            return {"state": "unsupported", "gaps": why.gaps}
        now, gaps = room(s, raw, site)              # no room is waited for; room that nobody can read would only use up the key
        need(now is not None, UNREAD % site + "；".join(gaps))
        first = {"key": s["key"], "run": s["run"], "spec_sha256": S.digest(raw), "site": site, "lane": lane, "queued_at": int(time.time())}
        kept = gather(s)                            # a wrong or unreadable input is refused before the key is taken
        store(entry_of_key, first, once=True)
        return take_in(s, raw, first, kept)
    finally:
        os.close(lock)


def gather(s):
    """The inputs that lie on the Mac, copied and compared now. The team's own session may read its folders; the background program may not, and
    whatever happens to the originals later does not matter to the job."""
    rows = [row for row in s["inputs"] if row["at"] == "Mac"]
    need(shutil.disk_usage(HOME).free - sum(row["bytes"] for row in rows) >= 20 * 2 ** 30, "the Mac has no room for a copy of the inputs now")
    folder = Path(tempfile.mkdtemp(prefix=".new-", dir=HOME))
    try:
        (folder / "in").mkdir(mode=0o700)
        for row in rows:
            path, seen, size = folder / "in" / row["path"], hashlib.sha256(), 0
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with open(os.open(row["source"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as source, open(path, "xb") as copy:
                need(stat.S_ISREG(os.fstat(source.fileno()).st_mode), "input is not a plain file: " + row["path"])
                for chunk in iter(lambda: source.read(S.MIB), b""):
                    size += len(chunk)
                    need(size <= row["bytes"], "input is larger than declared: " + row["path"])
                    seen.update(chunk)
                    copy.write(chunk)
                copy.flush()
                os.fsync(copy.fileno())
            need((size, seen.hexdigest()) == (row["bytes"], row["sha256"]), "input differs from its declared size or digest: " + row["path"])
            path.chmod(0o400)
        return folder
    except BaseException as why:
        shutil.rmtree(folder)
        if isinstance(why, OSError):
            raise S.Refused("an input on the Mac cannot be copied: " + str(why)) from None
        raise


def take_in(s, raw, first, kept):
    """The whole job folder appears at once, with its inputs."""
    store(kept / "job.json", {"spec": raw.decode(), "site": first["site"], "lane": first["lane"], "queued_at": first["queued_at"]})
    os.rename(kept, HOME / "runs" / s["run"])
    return Job(s["run"]).view()


def quiet_step(job):
    """Do now what the background program would do within half a minute, unless it is at work already."""
    lock = locked("worker.lock", 25)
    if lock is not None:
        try:
            step(Job(job.run))
        finally:
            os.close(lock)
    return Job(job.run)


def started(job):
    base = SHORT if job.row["lane"] == "short" else LONG
    return job.state()["state"] != "waiting" or (not untouched(job) if job.row["site"] == "Mac" else (base / "runs" / job.run).exists())


def cancel(job):
    if job.state()["state"] in DONE:
        return job.view()
    native = (SHORT if job.row["lane"] == "short" else LONG) / "runs" / job.run
    if job.row["lane"] == "long" and (native / "withdrawn.json").exists():
        return job.view()                           # on its way out already, see long_step
    gone = "release-intent.json" if job.row["lane"] == "short" else "arm-intent.json"
    if job.row["site"] == "Mac" and job.state()["state"] != "waiting" or (native / gone).exists():
        return {**job.view(), "refused": "it has started or is starting; only a job that has not started can be cancelled"}
    if not (job.path / "cancel.json").exists():
        store(job.path / "cancel.json", {"at": int(time.time())})
    return quiet_step(job).view()


def extend(job, minutes=None, finish_by=None):
    lock = locked("worker.lock", 60)
    need(lock is not None, "the job is being started right now; ask for its status")
    try:
        job = Job(job.run)
        if started(job):
            return {**job.view(), "refused": "不能加：已经交给执行端，时长和期限都固定，截止见 stops_at"}
        s = S.decode(job.raw)
        if minutes is not None:
            s["resources"].pop("seconds", None)
            s["resources"]["minutes"] = minutes
        s["finish_by"] = finish_by if finish_by is not None else s["finish_by"]
        raw = S.encode(s)
        fresh = S.parse(raw)                        # finish_by stays inside the authority, or this refuses
        try:
            site, lane = where({**fresh, "node": job.row["site"]}, int(time.time()))
        except S.Unsupported as why:
            return {**job.view(), "refused": "; ".join(why.gaps)}
        need((site, lane) == (job.row["site"], job.row["lane"]), "with this time it would belong to the %s lane; cancel it and submit it under a new key" % lane)
        store(job.path / ("before-extend-%d.json" % time.time_ns()), job.row)
        store(job.path / "job.json", {**job.row, "spec": raw.decode()})
        return Job(job.run).view()
    finally:
        os.close(lock)


def fetch(job):
    view = job.view()
    if view["state"] == "returned" and job.row["site"] == "NODEB":
        for row in view["outputs"]:
            path = job.path / "returned/files" / row["path"]
            need(not row["return"] or path.exists() and S.file_digest(path) == row["sha256"], "returned file differs from its digest: " + row["path"])
    elif view["state"] == "returned":
        again = node("fetch", job.raw)              # it reads its files once more
        need(again["state"] == "returned" and again["outputs"] == view["outputs"], "the Mac runner no longer has these outputs as they were: " + "; ".join(again.get("gaps") or []))
    return view


def retention_lock(run):
    return locked(f"runs/{run}/nodeb-cleanup.lock")


def wait_for_cleanup(folder):
    """A granted unlink can finish even if the SSH connection or Mac reader exits."""
    try:
        issued = load(folder / STORAGE_GUARD, {"issued_ns": 0})["issued_ns"]
        elapsed = (time.clock_gettime_ns(time.CLOCK_MONOTONIC) - issued) / 10**9
        wait = STORAGE_GUARD_SECONDS - max(0, elapsed)    # also holds across a Mac reboot
    except ERRORS:
        wait = STORAGE_GUARD_SECONDS
    if wait > 0:
        time.sleep(wait)
        return True
    return False


def storage_evidence(request):
    """Read the current submitter rule and verify only the requested, previously returned files."""
    sys.path.insert(0, str(ROOT / "storage"))
    from integration.storage import (READ, TimeBudgetReached, directory, owned, read_control,
                                     snapshot, target, verify_digest)
    from integration.storage_jobs import MAC_SECONDS
    S.fields(request, ("run", "lane", "spec_sha256", "job", "paths", "permit"), "storage evidence")
    run, permit = request["run"], request["permit"]
    need(S.text(run, S.RUN) and type(permit) is bool and request["lane"] in ("short", "long")
         and S.text(request["spec_sha256"], S.SHA) and type(request["paths"]) is list, "清理证据请求不符")
    path = HOME / "runs" / run
    deadline = time.monotonic() + MAC_SECONDS
    with directory(str(path)) as folder:
        folder_info = os.fstat(folder)
        need(owned(folder_info) and not folder_info.st_mode & 0o077, "Mac 作业目录归属未核")
        guard = retention_lock(run) if permit else None
        try:
            need(not permit or guard is not None, "正在修改保留条件，整张单保留")
            row = read_control("job.json", folder)
            raw = row["spec"].encode()
            s = S.parse(raw)
            need((s["run"], S.digest(raw), row["site"], row["lane"])
                 == (run, request["spec_sha256"], "NODEB", request["lane"]), "Mac 提交件与 NODEB 不符")
            try:
                retention = S.retention(read_control("retention.json", folder)["retention"])
            except FileNotFoundError:
                retention = s["retention"]
            try:
                state = read_control("state.json", folder)
            except FileNotFoundError:
                raise S.Refused("作业还未到终态") from None
            need(state["state"] in DONE and state.get("job") == request["job"], "Mac 作业尚未结束或仍在取回")
            receipt = read_control("receipt.json", folder)
            need((receipt["site"], receipt["lane"], receipt["job"], receipt["state"], receipt["spec"])
                 == ("NODEB", request["lane"], request["job"], state["state"], S.decode(raw)), "Mac 取回回执与作业不符")
            names = set(request["paths"])
            need(names <= {one["path"] for one in s["outputs"] if one["return"]}, "清理请求含未登记取回的产物")
            copies = {one["path"]: one for one in receipt["returned"]}
            outputs = {one["path"]: one for one in state.get("outputs", [])}
            verified, kept = {}, {}
            eligible = retention["policy"] in ("disposable", "after_days") and retention.get("starts_at") != "business-accepted"
            for name in sorted(names if eligible else ()):
                try:
                    one = copies.get(name)
                    need(state["state"] == "returned" and one and outputs.get(name) == {**one, "return": True},
                         "Mac 没有该产物的已核取回证据")
                    with directory(str(path / "returned/files")) as root, target(root, name) as (parent, leaf):
                        with os.fdopen(os.open(leaf, READ, dir_fd=parent), "rb") as stream:
                            before = verify_digest(stream.fileno(), one, deadline)
                        need(snapshot(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == snapshot(before),
                             "Mac 产物在核对时变化")
                    verified[name] = {"bytes": one["bytes"], "sha256": one["sha256"]}
                except (ValueError, OSError, TimeBudgetReached) as exc:
                    kept[name] = str(exc) if isinstance(exc, ValueError) else "Mac 上的产物缺失或无法核对摘要"
            lease = permit and eligible and not kept
            if lease:
                # The guard is shared by separate Python processes, including on macOS with Python 3.9.
                store(path / STORAGE_GUARD, {"issued_ns": time.clock_gettime_ns(time.CLOCK_MONOTONIC)})
            return dict(ok=True, retention=retention, verified=verified, kept=kept, lease=lease,
                        guard_seconds=STORAGE_GUARD_SECONDS if lease else 0)
        finally:
            if guard is not None:
                os.close(guard)


def retention(job, raw=None):
    waited = False
    if raw is not None:
        wish = S.retention(S.decode(raw))
        guard = retention_lock(job.run) if job.row["site"] == "NODEB" else None
        need(guard is not None or job.row["site"] != "NODEB", "正在核对清理条件，稍后再改保留条件")
        try:
            if guard is not None:
                waited = wait_for_cleanup(job.path)
            store(job.path / "retention.json", {"retention": wish, "at": int(time.time()), "deletes": "nothing; registered only"})
        finally:
            if guard is not None:
                os.close(guard)
    answer = {"run": job.run, "registered": load(job.path / "retention.json", {"retention": job.s["retention"]})["retention"], "deleted": False}
    if waited:
        answer["notice"] = "登记前正有一次清理在核对，个别文件可能刚清掉，以后面的 nodeb_cleanup 为准。"
    cleaned = job.cleanup_view()
    if cleaned:
        answer["nodeb_cleanup"] = cleaned
    return answer


def given(name):
    return sys.stdin.buffer.read(S.MIB + 1) if name == "-" else Path(name).read_bytes()


def main(words):
    os.umask(0o077)
    need(HERE == Path.home() / "@@RESIDENT_DOTDIR@@" / ROOT.name / "jobs/code" and sys.flags.isolated, "run the installed program with python3 -IBS")
    if words == ["storage-evidence"]:
        try:
            answer = storage_evidence(S.decode(sys.stdin.buffer.read(S.MIB + 1)))
        except ERRORS as exc:
            answer = dict(ok=False, reason=str(exc) if isinstance(exc, ValueError) else "保留条件或交付证据读不出")
        print(json.dumps(answer, ensure_ascii=True), flush=True)
        return
    for name in ("runs", "keys"):
        (HOME / name).mkdir(mode=0o700, parents=True, exist_ok=True)
    verb, rest = (words[0], words[1:]) if words else (None, [])
    if verb == "work" and not rest:
        return work()
    if verb in ("check", "submit") and len(rest) == 1:
        answer = {"check": check, "submit": submit}[verb](given(rest[0]))
    elif verb == "retention" and len(rest) in (1, 2):
        answer = retention(Job(rest[0]), given(rest[1]) if rest[1:] else None)
    elif verb == "extend" and len(rest) in (3, 5) and set(rest[1::2]) <= {"--minutes", "--finish-by"} and all(re.fullmatch("[0-9]{1,12}", word) for word in rest[2::2]):
        wish = dict(zip(rest[1::2], map(int, rest[2::2])))
        answer = extend(Job(rest[0]), wish.get("--minutes"), wish.get("--finish-by"))
    elif verb in ("status", "cancel", "fetch") and len(rest) == 1:
        answer = {"status": Job.view, "cancel": cancel, "fetch": fetch}[verb](Job(rest[0]))
    else:
        sys.exit(__doc__)
    print(json.dumps(answer, ensure_ascii=False, sort_keys=True), flush=True)
    if answer.get("state") == "unsupported" or "refused" in answer:
        sys.exit(2)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except S.Refused as why:
        print(json.dumps({"state": "refused", "reason": str(why)}, ensure_ascii=False))
        sys.exit(2)
