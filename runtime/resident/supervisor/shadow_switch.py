#!/usr/bin/python3 -IBS
"""shadow_switch.py check                                What is in force, on disk, running and unsettled. Reads only
shadow_switch.py install  --go msg_<order>            Jobs that start from now on get the candidate Shadow of HTCondor 26.0.4
shadow_switch.py withdraw --go msg_<order> [--urgent]  Jobs that start from now on get the Shadow of the image again
shadow_switch.py recover  --go msg_<same order>       After an interrupted install or withdraw: back to the Shadow of the image, with proof

Only an urgent withdrawal can leave running jobs in place. All mutations take the existing
queue lock. An interrupted change is recovered under the same order, never reinstalled.
Exit 0: completed, 1: declined or rolled back, 3: unresolved, 4: committed but cleanup/output failed."""
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
SHORT = Path("@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-20261228/retry-02/a2-short-by-ticket-r4")
SHORT_SEAL = "@@SHORT_SEAL@@"     # its reviewed loader, bindings and rule checks are used here
CANDIDATE = "@@SHADOW_CANDIDATE_SHA@@"
ORIGINAL = "@@SHADOW_ORIGINAL_SHA@@"
OLD, NEW = "/usr/sbin/condor_shadow", "@@CUSTOM_CONDOR_SHADOW@@"
DROP, ROOM = "/etc/condor/config.d/98-@@NAMESPACE@@-shadow-reconnect.conf", "@@SHADOW_SWITCH_DIR@@"
LINE = ("SHADOW = %s\n" % NEW).encode()
ROLE, SCHEMA, OWNER = "submit@submit", "@@NAMESPACE@@.shadow-switch/3", 0
ORDER = re.compile(r"msg_[0-9a-f]{12}")


def line_for(installation):
    need(ORDER.fullmatch(installation), "invalid installation order")
    return b"# " + SCHEMA.encode() + b" " + installation.encode() + b"\n" + LINE


SAME = ("MAX_JOBS_RUNNING", "SYSTEM_PERIODIC_HOLD", "SHADOW_LAZY_QUEUE_UPDATE", "QUEUE_SUPER_USERS", "PROTECTED_JOB_ATTRS", "JOB_TRANSFORM_NAMES",
        "SUBMIT_REQUIREMENT_NAMES", "SUBMIT_REQUIREMENT_ProductionRetry", "SUBMIT_REQUIREMENT_Capacity", "@@NAMESPACE_UPPER@@_ProductionAdmission", "SPOOL",
        "LOCAL_CONFIG_DIR", "LOCAL_CONFIG_FILE", "SEC_ENABLE_MATCH_PASSWORD_AUTHENTICATION")
# Each install owns its own line. Both the rollback and any later withdrawal close
# that installation, even if their host-side approval numbers are different.
ACT = r"""
import fcntl, hashlib, os, signal, stat, sys, time
signal.alarm(10)
verb, go, room, program, line, program_sha, line_sha = sys.argv[1:]
data = sys.stdin.buffer.read()
os.umask(0o022)

def sync(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    os.fsync(fd)
    os.close(fd)

def ours(path, want, mode):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == mode):
        sys.exit("someone else's file is at " + path)
    with open(path, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() != want:
            sys.exit("someone else's file is at " + path)
    return True

def publish(path, want, mode):
    folder, temp = os.path.dirname(path), room + "/new-" + go
    if hashlib.sha256(data).hexdigest() != want or os.path.realpath(folder) != folder:
        sys.exit("other bytes arrived, or not a plain folder")
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    os.link(temp, path)
    os.unlink(temp)
    sync(room)
    sync(folder)

os.makedirs(room, exist_ok=True)
os.makedirs(os.path.dirname(program), exist_ok=True)
if os.path.realpath(room) != room or os.stat(room).st_uid != os.geteuid():
    sys.exit("not a plain folder")
lock, closed = os.open(room + "/lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), room + "/closed-" + go
for _ in range(50):
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        time.sleep(.1)
else:
    sys.exit("another writer in the container has not ended yet")
removed = room + "/removed-" + go
if verb == "close":
    if os.path.lexists(removed):
        sync(room)
        sys.exit(0)
    if not os.path.lexists(closed):
        os.close(os.open(closed, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    temp = room + "/new-" + go
    if os.path.lexists(temp):
        os.unlink(temp)
    sync(room)
    if ours(line, line_sha, 0o644):
        os.unlink(line)
    sync(os.path.dirname(line))
    os.close(os.open(removed, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    sync(room)
elif os.path.lexists(closed) or os.path.lexists(removed):
    sys.exit("this order is closed")
elif verb == "program":
    ours(program, program_sha, 0o755) or publish(program, program_sha, 0o755)
elif verb == "line":
    if not ours(program, program_sha, 0o755) or ours(line, line_sha, 0o644):
        sys.exit("the program is not there, or the line is there already")
    publish(line, line_sha, 0o644)
else:
    sys.exit("unknown step")
"""
# guest side, reads only: the schedd, every Shadow, the files in question. On site not even root may see which program file a daemon of HTCondor
# runs (no SYS_PTRACE in the container). ShadowLog names it at the start of each Shadow.
LOOK = r"""
import hashlib, json, os, re, stat, sys
from pathlib import Path
log, starts, started = sys.argv[1], {}, []
if os.path.exists(log):
    with open(log, "rb") as f:
        f.seek(max(0, os.path.getsize(log)-(4 << 20)))
        text = f.read().decode(errors="replace")
    for block in text.split("** condor_shadow (CONDOR_SHADOW) STARTING UP")[1:]:
        found = [re.search(rule, block[:1500]) for rule in (r"\*\* (/\S+)", r"\*\* \$CondorVersion: ([^$]*?) *\$", r"\*\* PID = (\d+)")]
        if all(found):
            started.append({"pid": int(found[2][1]), "program": found[0][1], "version": found[1][1]})
            starts[started[-1]["pid"]] = started[-1]
def about(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return {"sha256": "not a plain file"}
    data = Path(path).read_bytes()
    if path == sys.argv[-1]:
        match = re.match(rb"# @@NAMESPACE@@\.shadow-switch/3 (msg_[0-9a-f]{12})\n", data)
        if match:
            installation.append(match[1].decode())
    return {"sha256": hashlib.sha256(data).hexdigest(), "mode": oct(stat.S_IMODE(st.st_mode)), "uid": st.st_uid, "links": st.st_nlink}
installation = []
daemons = {"condor_schedd": [], "condor_shadow": []}
for p in Path("/proc").glob("[0-9]*"):
    try:
        name = (p/"comm").read_text().strip()
        if name in daemons:
            daemons[name].append({"pid": int(p.name), "since": int((p/"stat").read_text().rsplit(")", 1)[1].split()[19])})
    except OSError:
        pass
print(json.dumps({"schedd": daemons["condor_schedd"], "shadows": [{**row, "program": starts.get(row["pid"], {}).get("program")} for row in daemons["condor_shadow"]],
                  "last_start": started[-1] if started else None, "files": {path: about(path) for path in sys.argv[2:]}, "installation": installation[0] if installation else None}))
"""


class Unsettled(Exception):
    """It is not proven what is in force. The order stays open and the STOP files stay."""


def need(condition, words):
    if not condition:
        raise ValueError(words)


def said(why):
    return str(why) or type(why).__name__


class Switch:
    """The container. call(argv, data, timeout) runs one program there as root and raises when it fails. rules() proves the protected rules of the
    schedd and names them."""
    def __init__(self, call, rules):
        self.plain, self.rules, self.until = call, rules, time.monotonic()+60

    def remaining(self):
        left = self.until - time.monotonic()
        if left <= 0:
            raise TimeoutError("switch deadline reached")
        return left

    def call(self, argv, data=None):
        left = self.remaining()
        return self.plain(argv, data, min(15, left))

    def now(self, *names):
        rows = [line.strip() for line in self.call(["/usr/bin/condor_config_val", "-schedd", "-name", ROLE, *names]).decode().splitlines()]
        need(len(rows) == len(names), "the schedd did not answer for each setting")
        return rows

    def view(self):
        shadow, log, *same = self.now("SHADOW", "SHADOW_LOG", *SAME)
        seen = json.loads(self.call(["/usr/bin/python3", "-IBS", "-c", LOOK, log, OLD, NEW, DROP]))
        need(len(seen["schedd"]) == 1, "not exactly one schedd")
        queue = json.loads(self.call(["/usr/bin/condor_q", "-name", ROLE, "-allusers", "-nobatch", "-json", "-attributes", "GlobalJobId,JobStatus,NumJobStarts,CIRunId,RemoteHost"]).strip() or b"[]")
        need((seen["files"][OLD] or {}).get("sha256") == ORIGINAL, "the image has another Shadow than the one that was examined")
        def disk(path, want, mode):
            row = seen["files"][path]
            return "absent" if row is None else "ours" if row == {"sha256": want, "mode": mode, "uid": OWNER, "links": 1} else "someone else's"
        installation = seen.get("installation")
        program = disk(NEW, CANDIDATE, "0o755")
        line = disk(DROP, sha256(line_for(installation)).hexdigest() if installation else "", "0o644")
        state = {(OLD, "absent"): "original", (NEW, "ours"): "candidate" if program == "ours" else "mixed"}.get((shadow, line), "mixed")
        return {"state": state, "installation": installation, "in_force": shadow, "on_disk": {"program": program, "line": line}, "schedd": seen["schedd"][0], "shadows": seen["shadows"],
                "last_start": seen["last_start"], "queue": queue, "same": dict(zip(SAME, same))}

    def act(self, verb, go, data=b""):
        self.call(["/usr/bin/python3", "-IBS", "-c", ACT, verb, go, ROOM, NEW, DROP, CANDIDATE, sha256(line_for(go)).hexdigest()], data)

    def reread(self, target):
        """Tell the schedd to read its configuration again and wait until the running process answers with the target."""
        self.call(["/usr/sbin/condor_reconfig", "-name", ROLE, "-daemon", "schedd"])
        end = time.monotonic()+10
        while True:
            after = self.view()
            if after["in_force"] == target:
                return after
            need(time.monotonic() < end, "the running schedd did not take up the path")
            time.sleep(.25)

    def unchanged(self, before, after, process=True):
        differ = [name for name in SAME if after["same"][name] != before["same"][name]]
        need(not differ, "another setting changed as well: " + ", ".join(differ))
        need(not process or after["schedd"] == before["schedd"], "the schedd is another process now")
        need(after["rules"] == before["rules"], "the protected rules changed")

    def forward(self, go, program, before, guard):
        self.act("program", go, program)
        links = self.call(["/usr/bin/ldd", NEW]).decode()
        need("not found" not in links and "=>" in links, "a library is missing for the candidate")
        ready = guard()
        self.unchanged(before, ready)
        need(ready["state"] == "original", "configuration changed before publication")
        self.act("line", go, line_for(go))
        self.reread(NEW)
        after = guard()
        need(after["state"] == "candidate" and after["installation"] == go, "the installed files read back differently")
        self.unchanged(before, after)
        return after

    def back(self, installation, before, guard, recover=False):
        for left in (2, 1, 0):
            ready = guard()
            self.unchanged(before, ready, not recover)
            need(ready["installation"] in (None, installation), "different installation")
            try:
                self.act("close", installation)
                break
            except (OSError, ValueError, subprocess.SubprocessError):
                if not left or self.remaining() <= 3:
                    raise
                time.sleep(3)
        self.reread(OLD)
        after = guard()
        need(after["state"] == "original", "the files read back differently")
        self.unchanged(ready, after)
        return after


def publish(path, data):
    """Same-directory exclusive rename on the Mac. No hard-link interval or replacement."""
    from protected_io import sync
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint
    temp = path.with_name("." + path.name + "." + os.urandom(12).hex())
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(fd, 0o400)
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        if rename(os.fsencode(temp), os.fsencode(path), 4):  # Darwin RENAME_EXCL
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path)
        sync(path.parent)
    finally:
        temp.unlink(missing_ok=True)


class Ledger:
    def __init__(self, admin, go, fences=()):
        need(ORDER.fullmatch(go), "bad order")
        self.go, self.fences = go, fences
        self.intent, self.done = (admin/("shadow-switch-%s.%s.json" % (go, n)) for n in ("intent", "done"))

    def read(self, path):
        from order_model import encode
        from protected_io import object_file
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        row = object_file(path, 131072, os.getuid(), 0o400)
        need(type(row) is dict, "malformed record " + path.name)
        checksum = row.pop("sha256")
        need(row["go"] == self.go and row["schema"] == SCHEMA and checksum == sha256(encode(row)).hexdigest(),
             "bad record " + path.name)
        return dict(row, sha256=checksum)

    def load(self):
        try:
            intent, done = self.read(self.intent), self.read(self.done)
            if not intent:
                need(done is None, "result without intent")
                return None, None
            installing = intent["action"] == "install"
            need(intent["action"] in ("install", "withdraw") and type(intent["urgent"]) is bool
                     and not (installing and intent["urgent"]) and type(intent["own_a2"]) is bool
                     and intent["before"]["state"] == ("original" if installing else "candidate")
                     and intent["installation"] == (self.go if installing else intent["before"]["installation"])
                     and ORDER.fullmatch(intent["installation"]) and re.fullmatch("[0-9a-f]{64}", intent["container"]),
                     "inconsistent intent")
            if done:
                need(done["intent"] == intent["sha256"] and done["action"] == intent["action"]
                     and done["outcome"] in (("installed", "put-back") if installing else ("withdrawn",))
                     and done["after"]["state"] == ("candidate" if done["outcome"] == "installed" else "original")
                     and done["after"]["installation"] == (self.go if done["outcome"] == "installed" else None),
                     "inconsistent result")
            return intent, done
        except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError) as why:
            raise Unsettled("unreadable or inconsistent order %s: %s" % (self.go, said(why))) from why

    def save(self, path, **value):
        from order_model import encode
        row = {"schema": SCHEMA, "go": self.go, **value}
        row["sha256"] = sha256(encode(row)).hexdigest()
        publish(path, encode(row))
        need(self.read(path) == row, "record did not read back")
        return row

    def gates(self, intent, action):
        from order_model import encode
        from protected_io import read, sync
        mark = encode(dict(schema=SCHEMA, go=self.go, intent=intent["sha256"], reason="Shadow change unsettled"))
        if action != "release" and not intent["own_a2"]:
            need(os.path.lexists(self.fences[1]), "preexisting A2 STOP disappeared")
        owned = self.fences[:2 if intent["own_a2"] else 1]
        for path in reversed(owned) if action == "release" else owned:
            if action == "claim" and not os.path.lexists(path):
                publish(path, mark)
            if action == "release" and not os.path.lexists(path):
                continue
            try:
                same = read(path, 4096, os.getuid(), 0o400) == mark
            except (OSError, ValueError) as why:
                raise Unsettled("unreadable STOP: " + str(path)) from why
            if not same:
                raise Unsettled("STOP ownership changed: " + str(path))
            if action == "release":
                path.unlink()
                sync(path.parent)


def unsettled(admin):
    names = {p.name.rsplit(".", 2)[0].removeprefix("shadow-switch-") for p in admin.iterdir()
             if p.name.startswith("shadow-switch-") and p.name.endswith((".intent.json", ".done.json"))}
    pending = []
    for name in sorted(names):
        try:
            intent, done = Ledger(admin, name).load()
            if intent and done:
                continue
        except (ValueError, Unsettled):
            pass
        pending.append(name)
    return pending



def answer(row):
    """Without the long texts of the settings, which are in the records."""
    def short(part):
        return {name: short(value) for name, value in part.items() if name != "same"} if isinstance(part, dict) else part
    print(json.dumps(short(row), sort_keys=True), flush=True)


def operate(verb, go, urgent, work, client, lock, lane, admin, fences, nothing_open):
    """One absolute deadline covers the sealed client's calls and file operations too."""
    held = None if verb == "check" else lock(lane.OLD_LOCK, os.getuid())
    start = time.monotonic()

    def expired(*_):
        raise TimeoutError("switch deadline reached")

    def limit(seconds):
        work.until = start + seconds
        signal.setitimer(signal.ITIMER_REAL, work.remaining())

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        limit(60 if verb in ("install", "check") else 90)
        return transaction(verb, go, urgent, work, client, lane, admin, fences, nothing_open, limit)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        if held is not None:
            os.close(held)


def transaction(verb, go, urgent, work, client, lane, admin, fences, nothing_open, limit):
    from protected_io import object_file

    intent, batch = None, None
    book = Ledger(admin, go, fences) if go else None

    def window():
        nonlocal batch
        work.remaining()
        need(not os.path.lexists(admin/"ROTATION-PAUSE"), "a renewal is under way")
        need(not any(os.path.lexists(path) for path in lane.nonmutation()[1:]), "a shared stop is set")
        if intent and intent["container"] != client.p["submit_id"]:
            raise Unsettled("Submit ID differs from the recorded order")
        try:
            plan = object_file(admin/"plan.json", owner=os.getuid(), mode=0o400)
            now = int(time.time())
            due = lane.activation(plan, now)
            rows = []
            for path in sorted(lane.ACTIVATIONS.glob("b*/activation.json"))[-80:]:
                row = object_file(path, owner=os.getuid())
                if row["generation"] == lane.GEN and row["batch"] == path.parent.name and row["activated_at"] <= now:
                    rows.append(row)
            last = max(rows, key=lambda r: (r["activated_at"], r["common_not_after"]))
            need(last["renew_at"] == due and last["common_not_after"] == due + 1200, "inconsistent renewal")
            current = (last["batch"], last["activated_at"], due)
            need(batch is None or current == batch, "a renewal took place during the change")
            batch = current
        except (OSError, ValueError, KeyError, TypeError) as why:
            raise Unsettled("renewal not established: " + said(why)) from why
        need(now - last["activated_at"] >= 300 and now + 320 < due,
             "within 300 s after or 320 s before a renewal (next at %s)" % time.strftime("%H:%M:%SZ", time.gmtime(due)))

    def guard(snapshot=None):
        window()
        if intent:
            book.gates(intent, "verify")
        else:
            need(not os.path.lexists(fences[0]), "@@DEFAULT_TEAM@@ STOP is set")
        need(client.inspect() == client.binding, "the containers changed")
        rules = work.rules() if snapshot is None else None
        view = work.view() if snapshot is None else snapshot
        queue, shadows = view["queue"], view["shadows"]
        if urgent and queue:
            need(len(queue) == len(shadows) and all(r["JobStatus"] == 2 and r["NumJobStarts"] == 1 for r in queue),
                 "urgent withdrawal allows running jobs only")
            if intent:
                before = intent["before"]
                need(all(r in before["queue"] for r in queue) and all(s in before["shadows"] for s in shadows),
                     "a new job or Shadow appeared")
            nothing_open(queue)
        else:
            need(queue == [] and shadows == [], "the queue of all users must be empty and no Shadow running")
            nothing_open()
        window()
        if intent:
            book.gates(intent, "verify")
        work.remaining()
        return dict(view, rules=rules)

    def installed(view):
        source, result = Ledger(admin, view["installation"]).load()
        if not result or result["outcome"] != "installed" or source["container"] != client.p["submit_id"]:
            raise Unsettled("installation receipt missing or for a different Submit")
        for path in admin.glob("shadow-switch-*.done.json"):
            order = path.name[len("shadow-switch-"):-len(".done.json")]
            earlier, _ = Ledger(admin, order).load()
            if earlier and earlier["action"] == "withdraw" and earlier["installation"] == view["installation"]:
                raise Unsettled("installation has already been withdrawn")

    pending = unsettled(admin)
    if verb == "check":
        view, trouble, rules = work.view(), None, None
        try:
            rules = work.rules()
            if view["state"] == "candidate":
                installed(view)
        except (Unsettled, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as why:
            trouble = said(why)
        uncertain = False
        try:
            guard(view)
            ready = "yes"
        except (Unsettled, OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as why:
            ready, uncertain = said(why), isinstance(why, Unsettled)
        answer({**view, "rules": rules, "rules_trouble": trouble, "unsettled": pending, "window_open": ready})
        return 0 if (view["state"] != "mixed" and not pending and not uncertain
                     and not os.path.lexists(fences[0]) and rules and not trouble) else 3

    others = [name for name in pending if name != go]
    if others:
        raise Unsettled("unsettled: %s. Run recover with that order first" % ", ".join(others))
    intent, done = book.load()

    def report(row, again=False):
        try:
            book.gates(intent, "release")
            answer(dict(row, again=True) if again else row)
        except (OSError, ValueError) as why:
            sys.stderr.write("record committed; check cleanup and replay this order: %s\n" % said(why))
            return 4
        return 0 if row["outcome"] != "put-back" or verb == "recover" else 1

    if done:
        need(verb in ("recover", done["action"]), "this order was for " + done["action"])
        if intent["container"] != client.p["submit_id"]:
            raise Unsettled("Submit ID differs from the recorded order")
        return report(done, True)
    if intent and verb != "recover":
        raise Unsettled("this order was begun and is unsettled")
    need(intent or verb != "recover", "no such order was begun")

    def finish(outcome, after, **more):
        work.remaining()
        book.save(book.done, action=intent["action"], intent=intent["sha256"], outcome=outcome,
                  ended=int(time.time()), after=after, **more)
        return book.load()[1]

    def back():
        return work.back(intent["installation"], intent["before"], guard, recover=verb == "recover")

    if verb == "recover":
        urgent = intent["urgent"]
        try:
            window()
            book.gates(intent, "claim")
            row = finish("withdrawn" if intent["action"] == "withdraw" else "put-back", back(), by="recover")
        except BaseException as why:
            _, row = book.load()
            if not row:
                raise Unsettled(said(why)) from why
        return report(row)

    before = guard()
    if verb == "install":
        program = (HERE/"condor_shadow").read_bytes()
        need(sha256(program).hexdigest() == CANDIDATE, "not the examined candidate")
        need(before["state"] == "original" and before["on_disk"]["program"] != "someone else's",
             "the original Shadow must be in force and no other file in the way")
    else:
        need(before["state"] == "candidate", "the candidate is not in force")
        installed(before)

    try:
        intent = book.save(book.intent, action=verb, urgent=urgent, began=int(time.time()), container=client.p["submit_id"],
                           installation=go if verb == "install" else before["installation"],
                           own_a2=not os.path.lexists(fences[1]), before=before, nonce=os.urandom(16).hex())
        book.gates(intent, "claim")
        if verb == "install":
            row = finish("installed", work.forward(go, program, before, guard))
        else:
            row = finish("withdrawn", back())
    except BaseException as why:
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(number, signal.SIG_IGN)
        intent, row = book.load()
        need(intent, "nothing was changed: " + said(why))
        if not row:
            if verb != "install":
                raise Unsettled(said(why)) from why
            try:
                limit(150)  # same origin as 60 s for install, at least 90 s reserved for putting back
                window()
                book.gates(intent, "claim")
                row = finish("put-back", back(), cause=said(why)[:400])
            except BaseException as again:
                _, row = book.load()
                if not row:
                    raise Unsettled("%s. Then, on the way back: %s" % (said(why), said(again))) from why
    code = report(row)
    if code == 1:
        raise ValueError("not installed. The original Shadow is proven to be in force again: " + row["cause"])
    return code


def only_running(queue, client, plan, lane, finish):
    """Urgent withdrawal. Account for each open receipt and each busy slot by native ID."""
    from order_model import decode
    from protected_io import directory
    jobs = {r["CIRunId"]: r["GlobalJobId"] for r in queue}
    busy = {r["RemoteHost"] for r in queue}
    need(len(jobs) == len(queue) == len(busy) and all(lane.RUN.fullmatch(k) and finish.ID.fullmatch(v)
         for k, v in jobs.items()), "ambiguous running jobs")
    uid = os.getuid()
    for path in directory(lane.ROOT/"runs", uid).iterdir():
        directory(path, uid)
        scope = finish.record(path/"submit-intent.json")["scope"]
        need(lane.RUN.fullmatch(path.name) and scope["run"] == path.name, "different @@DEFAULT_TEAM@@ intent")
        if not os.path.lexists(path/"finished.json"):
            if path.name == finish.LEGACY09_RUN:
                need(scope["key"] == "@@LEGACY_BATCH_PREFIX@@3-legacy-09" and path.name not in jobs, "different 09 receipt")
                finish.accepted_09(directory(lane.ROOT/"authority", uid))
            else:
                held = finish.record(path/"native-held.json")
                need(held["scope"] == scope and jobs.get(path.name) == held["native"]["globaljobid"]
                     and path.name in jobs and os.path.lexists(path/"release-intent.json"), "other @@DEFAULT_TEAM@@ work pending")
            continue
        final = finish.record(path/"finished.json")
        job = final["job"]
        need(path.name not in jobs and finish.ID.fullmatch(job) and final["state"] in ("verified", "failed")
             and finish.same(final, {"run":path.name, "key":scope["key"], "starts":1}), "inconsistent @@DEFAULT_TEAM@@ terminal")
        if "removed" in final:
            need(finish.removed_once(final, job), "inconsistent removal")
        else:
            need(finish.same(final["native"], {"globaljobid":job, "jobstatus":4, "numjobstarts":1})
                 and finish.same(final["report"], {"run":path.name, "job":job, "contract":scope["contract"],
                 "outcome":"ok" if final["state"] == "verified" else "failed"}), "inconsistent @@DEFAULT_TEAM@@ report")
    journal = directory(lane.ADMIN/"journal", uid)
    for path in [*directory(lane.ADMIN/"ready", uid).glob("*.json"), *journal.glob("*.release-intent")]:
        grant = finish.record(path)["grant"]
        name, end = path.stem, journal/(path.stem+".terminal")
        if name == finish.PUB or (name == finish.CP7 and not os.path.lexists(end)):
            finish.prior_journal(journal, name, grant)
        elif name in jobs:
            need(grant["run_id"] == name and grant["global_job_id"] == jobs[name] and not os.path.lexists(end),
                 "different running grant")
        else:
            need(grant["run_id"] == name and finish.ID.fullmatch(grant["global_job_id"]) and
                 finish.same(finish.record(end)["job"], {"cirunid":name, "jobstatus":4, "numjobstarts":1,
                 "globaljobid":grant["global_job_id"]}), "other resident work pending")
    fields = "Name,Machine,MyAddress,DaemonStartTime,LastHeardFrom,State,Activity,@@NAMESPACE_UPPER@@LongAdmission,@@NAMESPACE_UPPER@@EvalAdmission,@@NAMESPACE_UPPER@@Admission"
    rows = decode(client.command(["container","exec","--user","0:0",client.p["cm_id"],"/usr/bin/condor_status",
                  "-constraint",'Machine =?= "@@REMOTE_MACHINE@@"',"-json","-attributes",fields]))
    site = plan["sites"]["nodeb"]
    need(len(rows) == 2 and {r["Name"] for r in rows} == {finish.SLOT, finish.SHORT}, "two slots required")
    for row in rows:
        active = row["Name"] in busy
        need(finish.same(row, {"Machine":"@@REMOTE_MACHINE@@", "MyAddress":site["address"], "DaemonStartTime":site["daemon_start"]})
             and 0 <= int(time.time()) - row["LastHeardFrom"] < 60
             and (row["State"],row["Activity"]) == (("Claimed","Busy") if active else ("Unclaimed","Idle")),
             "other busy, stale or replaced slot")
        if not active:
            keys = ("@@NAMESPACE_UPPER@@LongAdmission",) if row["Name"] == finish.SLOT else ("@@NAMESPACE_UPPER@@Admission","@@NAMESPACE_UPPER@@EvalAdmission")
            need(all(row[k] is False for k in keys), "idle matcher open")



def reviewed(folder, seal):
    """The whole time-limit package, with the list that pins the release behind it."""
    need(sha256((folder/"SHA256SUMS").read_bytes()).hexdigest() == seal, "the reviewed time-limit package is not where it was")
    for line in (folder/"SHA256SUMS").read_text().splitlines():
        want, name = line.split(None, 1)
        need(sha256((folder/name).read_bytes()).hexdigest() == want, "changed: " + name)


def main(args):
    verb = args[0] if args else ""
    urgent = args[-1:] == ["--urgent"]
    rest = args[1:-1] if urgent else args[1:]
    need(args == ["check"] or verb in ("install", "withdraw", "recover") and (verb == "withdraw" or not urgent)
         and len(rest) == 2 and rest[0] == "--go" and re.fullmatch("msg_[0-9a-f]{12}", rest[1]), __doc__)
    reviewed(SHORT, SHORT_SEAL)
    sys.path.insert(0, str(SHORT/"src"))
    from adapter import CONFIG, current, engine, load_release
    from cut import verify_shadow
    import finish
    module, lane = load_release()
    from joint import ADMIN, STATE
    from protected_io import object_file
    client = module["Resident"]()
    read = engine(client)                               # refuses another container or image

    def call(argv, data, timeout):
        done = subprocess.run([*client.docker, "container", "exec", *(["-i"] if data is not None else []), "--user", "0:0", "--env", "CONDOR_CONFIG="+CONFIG,
                               client.p["submit_id"], *argv], input=data, stdin=subprocess.DEVNULL if data is None else None, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout, env={"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": "/var/empty"})
        need(done.returncode == 0, "%s ended with %d: %s" % (argv[0], done.returncode, done.stderr.decode(errors="replace").strip()[-200:]))
        return done.stdout

    def rules():
        """The file of the time limits, the protected grant with its reset, the submission gate and the limits, each compared with the reviewed text."""
        label, policy = current(read)
        verify_shadow(read)
        return [label, policy]

    def nothing_open(queue=()):
        plan = object_file(ADMIN/"plan.json", owner=os.getuid(), mode=0o400)
        if queue:
            return only_running(queue, client, plan, lane, finish)
        try:
            finish.no_pending(lane.ROOT, ADMIN)
        except FileNotFoundError as why:
            raise ValueError("a run has not ended yet: " + Path(why.filename).parent.name) from why
        finish.free_slots(client, plan)

    return operate(verb, rest[1] if rest else None, urgent, Switch(call, rules), client, module["lock"], lane, ADMIN, (lane.ROOT/"STOP", STATE/"STOP"), nothing_open)


if __name__ == "__main__":
    os.umask(0o077)
    for number in (signal.SIGTERM, signal.SIGHUP):      # end through the way back above
        signal.signal(number, lambda *_: sys.exit("ended by a signal"))
    try:
        code = main(sys.argv[1:])
    except BlockingIOError:
        code = "declined: another change holds the queue lock. Nothing was done"
    except Unsettled as why:
        sys.stderr.write("UNSETTLED: %s. Stop and check the recorded order before recovery.\n" % said(why)[:800])
        code = 3
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as why:
        sys.stderr.write("declined: " + said(why)[:800] + "\n")
        code = 3 if sys.argv[1:2] == ["recover"] else 1
    try:
        sys.stdout.flush()
    except OSError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    sys.exit(code)
