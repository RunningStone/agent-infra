"""Declared @@DEFAULT_TEAM@@ lane beside the installed A2 release: same sealed code, with its own recovery and login socket."""
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

RETRY = Path("@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-20261228/retry-02")
ASSEMBLY = RETRY/"a2-assembly-360"
SEAL = "@@PIN_EVAL_RELEASE_SEAL@@"
SHORT = RETRY/"a2-short-by-ticket-r4"                   # the reviewed time-limit package; its apply.py installs the schedd rule from here
SHORT_SEAL = "@@PIN_EVAL_SHORT_SEAL@@"
USED = ("a2_entry.py", "a2_hold_policy.py", "authority.py", "coexist.py", "drive_once.py", "entry.py", "eval_entry.py", "joint.py", "native.py",
        "native_extension.py", "order_model.py", "protected_io.py", "schedd-gate.baseline-closed.conf",
        "schedd-gate.baseline-open.conf", "schedd_gate.py")


def installed(assembly=ASSEMBLY, seal=SEAL):
    """The release directory, once every file this lane runs still has its sealed bytes."""
    sums = (assembly/"SHA256SUMS").read_bytes()
    if sha256(sums).hexdigest() != seal:
        raise SystemExit("declined: installed A2 assembly is not the one this @@DEFAULT_TEAM@@ lane was built for")
    listed = dict(reversed(line.split("  ", 1)) for line in sums.decode("ascii").splitlines())
    for name in USED:
        if sha256((assembly/"release"/name).read_bytes()).hexdigest() != listed.get("./release/"+name):
            raise SystemExit("declined: installed A2 release file differs: " + name)
    return assembly/"release"


def binder(package=SHORT, seal=SHORT_SEAL):
    """The source directory of the time-limit package, once all of it still has its reviewed bytes and nothing was added."""
    sums = (package/"SHA256SUMS").read_bytes()
    if sha256(sums).hexdigest() != seal:
        raise SystemExit("declined: the time-limit package is not the one this @@DEFAULT_TEAM@@ lane was built for")
    listed = {name.removeprefix("./"): pin for pin, name in (line.split("  ", 1) for line in sums.decode("utf-8").splitlines())}
    for name, pin in listed.items():
        if sha256((package/name).read_bytes()).hexdigest() != pin:
            raise SystemExit("declined: time-limit package file differs: " + name)
    if any("src/" + path.name not in listed for path in (package/"src").glob("*.py")):
        raise SystemExit("declined: unlisted code in the time-limit package")
    return package/"src"


RELEASE = installed()
sys.path.insert(0, str(RELEASE))
sys.path.append(str(binder()))                          # last, so that no name of it can replace a sealed one
import a2_entry
import adapter as short
import again
import finish as retirement
import joint
import eval_entry as sealed
import gate_exchange
from eval_entry import ADMIN, LEGACY, eval_config_gate, gate_bytes, reject
from order_model import GEN, PROFILE, REF, SHA, SLOT, decode, exact, matches, shaped
from protected_io import directory, object_file, read, save, sync, write
sys.path.append(str(ADMIN/"a2-v2"))
import peer_lane
import phase_switch
short.current = peer_lane.current  # only in this isolated r4 client


# Scope this read to @@DEFAULT_TEAM@@. The approved assembly on disk remains byte-for-byte unchanged.
def slot_rows(resident):
    fields = "Name,Machine,MyAddress,DaemonStartTime,LastHeardFrom,State,Activity,@@NAMESPACE_UPPER@@Admission,@@NAMESPACE_UPPER@@EvalAdmission"
    proc = resident.command(["container", "exec", "--user", "0:0", resident.p["cm_id"], "/usr/bin/condor_status",
                             "-constraint", 'Machine =?= "@@REMOTE_MACHINE@@"', "-json", "-attributes", fields])
    expected = {SLOT, "slot2@@@REMOTE_MACHINE@@"}
    rows = decode(proc)
    reject(type(rows) is list, "NODEB slot inventory must be a list")
    rows = [row for row in rows if row.get("Name") in expected]
    reject(len(rows) == 2 and {row.get("Name") for row in rows} == expected,
           "same NODEB two-slot inventory")
    return {row["Name"]: row for row in rows}


sealed.slot_rows = slot_rows

# macOS allows 104 bytes for a socket path and ssh adds 17 while it creates one, so eval-declared/mux does not fit.
# ssh keeps the first ControlPath it is given: the sealed site() still appends its own, without effect.
sealed.SSH = (*sealed.SSH[:-1], "-S", str(ADMIN/"eval-mux"), sealed.SSH[-1])


class Batches:
    """The identity batches as the sealed window lists them, but the newest 80 by time and not by text. A batch name is b and six digits, from
    2027-01-03 22:40 UTC b and ten. Both count seconds, so the longer name is the later one. Which batch holds is still decided by its record."""

    def __init__(self, root):
        self.root = root

    def glob(self, pattern):
        return sorted(self.root.glob(pattern), key=lambda path: (len(path.parent.name), path.parent.name))[-80:]


sealed.ACTIVATIONS = Batches(sealed.ACTIVATIONS)        # both readers sort and cut again, which leaves these 80 as they are


def shared_fences():
    return [ADMIN/"STOP", ADMIN/"ROTATION-PAUSE", LEGACY/"STOP", LEGACY/"revoked.json"]


def shared_open():
    """Whether everyone's gate should be open now. This lane's own STOP must not close it for A2 and the old jobs."""
    if any(os.path.lexists(path) for path in shared_fences()) or not (ADMIN/"OPEN.json").is_file():
        return False
    window = object_file(ADMIN/"OPEN.json", owner=os.getuid(), mode=0o400)
    return window["generation"] == GEN and time.time() < window["not_after"]


place_gate, tell_daemon, ask_site = sealed.install_gate, a2_entry.daemon, sealed.site
# condor_submit runs on an aarch64 host and would otherwise add that architecture, which no NODEB slot has.
ANY_ARCH = b"""    req = ('requirements = (TARGET.Name =?= "' + SLOT + '") && (TARGET.@@NAMESPACE_UPPER@@EvalAdmission =?= TRUE)'\n"""
NODEB_ARCH = ANY_ARCH.replace(b"= (TARGET.Name", b'= (TARGET.OpSys =?= "LINUX") && (TARGET.Arch =?= "X86_64") && (TARGET.Name')


def declared(program):
    """Give the declared lane its submit file and let it archive a proved unsent draft."""
    if not (program.count(NODEB_ARCH) == 1 and ANY_ARCH not in program):
        reject(program.count(ANY_ARCH) == 1, "another native program")
        program = program.replace(ANY_ARCH, NODEB_ARCH)
    if program.count(DEFERRED_DRAFT) == 1:
        return program
    reject(program.count(ANSWER) == 1, "another native lookup")
    return program.replace(ANSWER, DEFERRED_DRAFT + ANSWER)


ANSWER = b"        return dict(observation=observed)\n"
DEFERRED_DRAFT = b"""        if "defer_draft" in req:
            need(observed is None, "a native job appeared before the submission was deferred")
            eval_no_replay(scope)
            folder = eval_folder(scope)
            directory(folder, 1000)
            need(checked_file(folder / "job.sub", 8192, 1000, 0o400) == eval_submit_file(scope)
                 and checked_file(folder / "request.txt", 4096, 1000, 0o400) == MARKER
                 and sha(checked_file(folder / "review.ads", 131072, 1000)) == req["defer_draft"], "eval-dump-drift")
            saved = folder.with_name("." + folder.name + ".deferred-" + str(time.time_ns()))
            need(not os.path.lexists(saved), "deferred draft already exists")
            os.rename(folder, saved)
            syncdir(folder.parent)
"""
NEVER = (b"        eval_no_replay(scope)\n"
         b'        need(not os.path.lexists(eval_folder(scope)), "eval-folder-already-present")\n') + ANSWER


def searched(program):
    """The native program whose lookup also refuses a known business key, in the queue or the history, and files left for this Run."""
    reject(program.count(ANSWER) == 1, "another native program")
    return program.replace(ANSWER, NEVER)


def ask_unused():
    """NODEB's own read-only answer about @@RETRY_APPROVAL_REF@@, through the login that this lane already uses."""
    options = [item for item in sealed.SSH[:-1] if not item.startswith("-oControlPath=")]
    program = ("import sys\nsys.path.insert(0, %r)\n" % str(Path(sealed.REMOTE).parent)).encode() + Path(again.__file__).read_bytes() \
        + b"\nsys.stdout.buffer.write(encode(nodeb()))\n"
    result = subprocess.run([*options, sealed.SSH[-1], "/usr/bin/python3", "-IBS", "-"], input=program, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=40)
    reject(result.returncode == 0 and 0 < len(result.stdout) <= 4096,
           "NODEB does not confirm: " + result.stderr.decode("utf-8", "replace").strip()[-200:])
    return decode(result.stdout)


def daemon(client, name, args):
    """Reload only after the container itself reads the new gate file. Until then the previous one is kept for it."""
    if name == "condor_reconfig":
        gate_exchange.settled(client, client.folder/"gate/gate.conf")
    return tell_daemon(client, name, args)


def install_gate(client, address, raw):
    """The sealed installation and daemon readback, but no path of this lane opens the shared gate behind a shared fence."""
    closed = gate_bytes(False)
    if raw != closed and not shared_open():
        reject(raw == gate_bytes(True), "a shared fence is up")
        raw = closed
    pin = place_gate(client, address, raw)
    if raw != closed and not shared_open():
        place_gate(client, address, closed)
        raise ValueError("a shared fence came up; the shared gate was closed")
    return pin


LIVE = {}                                               # Run -> its Coordinator in this process, for the one hook below


def a2_complete():
    """Packages follow only a complete A2: its own settled receipt, and the time-limit package's record that the same job was retired as complete.
    The sealed window stops asking once it has passed or was signed anew, and that finish also retires a partial or failed A2."""
    if not sealed.a2_settled():
        sealed.waiting("A2 has no settled receipt of a complete result; packages follow only a complete A2")
    if not retirement.confirmed():
        sealed.waiting("the time-limit package's finish has not retired this A2")
    a, scope = joint.approved()
    done = retirement.record(retirement.path_for(sealed.ROOT, scope["contract_sha256"]))
    settled = object_file(joint.STATE/a["run"]/"settled.json", owner=os.getuid(), mode=0o400)
    if done["status"] != "complete" or not done["run"] == settled["run_id"] == a["run"] or done["job"] != settled["global_job_id"]:
        sealed.waiting("A2 was retired as %s; packages follow only a complete A2 with the same job in both receipts" % done["status"])
    return {name: done[name] for name in ("run", "job", "contract", "status", "collected")}


settled_receipt = sealed.a2_settled
NOT_REPEATED = "closed-no-retry"                        # the finish's status for an A2 that ended, was removed on order and is not repeated
REMOVED = {"jobstatus": 3, "numjobstarts": 1, "exitcode": 65, "exitbysignal": False}


def a2_closeout():
    """Home's signed close-out of the approved A2, or None while there is none. It says that this A2 ended, was removed and is not repeated,
    never that its result is good. It must agree with A2's own receipts, and the time-limit package's finish must have recorded this very file."""
    try:
        a, scope = joint.approved()
    except (OSError, ValueError, KeyError, TypeError):
        return None                                     # no approved A2: the original questions about it are the ones that answer
    path = ADMIN/("a2-closeout-" + scope["contract_sha256"] + ".json")
    if not os.path.lexists(path):
        return None
    try:
        raw, folder = read(path, 4096, os.getuid(), 0o400), joint.STATE/a["run"]
        said = decode(raw)
        exact(said, ("schema", "run", "job", "contract", "slot", "native", "site_status", "terminal_sha256", "evidence_sha256", "removal_go",
                     "decision", "decision_ref", "at"), "its fields")
        exact(said["native"], REMOVED, "its native fields")
        reject(matches(said, {"schema": "@@NAMESPACE@@.a2-closeout/1", "run": a["run"], "contract": scope["contract_sha256"], "slot": retirement.SLOT,
                              "site_status": "preserved-partial", "decision": "no-retry"}) and matches(said["native"], REMOVED),
               "it is not about the approved A2, removed after its one start with exit 65 and not to be repeated")
        reject(shaped(said["evidence_sha256"], SHA) and shaped(said["removal_go"], joint.MSG) and shaped(said["decision_ref"], REF)
               and type(said["at"]) is int and 0 < said["at"] <= time.time(), "its evidence, orders or time")
        held = object_file(folder/"native-held.json", owner=os.getuid(), mode=0o400)["ticket"]
        reject(held == asdict(joint.ticket(a, scope, said["job"])), "it names another job than A2's own Held receipt")
        ended = read(folder/"site-terminal.json", 65536, os.getuid(), 0o400)
        reject(sha256(ended).hexdigest() == said["terminal_sha256"]
               and matches(decode(ended)["terminal"], {"run_id": a["run"], "global_job_id": said["job"], "contract_sha256": said["contract"],
                                                       "slot": said["slot"], "starts": 1, "status": said["site_status"]}), "NODEB's terminal receipt differs")
        reject(retirement.confirmed(), "the time-limit package's finish has not retired this A2")
        done = retirement.record(retirement.path_for(sealed.ROOT, scope["contract_sha256"]))
        reject(matches(done, {"run": said["run"], "job": said["job"], "contract": said["contract"], "status": NOT_REPEATED,
                              "closeout": sha256(raw).hexdigest()}), "the finish receipt was not made from this close-out")
    except (OSError, ValueError, KeyError, TypeError) as why:
        sealed.waiting("the close-out of A2 does not hold: " + str(why)[:200])
    return said


START_AFTER = 90                                        # after a renewal the pool still hands out connections of the old batch for up to 63 s
BELT = "transport-belt.json"                            # optional, in authority/: schema @@NAMESPACE@@.eval-transport-belt/1, enabled, before, after, go
NO_BELT = {"enabled": False, "before": 60, "after": 60}


def activations(now):
    """The records of every identity batch activated so far, oldest first. A record that cannot be read stops the lane."""
    found = []
    for path in sorted(sealed.ACTIVATIONS.glob("b*/activation.json"))[-80:]:
        try:
            row = object_file(path, owner=os.getuid())
            if (row["generation"], row["batch"]) == (GEN, path.parent.name) and row["activated_at"] <= now:
                found.append(row)
        except (OSError, ValueError, KeyError, TypeError):
            sealed.waiting("the renewal record of %s cannot be read" % path.parent.name)
    return sorted(found, key=lambda row: row["activated_at"])


def renewed_at(plan, now):
    """When the batch that the sealed window reckons with was activated."""
    due = sealed.activation(plan, now)
    return max(row["activated_at"] for row in activations(now) if row["renew_at"] == due)


def belt():
    path = sealed.SYSTEM_HOME/BELT
    if not os.path.lexists(path):
        return NO_BELT
    try:
        said = object_file(path, owner=os.getuid(), mode=0o400)
        exact(said, ("schema", "enabled", "before", "after", "go"), "its fields")
        reject(said["schema"] == "@@NAMESPACE@@.eval-transport-belt/1" and type(said["enabled"]) is bool and shaped(said["go"], REF)
               and all(type(said[side]) is int and 0 <= said[side] <= 600 for side in ("before", "after")), "its values")
    except (OSError, ValueError, TypeError) as why:
        sealed.waiting("the transport belt file does not hold: " + str(why)[:200])
    return said


def transport_stops(now):
    """When the connections of each batch end. One lives until the transport_stop of the batch under which it was made, so the stop of the
    previous batch still lies ahead for 18 minutes after a renewal. Only connections made before that renewal are cut there."""
    stops = []
    for row in activations(now):
        if row["common_not_after"] > now - 600:
            if type(row.get("transport_stop")) is not int or not row["activated_at"] < row["transport_stop"] <= row["common_not_after"]:
                sealed.waiting("the renewal record of %s has no transport stop" % row["batch"])
            stops.append(row["transport_stop"])
    return sorted(stops)


def between_renewals(plan, wall, now, *, submitting=False, early_cutoff=None):
    """A Run starts only once the last renewal is old enough, ends before the next one, and with the belt on stays on one side of a stop."""
    ready, clock = renewed_at(plan, now) + START_AFTER, lambda at: time.strftime("%H:%M:%SZ", time.gmtime(at))
    if now < ready:
        sealed.waiting("packages start %d seconds after a renewal, from %s" % (START_AFTER, clock(ready)))
    end = sealed.activation(plan, now) - RENEWAL_ROOM
    if early_cutoff is not None:
        end = min(end, early_cutoff)
    if submitting:
        submission_room(now, end, wall)
    if now + wall > end:
        sealed.waiting("the full Run does not leave %d seconds before the next renewal" % RENEWAL_ROOM)
    room = belt()
    for at in transport_stops(now) if room["enabled"] else ():
        last = at - room["before"] - wall
        if submitting and now <= last:
            submission_room(now, at - room["before"], wall)
        if last < now < at + room["after"]:
            sealed.waiting("the full Run would cross the transport stop at %s; it starts until %s or from %s"
                           % (clock(at), clock(at - room["before"] - wall), clock(at + room["after"])))
    return end


def site(action, data):
    """Bind the job's time limit before NODEB is asked to open for it, under the queue lock that the sealed drive() already holds.
    Then note the arm before it is sent: NODEB may open its gate although the answer never arrives."""
    if action == "check":
        run = LIVE[data["run"]]
        run.sampled = run.peers
        reply = ask_site(action, {**data, "peers": run.sampled})
        peer_lane.peers.seat_notice("short", data["run"], reply)
        return reply
    if action == "start":
        return begin(LIVE[data["run"]], data)
    if action == "close":
        return hand_back(LIVE[data["run"]], data)
    if action != "arm":
        return ask_site(action, data)
    run = LIVE[data["run"]]
    # The queue lock is held here, but the caller looked before it had it: another call may have opened or withdrawn this job meanwhile.
    if any(os.path.lexists(run.path/name) for name in ("release-intent.json", "cancel-intent.json")):
        sealed.waiting("another call has just opened or withdrawn this job")
    peer_lane.peers.require_releasable(data["job"])
    run.arming = data["job"]
    peer_lane.current(short.engine(run.resident), run)
    bound = short.authorize(run, data["job"])           # raises unless this very Held job carries its own limit
    reject(bound["window"] == AFTER_A2, "the rule without the A2 exception is not in force")
    end, active, plan = run.timebox(int(time.time()))   # A2 is asked about again, and the binding took seconds: the whole Run must still fit
    if (end, active) != (data["deadline"], data["a2_active"]):
        sealed.waiting("the admission window changed while the time limit was bound")
    if held_back(run.o, run.path):                      # once more under the queue lock: the way back may have begun meanwhile
        sealed.waiting(held_back(run.o, run.path))
    between_renewals(plan, sealed.wall(run.o), int(time.time()))        # its last questions took seconds as well; nothing slow follows this one
    note = run.path/"arm-intent.json"
    last = object_file(note, owner=os.getuid())["attempt"] if note.exists() else 0
    if (run.path/"gate97-closed.json").exists():        # it is about the opening before this one, and nobody may take it for a word about the new one
        os.rename(run.path/"gate97-closed.json", run.path/f"gate97-closed.{last}.json")
    sent = {"job": data["job"], "attempt": max(time.time_ns(), last + 1)}       # NODEB refuses an attempt it was told to give up
    save(note, {**sent, "answer": None}, replace=True)
    reply = ask_site(action, {**data, "attempt": sent["attempt"], "peers": run.peers})
    save(note, {**sent, "answer": reply["armed"]}, replace=True)
    peer_lane.peers.seat_notice("short", data["run"], reply)
    return reply


def keep(path, value, **more):
    """What the sealed drive() writes down. It writes the release intent right after NODEB has opened, and NODEB's answer took seconds: a generic job is looked
    at once more, under the lock without which the switch cannot turn. @@DEFAULT_TEAM@@'s own tickets do not ask the switch, so they do not wait for its lock either."""
    run = LIVE.get(path.parent.name)
    if path.name != "release-intent.json" or run.o["workflow"] != "declared-command":
        return save(path, value, **more)
    with phase_switch.still(ADMIN.parent/"phase.json"):
        why = held_back(run.o, run.path)
        if not why:
            return save(path, value, **more)
    sealed.waiting(why)                                 # drive() below has NODEB close what it has just opened


NATIVE = ("globaljobid", "cirunid", "@@NAMESPACE@@contractsha256", "jobstatus", "numjobstarts", "remotehost", "lastremotehost")     # what given_back.py wants to see


def hand_back(run, data):
    """Close NODEB's gate, whatever else is known. An opening that is over needs NODEB's receipt of its return as well, which NODEB writes with what
    the queue says about the native job. Without the receipt this fails: nothing is recorded as finished or closed, and the next pass asks again."""
    if data.get("unused"):
        return ask_site("close", data)
    try:
        view = run.status()
        native = {**{name: view["native"].get(name) for name in NATIVE}, "source": view["source"], "at": int(time.time())}
    except FAILURES:                                    # for a moment the job can be in neither the queue nor the history
        native = None
    reply = ask_site("close", {**data, "native": native})
    if reply.get("returned") is False:
        sealed.waiting("NODEB closed its gate but wrote no receipt of return yet: " + str(reply.get("missing")))
    return reply


class NotStarted(sealed.Wait):
    """The job holds its slot and its command has not begun. view is what the caller hears about it."""
    def __init__(self, run, job, reason, **more):
        super().__init__(reason)
        self.view = {"run": run.run, "key": run.o["key"], "state": "waiting", "step": "start", "reason": reason, "retry": False, "native": {"globaljobid": job}, **more}


def ask_began(data):
    """What became of a start whose answer never came. NODEB starts nothing on this question."""
    options = [item for item in sealed.SSH[:-1] if not item.startswith("-oControlPath=")]
    result = subprocess.run([*options, sealed.SSH[-1], "/usr/bin/python3", "-IBS", sealed.REMOTE, "began"], input=sealed.encode(data),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
    if result.returncode or not 0 < len(result.stdout) <= 65536:
        sealed.waiting("NODEB does not say whether it began: " + result.stderr.decode("utf-8", "replace").strip()[-160:])
    return decode(result.stdout)


class Started(sealed.Wait):
    """Its command began, and the receipt of that is written. view is what the caller hears about it."""
    def __init__(self, run, data):
        super().__init__("its command began")
        self.view = {"run": run.run, "key": run.o["key"], "state": "running", "source": "queue", "native": data["claim"], "retry": False}


def begin(run, data):
    """Start the released job, once. Every caller goes through this Run's own lock, which is held for one question to NODEB and no longer. What
    was sent and answered before is read under it, so only the call that wrote an intent sends it and writes down its answer."""
    try:
        held = run.live["lock"](run.path, os.getuid(), "start.lock")
    except BlockingIOError:
        raise NotStarted(run, data["job"], "another call is starting this job just now; this one sends nothing") from None
    try:
        if run.kept("payload-started.json") is None:
            save(run.path/"payload-started.json", ask_start(run, data))
    finally:
        os.close(held)
    raise Started(run, data)


def ask_start(run, data):
    """NODEB's word that the job began, with start.lock held. The intent is on disk before NODEB is asked. The request is sent again only if NODEB's
    own answer to it says that it refused this very job and started nothing. With any other outcome, no answer included, nothing is sent again:
    NODEB is only asked what it has under this number, and after the start interval its record that nothing began ends the Run."""
    path, job, until = run.path/"start-intent.json", data["job"], run.kept("release-intent.json")["ticket"]["starts_by"]
    mine, last = {"run": run.run, "job": job, "contract": run.contract}, run.kept("start-intent.json")
    reject(last is None or last["job"] == job, "another start was sent for this Run")
    if (last is None or last["answer"] == "refused") and time.time() < until:
        sent = {"job": job, "attempt": last["attempt"] + 1 if last else 1, "at": int(time.time())}
        save(path, {**sent, "answer": None}, replace=True)
        reply = ask_site("start", {**data, "attempt": sent["attempt"]})
        if matches(reply, {**mine, "attempt": sent["attempt"], "started": False, "refused": True}):
            gaps = reply["gaps"]
            reject(type(gaps) is list and gaps and all(type(gap) is str for gap in gaps), "a refusal without its reason")
            save(path, {**sent, "answer": "refused", "gaps": gaps}, replace=True)
            peer_lane.peers.seat_notice("short", run.run, reply)
            raise NotStarted(run, job, "NODEB has no room to start it now: " + ", ".join(gaps), gaps=gaps, cutoff=until)
        reject(matches(reply, {"run": run.run, "observing": True}), "NODEB's answer to the start is not clear")
        save(path, {**sent, "answer": "started"}, replace=True)
        return reply
    reply = ask_began(data)
    if matches(reply, {"run": run.run, "observing": True}):
        return reply
    reject(matches(reply, {**mine, "started": False}) and type(reply["ended"]) is bool, "NODEB's answer about the start is not clear")
    raise NotStarted(run, job, "its start interval is over and NODEB has no start under this number; the Run ends unstarted" if reply["ended"] else
                     "the answer to its start was lost; NODEB shows no start under this number so far, and it is not asked to start it again", ended=reply["ended"])


def held_back(order, path):
    """Why the switch of this Mac (phase.json) does not let this Run go now, else "". Only a generic job (workflow declared-command) that was never let go
    is asked about. A switch that is not there, not readable or not in its form means the trial with an empty list, as everywhere."""
    if order.get("workflow") != "declared-command" or any(path.glob("release-intent*.json")):       # with a time in its name: let go once, continued on an order
        return ""
    if os.path.lexists(path/"withdrawn.json"):
        return "已经定为撤回，不再放行"
    said = "读不出"
    try:
        now = json.loads((ADMIN.parent/"phase.json").read_bytes())
        if (set(now) == {"schema", "phase", "allow", "changed_at", "go"} and now["schema"] == "agent-infra.phase/1" and type(now["changed_at"]) is int
                and type(now["allow"]) is list and all(type(key) is str and key for key in now["allow"])
                and (type(now["go"]) is str and now["go"] != "" if now["phase"] == "handed-over" else now["go"] is None)):
            if now["phase"] == "handed-over" or now["phase"] == "trial" and order["key"] in now["allow"]:
                return ""
            said = {"trial": "测试期，名单里没有它", "returning": "正在退回"}.get(now["phase"], said)
    except (OSError, ValueError, TypeError):
        pass
    return "总开关不放行：" + said + "。它还没有起跑，撤回它，把短票通道让给别的票"


AFTER_A2 = "after-a2"                                   # the time-limit package's name for its rule once A2 has been retired by its finish
RENEWAL_ROOM = 300                                      # left free before the next renewal, to remove a job that the schedd stopped
SUBMISSION_ROOM = 60                                    # time left for a new Held ticket to be armed after it is sent
FAILURES = (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError)     # short.BindingUncertain is a RuntimeError


class SubmissionDeferred(sealed.Wait):
    """The available window is too short or the active renewal cannot be read."""


def submission_room(now, end, wall):
    latest = end - wall - SUBMISSION_ROOM
    if now > latest:
        clock = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(latest))
        raise SubmissionDeferred(f"submit by {clock} to leave {wall} seconds for the full Run and {SUBMISSION_ROOM} more for admission")


def expanded_cutoff(limits, now):
    """The sealed renewal reader cannot carry a short beyond its old envelope."""
    if limits["disk_mib"] <= 4096 and limits["seconds"] <= 1260:
        return None
    try:
        active = object_file(ADMIN.parent/"transport/hot-epochs.json", owner=os.getuid())["active"]
        reject(shaped(active, re.compile(r"b(?:[0-9]{6}|[0-9]{10})")), "active batch name")
        batch = object_file(sealed.ACTIVATIONS.root/active/"activation.json", owner=os.getuid())
        activated, expires = batch["activated_at"], batch["common_not_after"]
        reject(matches(batch, {"generation": GEN, "batch": active})
               and type(activated) is int and type(expires) is int and activated <= now < expires
               and batch["renew_at"] == expires - 1200, "active batch window")
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as why:
        raise SubmissionDeferred("the active identity window is unreadable") from why
    # Keep the first possible renewal in step with jobs/job.py:short_papers().
    earliest = min(batch["renew_at"], expires - min(4 * 3600, (expires - activated) // 3))
    return earliest - RENEWAL_ROOM


class HeldAfterStart(ValueError):
    """The schedd stopped a job that had begun. While it stays in the queue no identity renewal completes."""


class Coordinator(sealed.Coordinator):
    def __init__(self, resident, program, live, run):
        super().__init__(resident, peer_lane.native(declared(program)), live, run)
        LIVE[run] = self
        self.submitting, self.arming = False, None      # arming: the job that NODEB is about to be asked to open for
        self.withdrawing = None                         # the record of the withdrawal that is on its way

    def timebox(self, now):
        """The sealed window, asked before the submission, again under its lock and again before the arm. In addition only after a complete A2,
        whatever the window says, or after one that is closed out and not repeated, and with room before the next renewal after the payload,
        its stop and the return of its files."""
        submitting = not os.path.lexists(self.path)
        wall = sealed.wall(self.o)
        early = expanded_cutoff(self.o["limits"], now)
        if submitting:
            until = min(self.a["not_after"], early) if early is not None else self.a["not_after"]
            submission_room(now, until, wall)
        closed = None if settled_receipt() else a2_closeout()
        sealed.a2_settled = (lambda: True) if closed else settled_receipt          # only for the sealed window's own question, just below
        try:
            end, active, plan = super().timebox(now)
        finally:
            sealed.a2_settled = settled_receipt
        if active:
            sealed.waiting("A2 is running; packages follow after it")
        if not closed:
            a2_complete()
        renewal_end = between_renewals(plan, wall, now, submitting=submitting, early_cutoff=early)
        if closed:
            self.a2_gone(closed["job"])
        else:
            self.peers, _ = peer_lane.inspect(self, os.path.lexists(self.path/"send-intent.json"))
        self.end = min(end, self.hour(now), renewal_end)
        if submitting:
            submission_room(int(time.time()), self.end, wall)
        return self.end, active, plan

    def hour(self, now):
        """NODEB opens for at most an hour by its own clock, whatever the identity still allows. Chosen once and kept while it still fits, so
        that the window looks the same before the submission and before the arm."""
        kept = getattr(self, "opened_until", 0)
        if not now + sealed.wall(self.o) < kept <= now + 3480:
            self.opened_until = kept = now + 3480
        return kept

    def a2_gone(self, job):
        """The live half of the close-out, read anew each time: the history shows that same end, the queue holds nothing but this package's own
        Held job once submitted and, optionally, a separately proven running long ticket."""
        past = json.loads(self.queue_tool("condor_history", "-constraint", "GlobalJobId =?= " + json.dumps(job), "-limit", "2", "-json",
                                          "-attributes", "GlobalJobId,JobStatus,NumJobStarts,ExitCode,ExitBySignal").strip() or b"[]")
        seen = [{key.lower(): value for key, value in row.items()} for row in past]
        if len(seen) != 1 or not matches(seen[0], {"globaljobid": job, **REMOVED}):
            sealed.waiting("the history does not show A2 as its close-out says")
        self.peers, _ = peer_lane.inspect(self, os.path.lexists(self.path/"send-intent.json"))

    def pre_send(self):
        # The protected Submit gate is already scoped to this ticket; no new
        # claimant may appear between the first NODEB check, native dump and send.
        observed, rows = peer_lane.inspect(self, False)
        reject(observed == self.peers == self.sampled, "resource roster changed since NODEB check")
        self.recheck_time(submitting=True)
        return rows

    def recheck_time(self, *, submitting=False):
        reject(not any(os.path.lexists(p) for p in sealed.nonmutation()), "new fence")
        plan = object_file(ADMIN/"plan.json", owner=os.getuid(), mode=0o400)
        opened = object_file(ADMIN/"OPEN.json", owner=os.getuid(), mode=0o400)
        now, wall = int(time.time()), sealed.wall(self.o)
        early = expanded_cutoff(self.o["limits"], now)
        end = min(self.end, self.a["not_after"], plan["sites"]["nodeb"]["lease_end"], opened["not_after"])
        if early is not None:
            end = min(end, early)
            if not submitting and now + wall > early:
                sealed.waiting("the full Run does not fit before the first possible renewal")
        if submitting:
            submission_room(now, end, wall)
        reject(self.a["not_before"] <= now and now + wall <= end, "no full signed interval")
        between_renewals(plan, wall, now, submitting=submitting, early_cutoff=early)
        if submitting:
            submission_room(int(time.time()), end, wall)

    def submit(self):
        self.submitting = True
        self.deferred = None
        try:
            return super().submit()
        except SubmissionDeferred as why:
            if self.deferred is not None:
                # The sealed submission has restored its gate before releasing the original lock.
                fd = self.lock()
                try:
                    reject(self.kept("submit-intent.json") == self.deferred and self.observe() is None,
                           "submission changed before the deferral was recorded")
                    drafts = sealed.ROOT/"deferred-submissions"
                    drafts.mkdir(mode=0o700, exist_ok=True)
                    directory(drafts, os.getuid())
                    save(self.path/"timing-deferral.json", {"reason": str(why)})
                    os.rename(self.path, drafts/f"{self.run}.{time.time_ns()}")
                    sync(drafts)
                    sync(self.room)
                finally:
                    os.close(fd)
            raise
        finally:
            self.submitting = False

    def lock(self):
        """The original queue lock. A new submission checks under it, before it writes anything, that the time-limit rule is in force
        and covers this ticket."""
        held = super().lock()
        try:
            if self.submitting and not self.path.exists():
                self.recheck_time(submitting=True)
                short.prepare(self)
                reject(short.current(short.engine(self.resident))[0] == AFTER_A2,
                       "the rule without the A2 exception is not in force; run the time-limit package's finish first")
            if self.withdrawing and not os.path.lexists(self.path/"withdrawn.json"):
                reject(held_back(self.o, self.path), "it was let go meanwhile, or may go again; nothing was removed")
                save(self.path/"withdrawn.json", self.withdrawing)      # from here on it is never let go
            return held
        except BaseException:
            os.close(held)
            raise

    def mac(self, action, **values):
        if action in ("stage", "send"):
            try:
                values["peer_rows"] = self.pre_send()
            except SubmissionDeferred:
                if action == "send":
                    super().mac("lookup", defer_draft=values["dump_sha256"])
                self.deferred = self.kept("submit-intent.json")
                raise
        if action == "release":
            peer_lane.peers.require_releasable(values["global_job_id"])
            armed = self.kept("release-intent.json")
            members, _ = peer_lane.inspect(self, True)
            reject(members == self.peers == armed["peers"] and armed["ticket"]["job"] == values["global_job_id"]
                   and time.time() < armed["ticket"]["starts_by"], "no longer stable before release")
            bound = self.kept(short.MARK)
            reject(peer_lane.current(short.engine(self.resident), self)[1] == bound["policy"], "effective HOLD changed")
            self.recheck_time()
            reject(bound is not None and matches(bound, {"job": values["global_job_id"], "run": self.run, "contract": self.contract,
                                                         "allowed": sealed.wall(self.o)}), "no release without this job's own time limit")
        return super().mac(action, **values)

    def never_sent(self):
        plain, self.program = self.program, searched(self.program)
        try:
            return self.observe() is None
        finally:
            self.program = plain

    def resubmit(self, go):
        """On a named order, once, and only for @@RETRY_APPROVAL_REF@@: its submission ended before anything was sent, and its approval has the same
        content with a later window. Set the record of that submission aside and submit the same Run anew."""
        lock = self.lock()
        try:
            aside = sealed.ROOT/"never-sent"/self.run
            reject(self.run == again.RUN, "only @@RETRY_APPROVAL_REF@@ may be submitted anew")
            reject(not aside.exists(), "this Run was already submitted anew once")
            expired, renewed = again.tickets(sealed.SYSTEM_HOME)
            left, intent = {path.name for path in self.path.iterdir()}, self.kept("submit-intent.json")
            reject(left <= {"submit-intent.json", "gate-recovery-intent.json", "gate-recovered.json", "resubmitted.json"} and intent is not None
                   and intent["scope"] == expired and self.scope == renewed, "only this order's submission that never reached its send")
            reject(time.time() >= intent["until"] and self.never_sent(), "the first attempt has ended and the schedd knows no such job")
            _, active, _ = self.timebox(int(time.time()))       # the renewed window, and an identity activated after it began
            proof = ask_unused()
            reject(matches(proof, {"run": self.run, "expired": expired["contract"], "renewed": renewed["contract"], "used": False}),
                   "NODEB holds the same two approvals and never used this Run")
            checked = sealed.site("check", {"run": self.run, "a2_active": active})
            reject(not checked.get("reason") and not checked["gaps"], "NODEB is not ready: " + str(checked.get("reason") or checked["gaps"]))
            aside.parent.mkdir(mode=0o700, exist_ok=True)
            save(self.path/"resubmitted.json", {"go": go, "at": int(time.time()), "expired": expired["contract"], "renewed": renewed["contract"],
                                                "nodeb": proof}, replace=True)
            os.rename(self.path, aside)
            sync(aside.parent)
            sync(self.room)
        finally:
            os.close(lock)
        return self.submit()

    def drive(self):
        try:
            view = self.reconcile()
            view = self.leave() or self.withdraw() or view or self.outlived()
            if not view:
                try:
                    view = super().drive()
                except sealed.Wait:                     # after its release nothing holds it back any more, so NotStarted and Started go on from here
                    if not held_back(self.o, self.path):
                        raise
                    view = self.withdraw() or self.status()             # the way back began while NODEB was answering
                if view.get("state") == "waiting" and view.get("gaps"):      # not armed: NODEB is asked again under the same number until then
                    view = {**view, "step": "arm", "cutoff": self.a["not_after"] - sealed.wall(self.o)}
            if view.get("state") == "removed":          # by the cancel of a start that never came, or by somebody else
                view = self.leave(view) or view
        except (NotStarted, Started) as why:
            view = why.view
        except ValueError:
            self.stopped(self.status())
            raise
        self.stopped(view)
        return view

    def outlived(self):
        """Remove an unreleased job once its full Run no longer fits before approval expiry or the early renewal cutoff."""
        def expired():
            now = time.time()
            try:
                early = expanded_cutoff(self.o["limits"], int(now))
            except SubmissionDeferred:
                return None  # The drive can still observe existing work. Admission reports the unreadable window.
            approval = self.a["not_after"]
            before_renewal = early is not None and early <= approval
            if now + sealed.wall(self.o) < (early if before_renewal else approval):
                return None
            if early is not None and any(self.path.glob("release-intent.*.json")):
                return None
            if before_renewal:
                return "not started: cancelled before the first possible renewal because the full Run no longer fits"
            return "not started: NODEB had no room before its approval ran out"

        if os.path.lexists(self.path/"release-intent.json") or expired() is None:
            return None
        lock = self.lock()
        try:
            if any(os.path.lexists(path) for path in (self.path/"release-intent.json", *sealed.nonmutation())):
                return None
            view = self.status()
            row = view.get("native") or {}
            if not matches(view, {"state": "held", "source": "queue"}) or row.get("numjobstarts") != 0 or row.get("remotehost"):
                return None
            reason = expired()  # The active identity may have changed before we took the queue lock.
            if reason is None:
                return None
            save(self.path/"cancel-intent.json", {"job": row["globaljobid"]})           # leave() goes on from here if the answer is lost
            self.mac("cancel", global_job_id=row["globaljobid"])
        finally:
            os.close(lock)
        return {**self.proved(row["globaljobid"]), "reason": reason}

    def withdraw(self):
        """A generic job that the switch does not let go, and that never was, leaves the short lane to the others: by the usual cancel, once the queue
        shows this very ticket Held without a start. It ends there and is never queued again. What cannot be proved stays as it is, and job.py raises
        the alarm."""
        why = held_back(self.o, self.path)
        view = self.status() if why and self.path.exists() else {}
        if view.get("state") != "held":
            return None
        job = self.unclaimed(view)
        reject(matches(view["native"], {"jobstatus": 5, "holdreasoncode": 15}), "not the original Held ticket")
        self.withdrawing = {"run": self.run, "job": job, "why": why, "at": int(time.time())}
        try:
            self.take_out()                             # lock() asks the switch once more and writes this down before anything is done
        finally:
            self.withdrawing = None
        return {**self.proved(job), "state": "withdrawn", "reason": why}

    def cancel(self):
        """As sealed, but it is done only when it is proved. Until then it waits, and drive() or the same command goes on with it."""
        self.take_out()
        view = self.status()
        return self.leave(view, True) or view

    def leave(self, view=None, asked=False):
        """A Run that was to be cancelled, or whose job is out of the queue already, goes no other way any more, whoever wished it. The wish may never have
        arrived, so a job that is still pending is asked for once more. None for every other Run, and for one that began after all."""
        wish = self.kept("cancel-intent.json")
        if wish is None and view is None:
            return None
        view = view or self.status()
        row = view.get("native") or {}
        if row.get("numjobstarts") or wish is None and view["state"] != "removed":
            return None
        if self.kept("unstarted.json") is not None:
            return view
        if view["state"] not in ("held", "idle", "removed"):
            sealed.waiting("to be cancelled; neither the queue nor the history shows its job just now")
        if view["state"] != "removed" and not asked:
            if any(os.path.lexists(path) for path in sealed.nonmutation()):
                sealed.waiting("to be cancelled; entry or credential rotation is fenced")
            self.take_out()
        return self.proved(wish["job"] if wish else row["globaljobid"])

    def proved(self, job):
        """unstarted.json, the only sign by which anybody passes over a Run that never began. It is written once two things are shown for this very job: the
        history has it as removed without a start, and NODEB has closed the last opening it may have made for it. A cancel that was asked for or
        answered proves neither, and a receipt of an earlier opening says nothing about the last one."""
        try:
            view = self.gone(job, 0)
        except ValueError as why:
            sealed.waiting(str(why))
        if not self.shut(job):
            self.reconcile()
        if not self.shut(job):
            sealed.waiting("its job is gone from the queue; NODEB closes what it opened for it once the start interval is over")
        if self.kept("unstarted.json") is None:
            save(self.path/"unstarted.json", {"job": job, "starts": 0, "attempt": (self.kept("arm-intent.json") or {}).get("attempt"),
                                              "native": view["native"], "at": int(time.time())})
        return view

    def shut(self, job):
        """Is the last opening that NODEB may have made for this job closed? By NODEB's own word on that attempt that nothing is open, or by its receipt of the
        closing, which names the attempt and the job."""
        release, arm, done = map(self.kept, ("release-intent.json", "arm-intent.json", "gate97-closed.json"))
        if release is None and (arm is None or arm["answer"] is False):
            return arm is None or arm["job"] == job
        return done is not None and (done["job"], done.get("attempt"), done["starts_by"]) == (
            job, (arm or {}).get("attempt"), release and release["ticket"]["starts_by"])

    def take_out(self):
        """The sealed cancel, and two things more. A gate that NODEB may have opened for a generic ticket that was never let go is closed first and that
        opening set aside, because one that is not given back holds up every later ticket of 16 GiB. And when the answer to a cancel was lost, the
        same job is asked for again."""
        if (self.o["workflow"] == "declared-command" and self.kept("release-intent.json") is None
                and (self.kept("arm-intent.json") or {"answer": False})["answer"] is not False):
            self.reconcile()
        wish = self.kept("cancel-intent.json")
        if wish is None:
            return super().cancel()
        lock = self.lock()
        try:
            view = self.status()
            if view.get("state") == "removed":
                return view
            reject(wish == {"job": self.unclaimed(view)}, "another job was to be cancelled")
            return self.mac("cancel", global_job_id=wish["job"])
        finally:
            os.close(lock)

    def renewal(self):
        """When the next identity renewal is due, or None when no activation can be read."""
        try:
            plan = object_file(ADMIN/"plan.json", owner=os.getuid(), mode=0o400)
            return sealed.activation(plan, int(time.time()))
        except FAILURES:
            return None

    def stopped(self, view):
        """Raise, with the exact order to give, when the schedd holds this job although it had begun."""
        row = view.get("native") or {}
        if row.get("jobstatus") != 5 or not row.get("numjobstarts"):
            return
        due, entry = self.renewal(), Path(__file__).resolve().parent/"entry.py"
        words = "%s eval-nodeb-declared-v1 %s '%s'" % ("%s", self.run, row["globaljobid"])
        raise HeldAfterStart(
            "HELD-AFTER-START run=%s job=%s hold_code=%s renewal_due=%s. Renewal needs confirmed isolation or removal of that same job. "
            " Now run: /usr/bin/python3 -IBS '%s' %s --go msg_<order>   Afterwards: /usr/bin/python3 -IBS '%s' %s"
            % (self.run, row["globaljobid"], row.get("holdreasoncode"), due and time.strftime("%H:%M:%SZ", time.gmtime(due)),
               entry, words % "remove-held", entry, words % "seal-products"))

    def locked(self, seconds):
        end = time.monotonic() + seconds
        while True:
            try:
                return self.lock()
            except BlockingIOError:
                if time.monotonic() >= end:
                    raise
                time.sleep(.5)

    def queue_tool(self, tool, *args):
        """One HTCondor tool as the job's own user, who can only ever reach the jobs of that user."""
        client = self.resident
        reject(client.inspect() == client.binding, "same resident native roles")
        return client.command(["container", "exec", "--user", "1000:1000", "--env", "CONDOR_CONFIG=/etc/condor/condor_config",
                               client.p["submit_id"], "/usr/bin/" + tool, *args])

    def remove_held(self, job, go):
        """On a named order only: keep the queue row and the receipts, then remove this one stopped job and read that back.
        The Run is recorded as failed, so nothing repeats it and no later package starts. Safe to call again after any interruption."""
        lock = self.locked(20)
        try:
            if self.kept("finished.json") is None:
                order = self.kept("removal-order.json")
                reject(order is None or order["job"] == job, "another removal was ordered for this Run")
                if order is None or self.status()["state"] == "held":
                    self.unclaimed_after_start(job)
                    exact = {"GlobalJobId": job, "CIRunId": self.run, "CIWorkload": PROFILE, "@@NAMESPACE_UPPER@@ContractSHA256": self.contract,
                             "JobStatus": 5, "NumJobStarts": 1}
                    only = " && ".join("(%s =?= %s)" % (name, json.dumps(value)) for name, value in exact.items()) + " && isUndefined(RemoteHost)"
                    raw = self.queue_tool("condor_q", "-allusers", "-nobatch", "-constraint", only, "-json")
                    row, = json.loads(raw)
                    reject(row["GlobalJobId"] == job, "not the ordered job")
                    if not (self.path/"held-queue-row.json").exists():
                        write(self.path/"held-queue-row.json", raw)
                    if order is None:
                        kept = [{"name": path.name, "bytes": path.stat().st_size, "sha256": sha256(path.read_bytes()).hexdigest()}
                                for path in sorted(self.path.iterdir()) if path.is_file()]
                        save(self.path/"removal-order.json", {"go": go, "job": job, "at": int(time.time()), "receipts": kept,
                                                              "reason": ("held after its start: " + str(row.get("HoldReason")))[:300]})
                    self.queue_tool("condor_rm", "-constraint", only)
                order, view = self.kept("removal-order.json"), self.gone(job)
                save(self.path/"finished.json", {"run": self.run, "key": self.o["key"], "job": job, "starts": 1, "state": "failed",
                                                 "report": None, "requested": self.o["limits"], "node": "NODEB", "native": view["native"],
                                                 "returned": [], "removed": {name: order[name] for name in ("go", "at", "reason")}})
            done = self.kept("finished.json")
            reject(done["job"] == job and done.get("removed") is not None, "this Run ended without a removal")
            due = self.renewal()
            reply = {"run": self.run, "job": job, "state": "removed", "recorded": "failed", "removed": done["removed"],
                     "renewal_in_seconds": due and due - int(time.time())}
            try:                                        # the job is out of the queue already; only the next package needs this gate closed
                if self.kept("gate97-closed.json") is None:
                    gate = self.close_site(job, False)
                    save(self.path/"gate97-closed.json", {"job": job, "why": "held-after-start", "gate": gate, "native_state": "removed",
                                                          "starts_by": self.kept("release-intent.json")["ticket"]["starts_by"],
                                                          "at": int(time.time())})
                return {**reply, "gate97": "closed"}
            except FAILURES as problem:
                return {**reply, "gate97": "not closed and given back yet, run the same command again: " + str(problem)[:160]}
        finally:
            os.close(lock)

    def unclaimed_after_start(self, job):
        """Return once the queue shows this job held after its one start, with its claim given back."""
        end = time.monotonic() + 15
        while True:
            view = self.status()
            row = view.get("native") or {}
            reject(view.get("source") == "queue" and matches(row, {"globaljobid": job, "jobstatus": 5, "numjobstarts": 1}),
                   "only this Run's own job, held after its one start, may be removed")
            if not row.get("remotehost"):
                return
            reject(time.monotonic() < end, "its claim is still closing; run the same command again")
            time.sleep(1)

    def gone(self, job, starts=1):
        """Read back that the job left the queue and stands in the history as removed, after so many starts."""
        end = time.monotonic() + 25
        while True:
            try:
                view = self.status()
                if view.get("source") == "history" and matches(view["native"], {"globaljobid": job, "jobstatus": 3, "numjobstarts": starts}):
                    return view
                problem = "it is " + view["state"]
            except ValueError as why:                   # for a moment it can be in both, or in neither
                problem = str(why)
            reject(time.monotonic() < end, "removal ordered but not read back, run the same command again: " + problem)
            time.sleep(1)

    def seal_products(self, job):
        """List and hash what this Run left on NODEB, where it lies. Nothing is written, moved or deleted there. No lock is taken."""
        reject(not (self.path/"nodeb-products.json").exists(), "the products of this Run are already sealed")
        options = [item for item in sealed.SSH[:-1] if not item.startswith("-oControlPath=")]
        here = Path(__file__).resolve().parent
        program = ("import sys\nsys.path.insert(0, %r)\n" % str(Path(sealed.REMOTE).parent)).encode() + (here/"products.py").read_bytes() \
            + ("\nsys.stdout.buffer.write(encode(listing(%r, %r, %r)))\n" % (self.run, self.contract, job)).encode()
        result = subprocess.run([*options, sealed.SSH[-1], "/usr/bin/nice", "-n19", "/usr/bin/ionice", "-c3", "/usr/bin/python3", "-IBS", "-"],
                                input=program, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900)
        reject(result.returncode == 0 and 0 < len(result.stdout) <= 16 * 2**20,
               "NODEB did not list the products: " + result.stderr.decode("utf-8", "replace").strip()[-200:])
        answer = decode(result.stdout)
        if not answer["settled"]:
            return {**answer, "hint": "its payload may still write; run the same command again after 'until'"}
        write(self.path/"nodeb-products.json", result.stdout)
        return {"run": self.run, "job": job, "settled": True, "files": len(answer["files"]), "bytes": answer["bytes"],
                "unread": len(answer["unread"]), "sealed": sha256(result.stdout).hexdigest()}

    def kept(self, name):
        return object_file(self.path/name, owner=os.getuid()) if (self.path/name).exists() else None

    def lost_answer(self, view):
        """Why NODEB's short gate may still be open for this job although it is not running, else None."""
        release, arm = map(self.kept, ("release-intent.json", "arm-intent.json"))
        if release is None:
            if arm is not None:
                return "arm" if view["state"] in ("held", "removed") and arm["answer"] is not False else None
            slot = sealed.slot_rows(self.resident)[SLOT] if view["state"] == "held" else {}
            return "arm" if matches(slot, {"State": "Unclaimed", "@@NAMESPACE_UPPER@@EvalAdmission": True}) else None
        starts_by = release["ticket"]["starts_by"]
        stale = view["state"] in ("held", "removed") or view["state"] == "idle" and self.kept("cancel-intent.json") is not None
        settled = self.shut(release["ticket"]["job"])
        return "release" if stale and not settled and time.time() >= starts_by and self.kept("payload-started.json") is None else None

    def reconcile(self, asked=False):
        """Close what a lost answer left open on NODEB. The native job keeps its place and nothing is sent to it.
        An arm that was never followed by a release is set aside, so the next pass may arm the same job again."""
        release = self.kept("release-intent.json")
        due = release is not None and time.time() < release["ticket"]["starts_by"]
        reject(not (asked and due), "released; its start interval still runs")
        if due or not asked and self.lost_answer(self.status()) is None:
            return None
        lock = self.lock()
        try:
            view = self.status()
            why = self.lost_answer(view) or ("asked" if asked else None)
            if why is None:
                return None
            job, release = self.unclaimed(view), self.kept("release-intent.json")
            gate = self.close_site(job, why == "arm")
            save(self.path/"gate97-closed.json", {"job": job, "attempt": (self.kept("arm-intent.json") or {}).get("attempt"), "why": why,
                                                  "starts_by": release and release["ticket"]["starts_by"], "gate": gate, "native_state": view["state"],
                                                  "at": int(time.time())}, replace=True)
            return {**view, "gate97": "closed", "lost_answer": why}
        finally:
            os.close(lock)

    def unclaimed(self, view):
        """The native ID, once this very job never started and neither it nor the short slot holds a claim."""
        row, slot = view.get("native") or {}, sealed.slot_rows(self.resident)[SLOT]
        named = [note["job"] for note in (self.kept("arm-intent.json"), (self.kept("release-intent.json") or {}).get("ticket")) if note]
        reject(row.get("jobstatus") in (1, 3, 5) and row.get("numjobstarts") == 0 and not row.get("remotehost")
               and all(job == row["globaljobid"] for job in named), "not the same job without a start or claim; its gate stays as it is")
        reject(matches(slot, {"State": "Unclaimed", "Activity": "Idle"}) and 0 <= time.time() - slot["LastHeardFrom"] <= 30,
               "the short slot may still hold a claim; its gate stays as it is")
        return row["globaljobid"]

    def close_site(self, job, unused):
        """NODEB answers only after its file and its running startd both show the closed gate."""
        sent = self.kept("arm-intent.json") or {"job": job, "attempt": time.time_ns()}
        reply = sealed.site("close", {"run": self.run, "job": job, "attempt": sent["attempt"], "unused": unused})
        reject(matches(reply["gate"], {"@@NAMESPACE_UPPER@@EvalAdmission": "FALSE", "@@NAMESPACE_UPPER@@EvalUntil": "0", "@@NAMESPACE_UPPER@@EvalRun": "UNDEFINED",
                                       "@@NAMESPACE_UPPER@@EvalGlobal": "UNDEFINED"})
               and matches(reply["slot"], {"Name": SLOT, "State": "Unclaimed", "Activity": "Idle"}), "NODEB did not prove its gate closed")
        if unused:
            save(self.path/"arm-intent.json", {**sent, "answer": False}, replace=True)
        return reply["gate"]

    def continue_held(self, go):
        """On a named order only: the job stayed Held although its release was sent. Let the next pass arm and release it once more."""
        lock = self.lock()
        try:
            view, release = self.status(), self.kept("release-intent.json")
            job = self.unclaimed(view)
            reject(release is not None and matches(view["native"], {"jobstatus": 5, "holdreasoncode": 15})
                   and time.time() >= release["ticket"]["starts_by"] + 60 and self.kept("payload-started.json") is None
                   and self.kept("cancel-intent.json") is None and self.lost_answer(view) is None,
                   "only the same Held job, never started, with its gate already proved closed")
            starts_by = release["ticket"]["starts_by"]
            self.close_site(job, True)
            save(self.path/f"continued.{starts_by}.json", {"go": go, "job": job, "at": int(time.time())}, replace=True)
            for name in ("released", "gate97-closed", "release-intent"):
                if (self.path/(name + ".json")).exists():
                    os.rename(self.path/(name + ".json"), self.path/f"{name}.{starts_by}.json")
            return {**view, "continued": go}
        finally:
            os.close(lock)

    def recover_gate(self):
        """Put back the shared submit gate that this Run's interrupted submission left behind, and only that one."""
        lock = self.lock()
        try:
            intent = object_file(self.path/"submit-intent.json", owner=os.getuid())
            opened, closed = gate_bytes(True), gate_bytes(False)
            reject(intent["scope"] == self.scope and type(intent["until"]) is int
                   and intent["original"] == sha256(opened).hexdigest(), "same signed gate intent and unchanged original gate")
            if time.time() < intent["until"]:       # a condor_submit started inside the container may still be on its way
                return {"run": self.run, "recovered": False, "waiting_until": intent["until"]}
            left = read(self.resident.folder/"gate/gate.conf", 4096, os.getuid(), 0o444)
            foreign = left not in (opened, closed)
            if foreign:
                reject(left == eval_config_gate(opened, self.scope, intent["until"])
                       and sha256(left).hexdigest() == intent["gate_sha256"], "gate belongs to someone else; preserve it")
            # A gate found closed was closed by someone else and stays closed. Anything else opens only without a shared fence.
            wanted = opened if left != closed and shared_open() else closed
            step = {"run": self.run, "found_sha256": sha256(left).hexdigest(), "restore_sha256": sha256(wanted).hexdigest()}
            save(self.path/"gate-recovery-intent.json", step, replace=True)
            # Installed again even when the bytes are right: the interruption may have come before the schedd reread them.
            plan = object_file(ADMIN/"plan.json", owner=os.getuid(), mode=0o400)
            install_gate(self.resident, plan["schedd_address"], wanted)
            view = self.status()
            held = view.get("source") == "queue" and matches(view["native"], {"jobstatus": 5, "numjobstarts": 0,
                                                                             "holdreasoncode": 15})
            if held and not (self.path/"native-held.json").exists():
                save(self.path/"native-held.json", {"run": self.run, "scope": self.scope, "native": view["native"]})
            save(self.path/"gate-recovered.json", {**step, "native_state": view["state"], "at": int(time.time())}, replace=True)
            return {"run": self.run, "recovered": left != wanted, "state": view["state"], "gate_open": wanted == opened}
        finally:
            os.close(lock)


original_next_legacy = sealed.next_legacy
LEGACY09_RUN = "@@LEGACY_BATCH_PREFIX@@3-legacy-09-@@RETRY_APPROVAL_REF@@"
LEGACY09_KEY = "@@LEGACY_BATCH_PREFIX@@3-legacy-09"
LEGACY09_JOB = "@@LEGACY_RETRY_JOB_ID@@"
LEGACY09_TAR = "@@EVAL_LEGACY09_TAR_SHA@@"


def next_legacy(path, order, approval, now):
    """Every package follows the completion record of the one before it. Unlike the sealed rule, no package that is not ready is passed over.
    Only 09 has no such record: its archive was @@ARCHIVE_ACCEPTANCE@@."""
    if (order["workflow"] == "@@SIMPLIFY_WORKFLOW@@" and order["key"] == "@@LEGACY_BATCH_PREFIX@@3-simplify-09"
            and order["parameters"]["case"] == "09"):
        # Preserve the original native Exit1. Use only the exact archived predecessor
        # already accepted by @@DEFAULT_TEAM@@ and pinned for the subsequent legacy tickets.
        prior = {"key": LEGACY09_KEY, "run": LEGACY09_RUN}
        reject(prior in sealed.batch_policy()["orders"], "no exact original legacy/09")
        if os.path.lexists(path / LEGACY09_RUN / "finished.json"):
            return original_next_legacy(path, order, approval, now)
        return accepted_09(path, prior)
    if order["workflow"] != "@@LEGACY_WORKFLOW@@":
        return original_next_legacy(path, order, approval, now)
    batch, wanted = sealed.batch_policy(), {"key": order["key"], "run": order["run"]}
    reject(wanted in batch["orders"] and approval["business_ref"] == batch["approval"]
           and batch["not_before"] <= now and now + sealed.wall(order) < batch["not_after"], "one permitted legacy batch Run")
    for prior in batch["orders"][:batch["orders"].index(wanted)]:
        if prior["run"] == LEGACY09_RUN:
            accepted_09(path, prior)
            continue
        proof = path/prior["run"]/"finished.json"
        if not proof.exists():
            sealed.waiting(prior["run"] + " before it has no completion record")
        if not matches(object_file(proof, owner=os.getuid(), mode=0o400), {**prior, "state": "verified", "starts": 1}):
            sealed.waiting(prior["run"] + " before it did not end verified; @@DEFAULT_TEAM@@ decides")


def accepted_09(path, prior):
    """The one named exception: @@RETRY_APPROVAL_REF@@ ended with native exit 1, and @@DEFAULT_TEAM@@ accepted its archive under the original Run."""
    reject(prior == {"run": LEGACY09_RUN, "key": LEGACY09_KEY}, "exact legacy/09 Run")
    reject(not os.path.lexists(path/LEGACY09_RUN/"finished.json"),
           "legacy/09 has a different terminal record")
    evidence = directory(sealed.SYSTEM_HOME/"legacy10-predecessor", os.getuid())

    def pinned(name, sha, limit):
        raw = read(evidence/name, limit, os.getuid(), 0o400)
        reject(sha256(raw).hexdigest() == sha, "legacy/09 evidence differs: " + name)
        return decode(raw)

    accepted = pinned("eval-acceptance.json", "@@EVAL_ACCEPTANCE_SHA@@", 4096)
    audit = pinned("node-audit.json", "@@EVAL_NODE_AUDIT_SHA@@", 65536)
    terminal = pinned("terminal.json", "@@EVAL_ACCEPTANCE_TERMINAL_SHA@@", 4096)
    reject(matches(accepted, {"id": "@@MSG_EVAL_ACCEPTANCE@@",
                              "from_handle": "orca_session_id:@@EVAL_ACCEPTANCE_SESSION@@"})
           and LEGACY09_TAR in accepted["body"], "@@DEFAULT_TEAM@@ acceptance for the original archive")
    node = audit["nodeb"]
    history = decode(audit["mac"]["history"]["stdout"].encode())
    reject(audit["mac"]["history"]["rc"] == 0 and len(history) == 1 and matches(
        history[0], {"CIRunId": LEGACY09_RUN, "GlobalJobId": LEGACY09_JOB, "JobStatus": 4,
                     "ExitCode": 1, "ExitBySignal": False, "NumJobStarts": 1}),
           "legacy/09 original native Exit1 proof")
    reject(terminal == node["run_meta"]["terminal.json"]
           and matches(terminal, {"run": LEGACY09_RUN, "job": LEGACY09_JOB, "outcome": "ok"})
           and any(matches(row, {"path": "legacy/09/release.tar", "sha256": LEGACY09_TAR, "bytes": 332154880})
                   for row in terminal["result"])
           and matches(node["container"]["state"], {"Running": False, "ExitCode": 0, "Pid": 0})
           and node["unit"]["rc"] == 0 and "MainPID=0" in node["unit"]["out"]
           and node["ep"]["rc"] == 0 and node["ep"]["out"].splitlines()[:4] == ["FALSE", "0", "FALSE", "FALSE"],
           "legacy/09 matching business terminal, retired and closed")


sealed.next_legacy = next_legacy


sealed.Coordinator, sealed.install_gate, sealed.site, sealed.save = Coordinator, install_gate, site, keep
a2_entry.daemon, a2_entry.atomic_config = daemon, gate_exchange.exchange         # in this process only; the A2 entry runs in its own


def resident():
    """The sealed entry's Resident, native program and original locks. The sealed file names the only directory it may run from; that one
    line names the installed release here, in memory, as the A2 business entry does."""
    path = RELEASE/"entry.py"
    lines = path.read_text().splitlines(keepends=True)
    home = [number for number, line in enumerate(lines) if line.startswith("EXPECTED = Path(")]
    reject(len(home) == 1, "another sealed entry")
    lines[home[0]] = "EXPECTED = Path(" + repr(str(RELEASE)) + ")\n"
    values = {"__name__": "@@NAMESPACE@@_sealed_entry", "__file__": str(path)}
    values["private_view"] = peer_lane.private_view
    exec(compile(peer_lane.private_entry("".join(lines)), str(path), "exec"), values)
    return values


def interrupted():
    """Runs whose submission began and neither returned a Held receipt nor had its gate checked afterwards."""
    return [path.parent.name for path in sorted((sealed.ROOT/"runs").glob("*/submit-intent.json"))
            if not any((path.parent/name).exists() for name in ("native-held.json", "gate-recovered.json"))]


def recover_interrupted(live):
    """Every start of this lane does this first, also behind an @@DEFAULT_TEAM@@ STOP. Returns until when an interrupted submission may still arrive."""
    until = 0
    for run in interrupted():
        try:
            reply = Coordinator(live["Resident"](), live["PROGRAM"], live, run).recover_gate()
        except BlockingIOError:                         # a submission or a rotation is still at work under the original lock
            continue
        print(json.dumps(reply, sort_keys=True), file=sys.stderr, flush=True)
        until = max(until, reply.get("waiting_until", 0))
    return until
