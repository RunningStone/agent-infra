"""NODEB side of the generic submission: takes in one job's inputs and signed papers, and gives its outputs back. It starts nothing and deletes no job data.

receive.py open|seal|share|survey|budget|state|accept|selftest|bookings   one JSON object on standard input, one on standard output
receive.py put RUN NUMBER                                  the bytes of one input that comes from the Mac, on standard input
receive.py get RUN LANE PATH | log RUN LANE                the bytes of one listed output, or the end of the job's combined output"""
import base64
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SHORT, LONG = ROOT / "nodeb-eval", ROOT / "eval-long"
sys.path[:0] = [str(HERE), str(LONG / "code"), str(SHORT / "code")]
import spec as S
from protected_io import directory, read, save, sync, write

MIB, GIB = 2**20, 2**30
WORKFLOW = "declared-command"
SHORT_PAPERS = ("request.json", "approval.json")
LONG_PAPERS = ("request.json", "approval.json", "long-grant.json", "input.json", "acceptance.json", "reservation.json", "prerequisite.json", "environment.json")
UID = os.getuid()


def need(ok, why):
    if not ok:
        raise ValueError(why)
    return ok


def catalogue():
    return read(HERE / "catalog.json", 131072, UID, 0o400)


def home(lane):
    return need({"short": SHORT, "long": LONG}.get(lane), "lane: short or long")


def used(run, lane):
    """Whether anything of this Run may already have been opened, started or handed out here. Then nothing of it is replaced any more."""
    runs = home(lane) / "runs"
    names = os.listdir(runs)                        # a folder that cannot be listed is an error, not a Run that was never used
    if lane == "short":
        return any(name in (run, run + ".cutoff.json") or name.startswith(run + ".unused-") for name in names)
    return run in names and bool(os.listdir(runs / run))


def room(run, lane):
    """Its private input folder here. The folder in/ inside is what the job sees as /job/in."""
    top = directory(home(lane) / "inputs", UID) / run
    return top, (top / "files/in" if lane == "short" else top / "in")


def job(run):
    need(S.text(run, S.RUN), "Run name")
    folder = directory(ROOT / "jobs/runs", UID) / run
    raw = read(folder / "spec.json", MIB, UID, 0o400)
    return folder, raw, S.parse(raw)


def headroom(add):
    """Root stays below 75 percent and keeps 20 GiB, also with these bytes."""
    root = os.statvfs("/")
    size, free = (root.f_blocks - root.f_bfree) * root.f_frsize, root.f_bavail * root.f_frsize
    need(4 * (size + add) < 3 * (size + free) and free - add >= 20 * GIB, "NODEB has no room for the inputs now")


def fits(s, lane, now):
    """The installed limits, asked again here: nothing above them is taken in, whatever the Mac says."""
    rows = json.loads(catalogue())
    rows["lanes"] = [row for row in rows["lanes"] if row["site"] == "NODEB" and row["name"] == lane]
    S.place({**s, "node": "NODEB"}, rows, now)


def open_job(q):
    """Register the specification here and copy the inputs that already lie on NODEB. Safe to repeat. Returns the inputs still to come from the Mac."""
    raw, lane = base64.b64decode(q["spec"], validate=True), q["lane"]
    s = S.parse(raw)
    fits(s, lane, int(time.time()))
    (ROOT / "jobs/runs").mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = ROOT / "jobs/runs" / s["run"]
    if not folder.exists():
        need(not used(s["run"], lane) and not os.path.lexists(room(s["run"], lane)[0]), "this Run name is already in use on NODEB")
        folder.mkdir(mode=0o700)
    if not (folder / "spec.json").exists():
        write(folder / "spec.json", raw)
        write(folder / "lane", lane.encode() + b"\n")
    kept = read(folder / "spec.json", MIB, UID, 0o400)
    if kept != raw:                                 # the team may change the time of a job that has not begun, and nothing else
        need(not used(s["run"], lane) and timeless(S.parse(kept)) == timeless(s), "this Run has another specification here")
        for name in (room(s["run"], lane)[0] / "files/spec.json", room(s["run"], lane)[0] / "manifest.json", SHORT / "receipts" / (s["run"] + ".json")) if lane == "short" else ():
            name.unlink(missing_ok=True)            # they only repeat the specification; seal() writes them anew
        write(folder / "spec.json", raw, replace=True)
    need(read(folder / "spec.json", MIB, UID, 0o400) == raw and read(folder / "lane", 16, UID) == lane.encode() + b"\n", "this Run has another specification here")
    top, given = room(s["run"], lane)
    given.mkdir(mode=0o700, parents=True, exist_ok=True)
    top.chmod(0o700)
    missing = [n for n, row in enumerate(s["inputs"]) if not whole(given / row["path"], row)]
    headroom(sum(s["inputs"][n]["bytes"] for n in missing))
    for n in missing:
        if s["inputs"][n]["at"] == "NODEB":
            source = Path(s["inputs"][n]["source"])
            need(source.resolve(strict=True) == source and source.is_file(), "input is not a plain file at its direct path: " + str(source))
            with open(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as stream:
                take(stream, given, s["inputs"][n], folder)
    return {"run": s["run"], "missing": [n for n in missing if s["inputs"][n]["at"] == "Mac"]}


def timeless(s):
    return {**s, "finish_by": None, "resources": {k: v for k, v in s["resources"].items() if k not in ("seconds", "minutes")}}


def whole(path, row):
    return os.path.lexists(path) and path.lstat().st_size == row["bytes"] and S.file_digest(path) == row["sha256"]


def take(stream, given, row, folder):
    """One input, kept only when size and digest are those of the specification."""
    path = given / row["path"]
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    (fd, part), seen, size = tempfile.mkstemp(prefix=".input-", dir=folder), S.hashlib.sha256(), 0      # outside the folder that the job will see
    try:
        with open(fd, "wb") as out:
            for chunk in iter(lambda: stream.read(MIB), b""):
                size += len(chunk)
                need(size <= row["bytes"], "input is larger than declared: " + row["path"])
                seen.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        need(size == row["bytes"] and seen.hexdigest() == row["sha256"], "input differs from its declared digest: " + row["path"])
        os.chmod(part, 0o400)
        os.link(part, path)                         # never over a file that is already there
    finally:
        os.unlink(part)


def put(run, number):
    folder, _, s = job(run)
    row = s["inputs"][int(number)]
    lane = read(folder / "lane", 16, UID).decode().strip()
    given = room(run, lane)[1]
    need(row["at"] == "Mac" and not used(run, lane), "not an input that comes from the Mac")
    if not whole(given / row["path"], row):
        take(sys.stdin.buffer, given, row, folder)
    return {"run": run, "taken": row["path"]}


def seal(q):
    """Put this Run's signed papers in place, after the same checks that the entry itself makes. Before any start they may be replaced by later ones."""
    run, lane, papers = q["run"], q["lane"], {name: text.encode("ascii") for name, text in q["papers"].items()}
    folder, raw, s = job(run)
    need(set(papers) == set(SHORT_PAPERS if lane == "short" else LONG_PAPERS) and read(folder / "lane", 16, UID) == lane.encode() + b"\n", "papers of the other lane")
    fits(s, lane, int(time.time()))
    top, given = room(run, lane)
    need(all(whole(given / row["path"], row) for row in s["inputs"]), "an input has not arrived")
    request, approval = json.loads(papers["request.json"]), json.loads(papers["approval.json"])
    need((request["key"], request["run"], request["workflow"]) == (s["key"], run, WORKFLOW) and request["parameters"] == parameters(raw)
         and request["limits"] == {name: s["resources"][name] for name in ("cpus", "memory_mib", "disk_mib", "seconds")}, "request differs from the specification")
    need(approval["business_ref"] == s["authority"]["business_ref"] and approval["request_ref"] == s["authority"]["request_ref"]
         and s["authority"]["not_before"] <= approval["not_before"] and approval["not_after"] <= s["authority"]["not_after"], "approval reaches beyond the authority of the specification")
    base = directory(home(lane) / "authority/approvals", UID)
    place, fresh, old = base / run, base / ("." + run + ".new"), base / ("." + run + ".old")
    if lane == "short":
        files = [{"path": "spec.json", "bytes": len(raw), "sha256": S.digest(raw)}] + [{"path": "in/" + row["path"], "bytes": row["bytes"], "sha256": row["sha256"]} for row in s["inputs"]]
        manifest = S.encode({"schema": "@@NAMESPACE@@.eval-input/1", "files": files})
        need(S.digest(manifest) == request["input_sha256"], "input list differs from the request")
        for name, text in ((top / "files/spec.json", raw), (top / "manifest.json", manifest)):
            if not name.exists():
                write(name, text)
        receipt = directory(SHORT / "receipts", UID) / (run + ".json")
        if not receipt.exists():
            save(receipt, {"run": run, "order_input_sha256": S.digest(manifest), "verified": True, "source_manifest_sha256": S.digest(raw)})
    else:
        need(papers["input.json"] == raw and papers["environment.json"] == catalogue(), "another specification or catalogue")
    shutil.rmtree(fresh, ignore_errors=True)        # never the only copy of a ticket that counts; .old may be, and is only touched in the lock
    fresh.mkdir(mode=0o700)
    try:
        for name, text in papers.items():
            write(fresh / name, text)
        publish(s, run, lane, papers, place, fresh, old)
    finally:
        shutil.rmtree(fresh, ignore_errors=True)
    return {"run": run, "sealed": True}


def recover(run, lane, place, old):
    """An earlier replacement was cut short, and the ticket that counted lies in .old. Alone it goes back, and all is as before the replacement began.
    With a new one in its place nothing is touched: which of the two counts is for a person to say. Nor while a stop is there: whoever put it there
    wants things left as they are. Where nothing was left behind, a stop is not asked about here. site.lock is held. A .new is left alone: it may be in the making."""
    names = os.listdir(place.parent)
    if old.name not in names:
        return
    from bookings import HOLD
    stops = [str(path.relative_to(ROOT)) for path in (HOLD, SHORT / "STOP", LONG / "STOP", ROOT / "nodeb/STOP", ROOT / "transport/STOP") if os.path.lexists(path)]
    need(not stops, f"有停令 {'、'.join(stops)}，{old.name} 原样留着")
    need(place.name not in names, "换签断在两份都在，要由人看哪份算数")
    need(not used(run, lane), "this Run has begun here; its papers stay as they are")
    directory(old, UID)
    os.rename(old, place)
    sync(place.parent)


def publish(s, run, lane, papers, place, fresh, old):
    """The one step that makes a ticket count, in the same lock as the last look of the development seat before its start: either the seat sees
    this ticket, or this ticket sees the seat. A seat that came after the survey is met as at the survey: nothing is sealed, the job waits on
    the Mac and is surveyed again. receive.lock is held already and site.lock comes second. Nobody takes them the other way round.
    A ticket that is replaced stays in .old until the new one is in place and holds. Whoever finds a .old knows that this was cut short."""
    site = site_pool()
    with site.transaction():                        # busy for five seconds: refused, and tried again like everything before a start
        recover(run, lane, place, old)
        here = place.name in os.listdir(place.parent)
        if here and all((place / name).exists() and (place / name).read_bytes() == text for name, text in papers.items()):
            return
        need(not used(run, lane), "this Run has begun here; its papers stay as they are")
        full = refusal(s, run)
        need(full is None, full)
        if lane == "long":
            waiting = site.exclusive_short_gap()
            need(waiting is None, waiting)
            from long_resources import ALLOCATABLE
            cores = json.loads(papers["reservation.json"])["cores"]
            need(all(min(site.sibling_set(cpu)) in ALLOCATABLE for cpu in cores), "reservation uses cores outside 0-9")
            need(not site.seat_now() & {n for cpu in cores for n in site.sibling_set(cpu)}, "the development seat has taken cores of this reservation")
            for name in (LONG / "runs" / run, stage(run).parent, stage(run)):
                name.mkdir(mode=0o700, exist_ok=True)
        if here:
            os.rename(place, old)
        try:
            os.rename(fresh, place)
            if lane == "short":                     # the checks of the entry itself, on the papers that are in place
                from authority import SYSTEM_SITE, permit
                permit(SYSTEM_SITE, run)
            else:
                from long_ticket import accepted
                accepted(LONG, run)
            sync(place.parent)
            if here:
                os.rename(old, fresh)               # from here on the new one counts, and the other is only something to delete
        except BaseException:
            if os.path.lexists(place):
                os.rename(place, fresh)
            if here:
                os.rename(old, place)
            raise
        shutil.rmtree(fresh, ignore_errors=True)


def site_pool():
    """@@DEFAULT_TEAM@@'s own lock and its view of the development seat."""
    import dev_hooks, lf_eval_light, pool, site_pool as site
    lf_eval_light.install(dev_hooks, pool, site)
    return site


def parameters(raw):
    return {"spec_sha256": S.digest(raw), "catalogue_sha256": S.digest(catalogue())}


def stage(run):
    from long_resources import WORK
    return WORK / run / "case"


def refusal(s, run=None):
    """What the trial budget says to a new start of this size; None when it fits."""
    from trial_budget import refusal as ask
    return ask(s["resources"]["cpus"], s["resources"]["memory_mib"], run)


def budget(q):
    """What the unified entry may use here together just now, for the Mac to reckon with; null when the hand-over has lifted it. NODEB asks trial_budget again at every start."""
    from trial_budget import ceiling
    need(q == {}, "a question without an input")
    most = ceiling()
    return {"ceiling": most and {"cpus": most[0], "memory_mib": most[1]}}


def survey(q):
    """What a long job's reservation is written from: idle physical cores that no development seat holds, and the node's current booking.
    Read in one hold of site.lock. Nothing is held afterwards: the lane looks for the seat again when it locks the job and when it starts."""
    from long_resources import ALLOCATABLE, WORK, booked, sibling_set
    site = site_pool()
    with site.transaction():
        seen, taken, reserved = site.survey(directory(WORK, UID))
        booking = booked(False)
    chosen = []
    for cpu in seen["idle_cores"]:
        group = set(sibling_set(cpu))
        if min(group) in ALLOCATABLE and not group & taken:
            chosen.append(cpu)
            taken |= group
    count = q["cpus"]
    need(len(chosen) >= count + booking["unrealized_cores"], "idle-physical-cores")
    # The highest numbers, because the short lane picks its cores from the low end.
    return {"cores": chosen[-count:], "peer_clearance": booking["peer_clearance"], "same_device": WORK.stat().st_dev == Path("/").stat().st_dev,
            "full": refusal({"resources": q}) if "memory_mib" in q else None,
            "memory_free_mib": (seen["memory_available"] - booking["unrealized_memory"] - reserved - site.HOUSEKEEP_MEMORY) // MIB - 40960, "at": int(time.time())}


def mend():
    """Put back what replacements that were cut short have left, of every Run. (what stays, and why) for the health record. The readers wait for it:
    given_back.cut_short()."""
    import given_back
    import site_pool as site
    said = []
    with site.transaction():
        for lane in ("short", "long"):
            signed = home(lane) / "authority/approvals"
            try:
                for run in given_back.cut_short(home(lane)):
                    try:
                        need(S.text(run, S.RUN), "不是票号")
                        recover(run, lane, signed / run, signed / ("." + run + ".old"))
                    except Exception as why:        # each on its own
                        said.append(f".{run}.old 没有改回去：{str(why) or type(why).__name__}")
            except (OSError, ValueError) as why:
                said.append(f"{signed} 读不出：{str(why) or type(why).__name__}")
    return said


def bookings(q):
    """The node's current booking, counted again when it is time. What was left of a replacement goes back first, also when no table is written.
    What cannot go back has a field of its own in the answer, also when the counting failed: the Mac cuts the words of an error short."""
    from bookings import refresh
    left = mend()
    try:
        answer = refresh()
    except Exception as why:                        # of whatever kind: main() knows a refusal by its kind
        words = str(why) or type(why).__name__
        if not left:
            raise ValueError(words) from why
        answer = {"reason": words, "again_at": int(time.time()) + 30}      # as soon as the Mac asks again after a failure
    return {"reason": "换签没做完，见 leftovers", **answer, "ok": False, "leftovers": left} if left else answer


def share(q):
    """Let one short job run beside the long one that is running now. Only below 16 GiB: above that the owner's rule asks for a word with the other line first."""
    run = q["run"]
    folder, _, s = job(run)
    need(s["resources"]["memory_mib"] < 16384 and not used(run, "short"), "not a job that may share the node without asking")
    from authority import SYSTEM_SITE, permit
    from long_resources import booked
    from order_model import pins
    order, approval, contract, _ = permit(SYSTEM_SITE, run)
    need(type(q["peers"]) is list and len(q["peers"]) == 1 and set(q["peers"][0]) == {"role", "run", "job", "contract"} and q["peers"][0]["role"] == "long", "one long peer")
    save(SYSTEM_SITE / "approvals" / run / "share.json", {
        "schema": "@@NAMESPACE@@.share/1", "scope": pins(order, contract, approval), "peers": q["peers"], "peer_clearance": booked(False)["peer_clearance"], "earlier_heavy_finished": True,
        "excludes_active_peaks": True, "swap": False, "authority": s["authority"]["business_ref"], "until": min(int(time.time()) + 3600, approval["not_after"]),
        "protected_threads": [], "extra_root_mib": 0, "extra_data_mib": 0}, replace=True)
    return {"run": run, "shared": True}


def state(q):
    """Read only: what this Run left here, once it has ended."""
    run, lane = q["run"], q["lane"]
    job(run)
    base = home(lane) / "runs" / run
    row = {"run": run, "used": used(run, lane), "terminal": None, "files": [], "usage": {}}
    end = base / "terminal.json"
    if end.exists():
        row["terminal"] = json.loads(read(end, 65536, UID))
        if lane == "short":
            row["usage"] = row["terminal"]["usage"]
            listed = base / "stage/out/record/outputs.json"
            if row["terminal"]["outcome"] == "ok":
                raw = read(listed, MIB, UID)
                need([S.digest(raw)] == [r["sha256"] for r in row["terminal"]["result"]], "output list differs from the terminal receipt")
                row["files"] = json.loads(raw)["files"]
        else:
            process = base / "process.json"
            if process.exists():
                row["usage"] = {"disk_peak_bytes": json.loads(read(process, 65536, UID))["peak_disk_sample"], "exit_code": json.loads(read(process, 65536, UID))["rc"]}
            measured = {}
            if (base / "usage.json").exists():      # written since the release with usage receipts
                measured = json.loads(read(base / "usage.json", 65536, UID))
                row["usage"].update({name: measured[name] for name in ("cpu_seconds", "memory_peak_bytes", "disk_peak_bytes", "wall_seconds", "ended_at") if measured.get(name) is not None})
            listed = stage(run) / "manifest.json"
            if listed.exists():
                kept = json.loads(listed.read_bytes())
                row["usage"].update({name: kept[name] for name in ("cpu_seconds", "wall_seconds", "started_at", "ended_at")})
                row["reason"] = kept["problem"]
            if row["terminal"]["outcome"] == "ok" and (base / "assessment.json").exists():
                verdict = json.loads(read(base / "assessment.json", MIB, UID))["assessment"]
                row["accepted"], row["files"] = verdict["accepted"], verdict["files"]
                row["reason"] = verdict["reason"]
            if not row.get("reason") and measured.get("reason") != "complete":
                row["reason"] = measured.get("reason")      # what the owner of the unit saw, for example its time limit
    return row


def accept(q):
    """Read a finished long job's outputs again outside its sandbox, with the installed long_accept.py."""
    run = q["run"]
    job(run)
    end = read(LONG / "runs" / run / "terminal.json", 65536, UID)
    need(json.loads(end)["outcome"] == "ok", "only a job that ended well has outputs to accept")
    done = subprocess.run(["/usr/bin/python3", "-IBS", str(LONG / "code/long_accept.py"), run, S.digest(end)], stdin=subprocess.DEVNULL, capture_output=True, timeout=1800)
    need(done.returncode in (0, 65), "the outputs could not be read again: " + done.stderr.decode("utf-8", "replace").strip()[-200:])
    return state({"run": run, "lane": "long"})


def results(run, lane):
    return SHORT / "runs" / run / "stage/out/job" if lane == "short" else stage(run) / "out"


def get(run, lane, name):
    row, = [r for r in state({"run": run, "lane": lane})["files"] if r["path"] == name]
    path = results(run, lane) / S.relative(name, "output")
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as stream:
        need(os.fstat(stream.fileno()).st_size == row["bytes"], "output changed since it was listed")
        shutil.copyfileobj(stream, sys.stdout.buffer, MIB)


def log(run, lane):
    job(run)
    path = SHORT / "runs" / run / "command.log" if lane == "short" else stage(run) / "command.log"
    if path.exists():
        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), "rb") as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - MIB))
            sys.stdout.buffer.write(stream.read(MIB))


def selftest(q):
    """After an installation: one 20-second command through the installed short workflow, in a folder of its own. No ticket, no gate, no queue."""
    from authority import load_workflow
    now = int(time.time())
    run = "selftest-%d" % now
    tools = json.loads(catalogue())["environments"]
    command = ["/bin/bash", "-c", "set -eu; test ! -e /home; test \"$(ls /sys/class/net 2>/dev/null | wc -l)\" = 0; ! touch /job/in/x 2>/dev/null; echo ok > result.txt; touch /job/tmp/x; test -r /proc/self/status"]
    results = {}
    for name in q.get("environments") or sorted(n for n, row in tools.items() if "NODEB" in row and row["NODEB"]["lock"] is None):
        s = {"schema": S.SCHEMA, "team": "@@DEV_SLOT_OWNER@@", "requester": "agent-infra", "key": f"{run}-{name}", "run": f"{run}-{name}"[:80], "authority": {"request_ref": "e000", "business_ref": "e000", "not_before": now - 1, "not_after": now + 600},
             "priority": 0, "command": command, "variables": {}, "environment": name, "inputs": [], "outputs": [{"path": "result.txt", "required": True, "max_bytes": 100, "return": True}],
             "resources": {"cpus": 1, "memory_mib": 256, "disk_mib": 96, "seconds": 60}, "node": "NODEB", "retention": {"policy": "disposable"}, "finish_by": now + 600, "not_submitted_elsewhere": True}
        raw = S.encode(s)
        top, base = SHORT / "inputs" / s["run"], ROOT / "jobs/selftest" / s["run"]
        (top / "files/in").mkdir(mode=0o700, parents=True)
        write(top / "files/spec.json", raw)
        manifest = S.encode({"schema": "@@NAMESPACE@@.eval-input/1", "files": [{"path": "spec.json", "bytes": len(raw), "sha256": S.digest(raw)}]})
        order = {"key": s["key"], "run": s["run"], "workflow": WORKFLOW, "environment": "declared-command-1", "output_dir": "job", "retention": s["retention"], "limits": s["resources"],
                 "parameters": parameters(raw), "input_sha256": S.digest(manifest)}
        module = (SHORT / "code/workflows" / (WORKFLOW + ".py")).read_bytes()
        flow = load_workflow(SHORT / "code", order, {"module_sha256": S.digest(module)}, UID)
        for part in ("out", "scratch", "logs", "state"):
            (base / "stage" / part).mkdir(mode=0o700, parents=True)
        ctx = SimpleNamespace(stage=base / "stage", run_dir=base, cluster=now, not_after=now + 90, cpu=None, cpus=(max(os.sched_getaffinity(0)),), alive=lambda: None)
        code, reason, usage = flow.run(order, ctx)
        listed = flow.finish(order, base / "stage/out") if code == 0 and reason is None else []
        results[name] = {"exit": code, "reason": reason, "isolated": bool(flow.readback(order, ctx)), "listed": len(listed), "usage": usage}
    passed = bool(results) and all(r["exit"] == 0 and r["reason"] is None and r["isolated"] and r["listed"] == 1 for r in results.values())
    save(ROOT / "jobs/selftest.json", {"at": now, "passed": passed, "results": results}, replace=True)
    need(passed, "self-test failed: " + json.dumps(results)[:1500])
    return {"passed": True, "environments": sorted(results)}


VERBS = {"budget": budget, "open": open_job, "seal": seal, "share": share, "survey": survey, "state": state, "accept": accept, "selftest": selftest, "bookings": bookings}


def main(words):
    need(socket.gethostname().split(".")[0] == "nodeb" and UID == os.geteuid() and HERE == ROOT / "jobs/code", "the managed NODEB account only")
    os.umask(0o077)
    lock = os.open(ROOT / "jobs/receive.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    if words[0] in ("open", "seal", "share", "put", "accept"):
        fcntl.flock(lock, fcntl.LOCK_EX)            # one change at a time; readers do not wait
    if words[0] == "put" and len(words) == 3 and re.fullmatch("[0-9]{1,4}", words[2]):
        answer = put(*words[1:])
    elif words[0] == "get" and len(words) == 4:
        return get(*words[1:])
    elif words[0] == "log" and len(words) == 3:
        return log(*words[1:])
    else:
        need(len(words) == 1 and words[0] in VERBS, "unknown request")
        answer = VERBS[words[0]](S.decode(sys.stdin.buffer.read(4 * MIB)))
    sys.stdout.buffer.write(S.encode(answer))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except S.Unsupported as why:
        sys.exit("unsupported: " + "; ".join(why.gaps)[:1500])
    except (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as why:
        sys.exit("refused: " + (str(why) or type(why).__name__)[:1500])
