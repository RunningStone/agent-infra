"""One call carries one approved package, the open one or else the next, as far as it can go and stays while its released job is under way.
Then it ends. A second call meanwhile does nothing, so no call can go on to a package that another call has just made possible.

exit 0  nothing more to do now: the package was verified, or it waits, or the batch is paused or complete (printed, and in drive-state.json)
exit 1  a step failed; the reason is printed. Call it again, it continues with the same Run
exit 3  HELD-AFTER-START: the schedd stopped a job that had begun. The printed order must be given before the next identity renewal"""
import json
import os
from pathlib import Path
import signal
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lane
from lane import FAILURES, LEGACY09_RUN, HeldAfterStart, sealed
from protected_io import object_file, save

RUNS = sealed.ROOT/"runs"
OVER = ("finished.json", "unstarted.json")                  # the two proofs of an end. That somebody wished to cancel a Run is none
AFTER_RETURN = 180                                          # how long past its last allowed second a released Run is still followed


def under_way():
    """The release tickets of Runs that have not ended. 09 ended without the usual record."""
    tickets = {}
    for path in sorted(RUNS.glob("*/release-intent.json")):
        run = path.parent
        if run.name != LEGACY09_RUN and not any((run/name).exists() for name in OVER):
            tickets[run.name] = object_file(path, owner=os.getuid())["ticket"]
    return tickets


def pause():
    """Seconds until the next look, or None when nothing is under way."""
    if lane.interrupted():                                  # its submit gate can be put back once its short time has passed
        return 3
    now, looks = time.time(), []
    for run, ticket in under_way().items():
        if not (RUNS/run/"payload-started.json").exists() and now < ticket["starts_by"]:
            looks.append(1)                                 # a released Run must get its payload within the short start interval
        elif now < ticket["return_by"] + AFTER_RETURN:
            looks.append(5)
    return min(looks, default=None)


def one_pass(live):
    """Call with drive.lock held, by main() for its whole life."""
    def run_of(name):
        return lane.Coordinator(live["Resident"](), live["PROGRAM"], live, name)

    try:
        until = lane.recover_interrupted(live)              # first, and also behind an @@DEFAULT_TEAM@@ STOP
        fenced = os.path.lexists(sealed.ROOT/"STOP")
        if fenced or until:                                 # drive() below looks at the same thing for the Run it drives
            for name in under_way():
                run = run_of(name)
                run.stopped(run.status())
        if fenced:                                          # nothing new, but a gate that NODEB opened for a Run must still close
            for path in sorted(RUNS.glob("*/arm-intent.json")):
                if path.parent.name != LEGACY09_RUN and not any((path.parent/end).exists() for end in OVER):
                    run_of(path.parent.name).reconcile()
            return {"state": "stopped", "reason": "@@DEFAULT_TEAM@@ STOP is set"}
        if until or lane.interrupted():
            return {"state": "recovering", "reason": "an interrupted submission may still arrive or holds the original lock", "until": until}
        for path in sorted(RUNS.glob("*/submit-intent.json")):
            name = path.parent.name
            if name != LEGACY09_RUN and not any((path.parent/end).exists() for end in OVER):
                view = run_of(name).drive()                 # one Run at a time: nothing else moves while this one is open
                if (path.parent/"unstarted.json").exists():
                    continue                                # proved just now to have left without a start: it holds back nobody any more
                return {"run": name, "state": view.get("state"), "reason": view.get("reason") or view.get("gaps")}
        for row in sealed.batch_policy()["orders"]:
            if row["run"] == LEGACY09_RUN:
                lane.accepted_09(RUNS, row)
                continue
            if (RUNS/row["run"]/"unstarted.json").exists():     # its number is used up, and nothing behind it is sent of itself
                return {"run": row["run"], "state": "paused", "reason": "这张票撤销了、没有起跑，等 @@DEFAULT_TEAM@@ 决定后面的怎么走"}
            done = RUNS/row["run"]/"finished.json"
            if not done.exists():
                view = run_of(row["run"]).submit()
                return {"run": row["run"], "state": view.get("state"), "submitted": view.get("state") == "held"}
            if object_file(done, owner=os.getuid())["state"] != "verified":
                return {"run": row["run"], "state": "paused", "reason": "this package did not end verified; @@DEFAULT_TEAM@@ decides what follows"}
        return {"state": "complete", "reason": "every package of the signed batch is verified"}
    except (sealed.Wait, sealed.Unready) as why:
        return {"state": "waiting", "reason": str(why)}
    except FileNotFoundError as missing:
        return {"state": "waiting", "reason": "missing signed file: " + str(missing.filename)}


def tick(live):
    """One pass and its exit code. Its outcome replaces the previous record, because launchd discards this program's output."""
    code, view = 0, {}
    try:
        view = one_pass(live)
        code = 1 if view.get("state") in ("uncertain", "removed", "suspended", None) else 0      # a person has to look
    except HeldAfterStart as alarm:
        code, view = 3, {"state": "held-after-start", "reason": str(alarm)}
    except FAILURES as problem:
        code, view = 1, {"state": "failed", "reason": type(problem).__name__ + ": " + str(problem)[:300]}
    save(sealed.ROOT/"drive-state.json", {"at": int(time.time()), "exit": code, **view}, replace=True)
    return code, view


def main():
    os.umask(0o077)
    for number in (signal.SIGTERM, signal.SIGHUP):          # end through the finally blocks, which put the submit gate back
        signal.signal(number, lambda *_: sys.exit(1))
    live, said, mine, failures = lane.resident(), None, None, 0
    try:                                                    # kept until this process ends
        live["lock"](sealed.ROOT, os.getuid(), "drive.lock")
    except BlockingIOError:                                 # the other call writes drive-state.json
        print(json.dumps({"state": "waiting", "reason": "another drive.py is already at work; this call did nothing"}, sort_keys=True), flush=True)
        return 0
    while True:
        ended = mine and RUNS/mine/"finished.json"
        if ended and ended.exists():                        # fetched by another command; the next package takes a call of its own
            print(json.dumps({"run": mine, "state": object_file(ended, owner=os.getuid())["state"]}, sort_keys=True), flush=True)
            return 0
        code, view = tick(live)
        mine = mine or view.get("run")
        if view != said:
            print(json.dumps(view, sort_keys=True), file=sys.stderr if code else sys.stdout, flush=True)
            said = view
        if code == 3:
            return 3
        failures = failures + 1 if code else 0
        wait = .5 if view.get("submitted") else pause()     # a job that was just submitted is armed and released next
        if wait is None or failures >= 5 and wait > 1:
            return code
        time.sleep(wait)


if __name__ == "__main__":
    sys.exit(main())
