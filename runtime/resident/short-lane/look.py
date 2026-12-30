#!/usr/bin/python3 -IBS
"""look.py                 What the next status, check or drive would meet. It only reads files: no lock, no Docker, no ssh, nothing written.
look.py --wait SECONDS  The same each second, until the package at hand can start or that time is over.
Those commands first put back a submit gate that an interrupted submission left, so run this before them.

One JSON line. Exit 0: no submission waits for its recovery, the shared submit gate holds its original open bytes, both sites' leases
in the live plan belong to the same current renewal batch, and a close-out of A2 holds if there is one. Exit 1: one of these is not so;
"problems" names it. With --wait, exit 0 also means that the package can start now, and exit 2 that only this was still missing.

"can_start" asks the driver's own rules, except what only the queue, the slots and NODEB can answer; drive.py asks those as well."""
import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lane
from lane import ADMIN, GEN, gate_bytes, sealed
from protected_io import object_file, read

GATE = "@@SHORT_READY_DIR@@/gate/gate.conf"       # below the sealed entry's PREP; the file that the submit container mounts


def renewal(now):
    """The batch behind both leases of the live plan, and when it is due for renewal. Not simply the latest renew_at of all batches: one that
    is still being prepared, was rolled back or belongs to another plan has such a time as well."""
    plan = object_file(ADMIN/"plan.json", owner=os.getuid(), mode=0o400)
    leases = {name: site["lease_end"] for name, site in plan["sites"].items() if site.get("enabled", True)}
    if set(leases) != {"mac", "nodeb"} or min(leases.values()) <= now or plan["generation"] != GEN:
        raise ValueError("the live plan does not show two enabled sites with a current lease")
    found = []
    for path in sealed.ACTIVATIONS.glob("b*/activation.json"):
        try:
            row = object_file(path, owner=os.getuid())
            if (row["generation"], row["batch"]) == (GEN, path.parent.name) and row["activated_at"] <= now < row["common_not_after"] \
                    and all(row["common_not_after"]-1800 <= end <= row["common_not_after"] for end in leases.values()):
                found.append(row)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    if not found:
        raise ValueError("no activated renewal batch covers both leases of the live plan")
    current = max(found, key=lambda row: (row["activated_at"], row["common_not_after"]))
    if current["renew_at"] != sealed.activation(plan, now):
        raise ValueError("the driver would reckon with another batch than " + current["batch"])
    return current, leases


class OnPaper(lane.Coordinator):
    """The driver's rules for one package, as far as files answer them."""
    def __init__(self, run):
        plan = object_file(ADMIN/"plan.json", owner=os.getuid(), mode=0o400)
        self.run, self.resident = run, SimpleNamespace(p=dict(submit_id=plan["submit_container_id"], cm_id=plan["cm_container_id"]))
        self.o, self.a, self.contract, self.env = sealed.permit(sealed.SYSTEM_HOME, run)

    def a2_gone(self, job):
        """Only the queue, the history and the long slot can tell."""


def at_hand(runs):
    """The package that the next drive.py takes up: the open one, else the first of the batch without a completion record."""
    started = [path.parent.name for path in sorted(runs.glob("*/submit-intent.json")) if not (path.parent/"finished.json").exists()]
    left = [name for name in started if name != lane.LEGACY09_RUN] \
        or [row["run"] for row in sealed.batch_policy()["orders"] if row["run"] != lane.LEGACY09_RUN and not (runs/row["run"]/"finished.json").exists()]
    return left[0] if left else None


def package(now, clock):
    runs, view = sealed.ROOT/"runs", {"can_start": False}
    try:
        name = view["package"] = at_hand(runs)
        if name is None:
            return {**view, "why": "every package of the signed batch has ended"}
        run = OnPaper(name)
        wall, plan = sealed.wall(run.o), object_file(ADMIN/"plan.json", owner=os.getuid(), mode=0o400)
        due = sealed.activation(plan, now)
        # by the renewals alone, in the current lease
        view.update(wall=wall, start_from=clock(lane.renewed_at(plan, now)+lane.START_AFTER), start_until=clock(due-lane.RENEWAL_ROOM-wall))
        if (runs/name/"release-intent.json").exists():
            return {**view, "why": "it was released already"}
        lane.next_legacy(runs, run.o, run.a, now)
        run.timebox(now)
        return {**view, "can_start": True, "why": None}
    except FileNotFoundError as missing:
        return {**view, "why": "missing signed file: " + str(missing.filename)}
    except lane.FAILURES as why:
        return {**view, "why": str(why)[:300] or type(why).__name__}


def look(gate, now):
    clock = lambda at: time.strftime("%H:%M:%SZ", time.gmtime(at))
    view, problems = {"pending": lane.interrupted()}, []
    if view["pending"]:
        problems.append("an interrupted submission waits for its recovery; status, check and drive would change the submit gate")
    try:
        raw = read(gate, 4096, os.getuid(), 0o444)
        view["gate"] = "open" if raw == gate_bytes(True) else "closed" if raw == gate_bytes(False) else "temporary or foreign"
        if view["gate"] != "open":
            problems.append("the shared submit gate is not the original open one")
    except (OSError, ValueError) as why:
        problems.append("gate not read: " + str(why))
    try:
        current, leases = renewal(now)
        view.update(batch=current["batch"], renew_at=clock(current["renew_at"]), seconds_left=current["renew_at"]-now,
                    leases={name: clock(end) for name, end in leases.items()})
    except (OSError, ValueError, KeyError, TypeError) as why:
        problems.append(str(why) or type(why).__name__)
    try:
        closed = None if lane.settled_receipt() else lane.a2_closeout()
        view["a2"] = {"closeout": "valid" if closed else "none"}
        view["a2"]["ended"] = lane.NOT_REPEATED if closed else lane.a2_complete()["status"]
    except lane.FAILURES as why:
        bad = str(why).startswith("the close-out")
        view["a2"] = {"closeout": "invalid" if bad else "none", "ended": None, "why": str(why)}
        problems.extend([str(why)] if bad else [])
    try:
        view["belt"] = "on" if lane.belt()["enabled"] else "off"
        ahead = [at for at in lane.transport_stops(now) if at > now]
        view["next_transport_stop"] = clock(ahead[0]) if ahead else None
    except lane.FAILURES as why:
        view["next_transport_stop"] = "not known: " + str(why)
        if view.get("belt") != "off":
            problems.append(str(why))
    view.update(package(now, clock), stop=os.path.lexists(sealed.ROOT/"STOP"), problems=problems)
    return view


def main(args):
    waits = len(args) == 2 and args[0] == "--wait" and args[1].isdigit()
    if args and not waits:
        sys.exit(__doc__)
    gate, end = lane.resident()["PREP"]/GATE, time.monotonic() + (int(args[1]) if waits else 0)
    while True:
        answer = look(gate, int(time.time()))
        ready = answer["can_start"] and not answer["problems"]
        if ready or time.monotonic() >= end:
            break
        time.sleep(1)
    print(json.dumps(answer, sort_keys=True))
    return 1 if answer["problems"] else 2 if waits and not ready else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
