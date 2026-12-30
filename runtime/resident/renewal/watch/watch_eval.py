"""Read-only observer for a generic Held or independently witnessed Run on slot1."""
import os
from pathlib import Path

from order_model import GLOBAL, PROFILE, RUN, SLOT, matches, row_matches
from protected_io import object_file

ROOT = Path.home() / "@@RESIDENT_DOTDIR@@/@@GENERATION@@/supervisor-retry-02/eval-declared/runs"


def match(row, t, history):
    run = row.get("cirunid")
    if row.get("ciworkload") != PROFILE or not isinstance(run, str) or not RUN.fullmatch(run):
        return None
    p = ROOT / run
    try:
        held = object_file(p / "native-held.json", owner=os.getuid())
        old = held["native"]
        scope = held["scope"]
        ours = matches(old, {"globaljobid": row["globaljobid"], "jobstatus": 5,
                             "numjobstarts": 0, "holdreasoncode": 15}) and row_matches(row, scope)
        if not ours or not GLOBAL.fullmatch(row["globaljobid"]) or held["run"] != run:
            return None
        state, starts = row["jobstatus"], row["numjobstarts"]
        active = object_file(p / "release-intent.json", owner=os.getuid()) if state in (1, 2, 4, 6) else {}
        if active:
            ticket = active["ticket"]
            if ticket["job"] != row["globaljobid"] or ticket["scope"] != scope:
                return None
        return {"state": state, "starts": starts, "active": active,
                "bad_host": any(host and host != SLOT for host in (row.get("remotehost"), row.get("lastremotehost"))),
                "late": bool(active) and not history and t >= active["ticket"]["return_by"]}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def record(fields, claim, row, states, history):
    status, starts = claim["state"], claim["starts"]
    if type(status) is not int or not 1 <= status <= len(states):
        fields["wrong_contract"] += 1
        return
    if type(starts) is not int or starts not in (0, 1):
        fields["multiple_starts"] += 1
    if status in (2, 6):
        fields["busy"]["nodeb"] += 1
        if row.get("remotehost", row.get("lastremotehost")) != SLOT:
            fields["wrong_host"] += 1
    if claim["bad_host"]:
        fields["wrong_host"] += 1
    if claim["late"]:
        fields["delayed"] += 1
    if status == 5 and (starts != 0 or row.get("holdreasoncode") != 15):
        fields["unexpected_held"] += 1
    if status == 4 and (starts != 1 or row.get("lastremotehost") != SLOT
                        or row.get("exitbysignal") is not False or row.get("exitcode") != 0):
        fields["failed"] += 1
    if history and status not in (3, 4):
        fields["failed"] += 1
    fields["counts"][states[status - 1]] += 1
    fields["approved_count"] += 1
