"""One known, removed A2. The seal is made once during a locked, cold cut.
Runtime validation has no RPC or login. Invalid evidence latches a local stop. Reuse joint.approved()
unchanged. This file never treats removal as successful collection.
"""
from dataclasses import asdict
from hashlib import sha256
import os
import re
import time

from coexist import GEN, LONG, CLOSED_LONG, matches, need
from joint import ADMIN, STATE, approved, decode, directory, encoded, pinned, ticket

RUN = "@@LONG_NAMED_RUN@@"
JOB = "@@RETIRED_JOB_ID@@"
CONTRACT = "@@RETIRE_CONTRACT@@"
TERMINAL = "@@RETIRE_TERMINAL_SHA@@"
EVIDENCE = "@@RETIRE_EVIDENCE_SHA@@"
HISTORY = dict(globaljobid=JOB, jobstatus=3, numjobstarts=1, exitcode=65, exitbysignal=False)
REF = re.compile(r"msg_[0-9a-f]{12}")
NAME = "a2-retirement-v1.json"


def digest(data):
    return sha256(data).hexdigest()


def frozen():
    approval, scope = approved(RUN)
    need(scope["contract_sha256"] == CONTRACT and approval["opens"] == 1798503900,
         "not the approved 11.0 contract")
    run = directory(STATE / RUN)
    short = directory(ADMIN / "eval-declared")
    files = dict(approval=STATE/"approved.json", window=STATE/"run-window.json",
                 held=run/"native-held.json", terminal=run/"site-terminal.json",
                 stop=STATE/"STOP", closed=run/"start-gate-closed.json",
                 closeout=ADMIN/("a2-closeout-"+CONTRACT+".json"),
                 finish=short/("post-a2-"+CONTRACT+".json"))
    need(not any(os.path.lexists(run/name) for name in ("settled.json", "collected.json")),
         "conflicting A2 terminal")
    raw = {key: pinned(path, 1048576) for key, path in files.items()}
    need(digest(raw["approval"]) == CONTRACT and digest(raw["terminal"]) == TERMINAL,
         "A2 source bytes changed")
    need(encoded(decode(raw["held"])["ticket"]) == encoded(asdict(ticket(approval, scope, JOB))),
         "other A2 Held identity")
    need(matches(decode(raw["closed"]), {"closed": True, "global_job_id": JOB}),
         "no same-job matcher closure")
    stamp = decode(raw["closeout"])["at"]
    need(type(stamp) is int and 1798517122 <= stamp <= time.time(), "closeout timestamp")
    native = {k: v for k, v in HISTORY.items() if k != "globaljobid"}
    exact = dict(schema="@@NAMESPACE@@.a2-closeout/1", run=RUN, job=JOB, contract=CONTRACT, slot=LONG,
                 native=native, site_status="preserved-partial", terminal_sha256=TERMINAL,
                 evidence_sha256=EVIDENCE, removal_go="@@MSG_RETIRE_GO@@", decision="no-retry",
                 decision_ref="@@MSG_RETIRE_DECISION@@", at=stamp)
    need(encoded(decode(raw["closeout"])) == encoded(exact), "original closeout required")
    post = decode(raw["finish"])
    need(matches(post, dict(schema="@@NAMESPACE_UPPER@@-EvalShort-maintenance", action="finish",
                            run=RUN, job=JOB, contract=CONTRACT, window="0025",
                            status="closed-no-retry", closeout=digest(raw["closeout"])))
         and "collected" not in post and REF.fullmatch(post["go"])
         and type(post["utc"]) is int and stamp <= post["utc"] <= time.time(),
         "post-a2 does not cover this decision")
    return {key: digest(data) for key, data in raw.items()}


def snapshot(sup, go, site, finish):
    """Call only under the maintenance / native queue locks, before installing.
    site is the protected NODEB inspector. finish is the original verified r4 module.
    Returns bytes for the release packer, never writes to the running installation.
    """
    need(REF.fullmatch(go) and not sup.admission_open() and not sup.queue(), "cold cut only")
    before = frozen()
    need(finish.confirmed(), "unverified r4 finish")
    rows = sup.rows("condor_history", ["-constraint", 'GlobalJobId =?= "'+JOB+'"', "-limit", "2"],
                    "GlobalJobId JobStatus NumJobStarts ExitCode ExitBySignal")
    need(len(rows) == 1 and matches(rows[0], HISTORY), "original 11.0 history")
    observed = site()
    need(matches(observed, {"job": JOB, "run": RUN, "writer_gone": True, "transfer_pending": False,
                             "gate_file": digest(CLOSED_LONG.encode()), "loaded_closed": True})
         and type(observed["at"]) is int and 0 <= time.time()-observed["at"] < 30,
         "NODEB writer, transfer or loaded gate not settled")
    station = sup.rows("condor_status", ["-constraint", 'Name =?= "'+LONG+'"'],
                       "Name State Activity AuthenticatedIdentity @@NAMESPACE_UPPER@@LongAdmission LastHeardFrom")
    need(len(station) == 1 and matches(station[0], {"name": LONG, "state": "Unclaimed", "activity": "Idle", "authenticatedidentity": "@@REMOTE_EP_IDENTITY@@@compute.internal", "@@NAMESPACE@@longadmission": False})
         and 0 <= time.time()-station[0]["lastheardfrom"] < 60, "slot2 not idle and closed")
    need(not sup.admission_open() and not sup.queue() and frozen() == before, "race sealing retirement")
    return encoded(dict(schema="@@NAMESPACE@@.a2-retired/1", generation=GEN, go=go, at=int(time.time()),
                        history=HISTORY, files=before, observed=observed, slot=station[0]))


def alert(problem):
    """Never replace the original A2 STOP. Publish the first diagnosis even if that STOP already exists."""
    import sys
    from protected_io import save
    row=dict(job=JOB, phase="a2-retirement-unproved", reason=type(problem).__name__,
             detail=str(problem)[:240], at=int(time.time()))
    first=ADMIN/"a2-retirement-alert.json"
    targets=[STATE/"STOP"]
    if (ADMIN/"eval-long").is_dir():
        targets.append(ADMIN/"eval-long/STOP")
    for path in [*targets,first]:
        if os.path.lexists(path):
            continue
        try:
            directory(path.parent)
            save(path,row)
            if path==first:
                print("A2 retirement unproved:",row["reason"],row["detail"],file=sys.stderr,flush=True)
        except FileExistsError:
            pass
        except (OSError, ValueError) as error:
            print("A2 retirement unproved, cannot record",path.name,type(error).__name__,
                  row["reason"],row["detail"],file=sys.stderr,flush=True)


def retired():
    """Use only in the new release. Installation pins the cold receipt in this code.
    Missing or corrupt proof is an error, never an instruction to log back into A2.
    """
    try:
        from retire_pin import PIN
        raw = pinned(ADMIN/NAME, 32768)
        need(digest(raw) == PIN, "retirement receipt differs")
        record = decode(raw)
        need(record["schema"] == "@@NAMESPACE@@.a2-retired/1" and record["generation"] == GEN
             and REF.fullmatch(record["go"]) and matches(record["history"], HISTORY)
             and record["files"] == frozen(), "invalid A2 retirement")
        return True
    except Exception as exc:
        alert(exc)
        raise ValueError("A2 retirement unproved: "+type(exc).__name__+": "+str(exc)[:240]) from exc
