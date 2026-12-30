#!/usr/bin/python3 -IBS
"""entry.py check|submit|status|cancel|fetch|drive|recover-gate|reconcile eval-nodeb-declared-v1 RUN
entry.py continue-held|resubmit eval-nodeb-declared-v1 RUN --go msg_x
entry.py remove-held eval-nodeb-declared-v1 RUN JOB --go msg_x      a job that the schedd held after it had begun; before the next renewal
entry.py seal-products eval-nodeb-declared-v1 RUN JOB              what that Run left on NODEB, listed and hashed where it lies"""
import os
from pathlib import Path
import re
import signal
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lane

READS = ("status", "check", "seal-products")


def ordered(words, count):
    return len(words) == count + 2 and words[-2] == "--go" and re.fullmatch("msg_[a-f0-9]{12}", words[-1]) is not None


def main(args):
    os.umask(0o077)
    for number in (signal.SIGTERM, signal.SIGHUP):          # end through the finally blocks, which put the submit gate back
        signal.signal(number, lambda *_: sys.exit("ended by a signal"))
    live, verb = lane.resident(), args[0] if args else None
    try:
        until = lane.recover_interrupted(live)              # first, and also behind an @@DEFAULT_TEAM@@ STOP
        if until and verb not in (*READS, "remove-held"):
            raise ValueError("an interrupted submission may still arrive until " + time.strftime("%H:%M:%SZ", time.gmtime(until)))
    except ValueError as problem:
        if verb not in (*READS, "recover-gate", "remove-held"):
            raise
        print("gate not recovered: " + str(problem)[:300], file=sys.stderr, flush=True)
    named = args[1:2] == ["eval-nodeb-declared-v1"]
    if named and (len(args) == 3 and verb in ("recover-gate", "reconcile") or verb in ("continue-held", "resubmit") and ordered(args, 3)
                  or verb == "remove-held" and ordered(args, 4) or verb == "seal-products" and len(args) == 4):
        run = lane.Coordinator(live["Resident"](), live["PROGRAM"], live, args[2])
        value = {"recover-gate": run.recover_gate, "reconcile": lambda: run.reconcile(asked=True),
                 "continue-held": lambda: run.continue_held(args[-1]), "resubmit": lambda: run.resubmit(args[-1]),
                 "remove-held": lambda: run.remove_held(args[3], args[-1]), "seal-products": lambda: run.seal_products(args[3])}[verb]()
    else:
        value = lane.sealed.handle(args, live["Resident"](), live["PROGRAM"], live)
    sys.stdout.buffer.write(live["encode"](value))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except BlockingIOError:
        sys.exit("waiting: another resident change holds the original lock")
    except lane.HeldAfterStart as alarm:
        print(alarm, file=sys.stderr, flush=True)
        sys.exit(3)
    except lane.FAILURES as problem:
        sys.exit("declined: " + (str(problem) or type(problem).__name__)[:300])
