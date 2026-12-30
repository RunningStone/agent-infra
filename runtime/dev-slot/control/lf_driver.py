"""One persistent @@REMOTE_NODE@@ driver. No submit or lifecycle CLI."""
import os
from pathlib import Path
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))

from lf_home_files import CODE, ROOT, Reporter, exclusive, operator, state
from lf_protocol import GEN, need

ERRORS = (OSError, RuntimeError, KeyError, ValueError, TypeError, subprocess.SubprocessError)


def failure(report, category):
    try:
        report(category, "failed")
    except ERRORS:
        # Failure to write event custody is not a reason to stop monitoring existing work.
        print("LF local event store unavailable", file=sys.stderr, flush=True)


def admissible(runtime):
    if any(os.path.lexists(ROOT/name) for name in ("STOP", "FREEZE", "revoked.json")):
        return False
    return runtime["verify_order"](runtime) is True


def serve(runtime, step, wait=time.sleep, mono=time.monotonic):
    need(runtime["generation"] == GEN and runtime["site"] == "nodeb" and
         runtime["site_set"] == {"nodeb"}, "wrong driver")
    recovered = False
    while True:
        start = mono()
        # First pass (and the pass after an error) services the original journal only.
        # The combined can_issue, window and final gate still re-read admission.
        admit = False
        if recovered:
            try:
                admit = admissible(runtime)
            except ERRORS:
                failure(runtime["alert"], "order")
        try:
            with exclusive("admission.lock"):
                step(runtime, admit=admit)
            recovered = True
        except ERRORS:
            recovered = False
            failure(runtime["alert"], "driver")
        wait(max(0.01,1-(mono()-start)))


def main():
    operator()
    need(sys.argv == [str(CODE/"lf_driver.py")], "driver launcher")
    with exclusive("driver.lock"):
        reporter = Reporter(state("notices"), state("health"))
        reporter.publish(dict(generation=GEN, at=int(time.time()), occupied=True, ready=False))
        try:
            import lf_home
            from lf_runtime import drive_once
            runtime = lf_home.bootstrap()
            serve(runtime, drive_once)
        except Exception:
            failure(reporter.alert, "driver")
            return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(1)
