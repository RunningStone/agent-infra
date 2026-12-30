"""Mac companion on a launchd interval. It retains order across operator restarts."""
import os
from pathlib import Path
import runpy
import sys

ENTRY = Path(__file__).resolve().parent / "entry.py"
sys.path.insert(0, str(ENTRY.parent))
from eval_entry import ROOT, Coordinator, Unready, Wait, batch_policy
from protected_io import directory, object_file, save
import time


def main():
    os.umask(0o077)
    module = runpy.run_path(str(ENTRY))
    local = module["lock"](ROOT, os.getuid(), "drive.lock")
    try:
        if (ROOT / "STOP").exists():
            return
        # Reconcile any existing native-intent first. The separate pending lane
        # is never allowed to overtake a possibly-started legacy Run.
        intents = sorted((ROOT / "runs").glob("*/submit-intent.json"))
        for intent in intents:
            run = intent.parent.name
            if (intent.parent / "finished.json").exists():
                continue
            lane = Coordinator(module["Resident"](), module["PROGRAM"], module, run)
            state = lane.drive()
            print(lane.run, state.get("state"), flush=True)
            if state.get("state") != "verified":
                return
        try:
            batch = batch_policy()
        except FileNotFoundError:
            return
        for row in batch["orders"]:
            run = row["run"]
            done = ROOT / "runs" / run / "finished.json"
            if done.exists():
                check = object_file(done, owner=os.getuid())
                if check["state"] != "verified":
                    return
                continue
            # The Home-written named request/approval remains mandatory for each Run.
            try:
                lane = Coordinator(module["Resident"](), module["PROGRAM"], module, run)
                output = lane.submit()
                print(run, output.get("state"), flush=True)
                return
            except FileNotFoundError:
                reason = "missing named per-Run request or approval"
            except Unready as why:
                reason = str(why)
            deferred = directory(ROOT / "deferred", os.getuid()) / (run + ".json")
            save(deferred, {"run": run, "key": row["key"], "state": "not-started-unready",
                            "batch_approval": batch["approval"], "at": int(time.time()), "reason": reason}, replace=True)
    except (FileNotFoundError, Wait):
        return
    finally:
        os.close(local)


if __name__ == "__main__":
    main()
