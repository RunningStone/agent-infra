#!/usr/bin/python3 -IBS
"""The Mac's half of a receipt by hand: what the native queue and its history say about a short ticket. NODEB's half is given_back.py.

    give_back.py history < LIST > ENDS      LIST is what `given_back.py list` printed. Reads the submit container, takes no lock
    give_back.py RUN                        could this one get its receipt? Writes nothing
    give_back.py RUN --go msg_x             writes it on NODEB, under the queue lock here and both locks there

A ticket that the history does not know is listed with an empty history. It is not taken for ended.
From the repository the last two send given_back.py along, so they work before this version is installed; the installed copy calls the installed one.
The last two end as given_back.py does: 0 all is well, 10 it cannot get one, anything else is a failure."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

CODE = Path.home() / "@@RESIDENT_DOTDIR@@/@@GENERATION@@/supervisor-retry-02/eval-declared/code"
FAR = "@@RESIDENT_DOTDIR@@/@@GENERATION@@/eval-long/code/given_back.py"        # from the home directory there
NEAR = Path(__file__).resolve().parents[1]/"@@REMOTE_SOURCE@@/eval-long/code/given_back.py"      # only in the repository
FIELDS = ("GlobalJobId", "CIRunId", "@@NAMESPACE_UPPER@@ContractSHA256", "JobStatus", "NumJobStarts", "RemoteHost", "LastRemoteHost", "CompletionDate")
RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}")


def ask(resident, tool, runs, *more):
    """The rows of these Runs. The tool runs as the job's own user."""
    only = "stringListMember(CIRunId, " + json.dumps(",".join(runs)) + ")"
    raw = resident.command(["container", "exec", "--user", "1000:1000", "--env", "CONDOR_CONFIG=/etc/condor/condor_config", resident.p["submit_id"],
                            "/usr/bin/" + tool, *more, "-constraint", only, "-json", "-attributes", ",".join(FIELDS)])
    return [{key.lower(): value for key, value in row.items()} for row in (json.loads(raw) if raw.strip() else [])]


def history(resident, runs):
    if not runs or len(set(runs)) != len(runs) or not all(type(run) is str and RUN.fullmatch(run) for run in runs):
        raise ValueError("no list of Runs")
    ends = {run: {"queue": [], "history": []} for run in runs}
    for first in range(0, len(runs), 40):
        some = runs[first:first + 40]
        for name, tool, more in (("queue", "condor_q", ("-allusers", "-nobatch")), ("history", "condor_history", ())):
            for row in ask(resident, tool, some, *more):
                ends[row["cirunid"]][name].append(row)
    return {"schema": "@@NAMESPACE@@.native-ends/1", "at": int(time.time()), "runs": ends}


def one(lane, live, run, go):
    """One ticket. The queue lock keeps the native job as it was read until NODEB has answered."""
    lock = live["lock"](lane.sealed.OLD_LOCK, os.getuid()) if go else None
    try:
        ends = base64.b64encode(json.dumps(history(live["Resident"](), [run])).encode()).decode()
        words = [*(["write", run, ends, "--go", go] if go else ["try", ends]), "--by-name"]
        options = [item for item in lane.sealed.SSH[:-1] if not item.startswith("-oControlPath=")]
        program, there = (NEAR.read_bytes(), "-") if NEAR.exists() else (b"", FAR)
        return subprocess.run([*options, lane.sealed.SSH[-1], "/usr/bin/python3", "-IBS", there, *words], input=program, timeout=90).returncode
    finally:
        if lock is not None:
            os.close(lock)


def main(args):
    sys.path.insert(0, str(CODE))                   # the installed lane, of this version or of the one before
    import lane
    live = lane.resident()
    if args == ["history"]:
        print(json.dumps(history(live["Resident"](), [row["run"] for row in json.load(sys.stdin)])))
        return 0
    if len(args) in (1, 3) and RUN.fullmatch(args[0]) and (args[1:2] == ["--go"] and re.fullmatch(r"msg_[0-9a-f]{12}", args[2]) if len(args) == 3 else True):
        return one(lane, live, args[0], args[2] if len(args) == 3 else None)
    print(__doc__, file=sys.stderr)
    return 20


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except BlockingIOError:
        print("队列锁正被别的操作拿着，什么都没做，过一会儿再跑", file=sys.stderr)
        sys.exit(20)
    except Exception as problem:
        print("程序出错：" + type(problem).__name__ + ": " + str(problem)[:300], file=sys.stderr)
        sys.exit(20)
