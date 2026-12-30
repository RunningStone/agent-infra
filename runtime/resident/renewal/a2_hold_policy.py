"""Render and verify the one-window A2 exception to the existing 120-second hold."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from coexist import DISK_KIB, GEN, LONG, OWNER, SHA, UNIT_SECONDS, USER, WORKLOAD, need, opening


KEY = "SYSTEM_PERIODIC_HOLD"
BASE = "(JobStatus == 2) && (time() - JobCurrentStartDate > 120)"
NAMED_RUN = "@@LONG_NAMED_RUN@@"
WINDOWS = (1798503900, 1798506300, 1798508400)


def compact(value):
    return "".join(value.split())


def expression(run, approved_sha256, opens):
    need(run == NAMED_RUN and SHA.fullmatch(approved_sha256)
         and type(opens) is int and opens in WINDOWS and opening(run, opens),
         "exact named A2 approval and one selected opening required")
    fields = {
        "CIWorkload": WORKLOAD, "CIRunId": run, "@@NAMESPACE_UPPER@@Generation": GEN,
        "@@NAMESPACE_UPPER@@ContractSha256": approved_sha256, "JobPrio": 1, "ProcId": 0,
        "Owner": OWNER, "User": USER, "JobUniverse": 5, "Cmd": "/usr/bin/false",
        "RequestCpus": 4, "RequestGpus": 0, "RequestMemory": 16384, "RequestDisk": DISK_KIB,
        "AllowedExecuteDuration": UNIT_SECONDS, "NumJobStarts": 1, "RemoteHost": LONG,
    }
    conditions = [f"({key} =?= {json.dumps(value)})" for key, value in fields.items()]
    conditions += [
        "(JobCurrentStartDate =!= UNDEFINED)",
        f"(JobCurrentStartDate >= {opens})",
        f"(JobCurrentStartDate < {opens + 900})",
        f"(time() >= {opens})",
        f"(time() < {opens + UNIT_SECONDS})",
    ]
    return f"({BASE}) && !(" + " && ".join(conditions) + ")"


def verify_loaded(raw, run, approved_sha256, opens):
    values = raw.decode("ascii").strip().splitlines()
    need(len(values) == 1 and compact(values[0]) == compact(expression(run, approved_sha256, opens)),
         "exact window SYSTEM_PERIODIC_HOLD missing from the native Schedd")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline_readback", type=Path, help="the actual post-09 Schedd value")
    parser.add_argument("approved", type=Path, help="exact byte image to be placed only after native verification")
    parser.add_argument("--verify", type=Path, help="verify a fresh effective native readback instead of rendering")
    args = parser.parse_args()
    need(compact(args.baseline_readback.read_text("ascii")) == compact(BASE),
         "post-09 live baseline differs from the reviewed 120-second rule")
    raw = args.approved.read_bytes()
    approval = json.loads(raw)
    need(approval["generation"] == GEN and approval["priority"] == 1, "original A2 allocation")
    bounds = (approval["run"], sha256(raw).hexdigest(), approval["opens"])
    if args.verify:
        verify_loaded(args.verify.read_bytes(), *bounds)
    else:
        print(KEY + " = " + expression(*bounds))


if __name__ == "__main__":
    main()
