"""Resident pool health with per-site freshness and no job identifiers in metrics."""
import json
import os
from pathlib import Path
import subprocess
import time

SITES = {
    "node-a": ("stock-node-a", "ep-node-a@compute.internal", "stock-count-v1"),
    "node-b": ("remote-node-b", "ep-node-b@compute.internal", "batch-digests-v1"),
}


def query(*args):
    raw = subprocess.check_output(args, timeout=3, stderr=subprocess.DEVNULL)
    if len(raw) > 1024 * 1024:
        raise ValueError("health projection too large")
    value = json.loads(raw or b"[]")
    if type(value) is not list:
        raise ValueError("health projection schema")
    return [{k.lower(): v for k, v in row.items()} for row in value]


def samples(now):
    metrics = {"sample_seconds": now}
    queue_options = "JobStatus,EnteredCurrentStatus"
    slot_options = "Name,Machine,AuthenticatedIdentity,LastHeardFrom,CIWorkload,State,Activity,Cpus,Memory"
    sites = {}
    try:
        jobs = query("condor_q", "-allusers", "-json", "-attributes", queue_options)
        slots = query("condor_status", "-json", "-attributes", slot_options)
        metrics["queue_ok"] = 1
        for state, key in enumerate(("idle", "running", "removing", "completed", "held", "transferring", "suspended"), 1):
            metrics["jobs_" + key] = sum(row.get("jobstatus") == state for row in jobs)
        metrics["oldest_idle_seconds"] = max([0] + [now - row["enteredcurrentstatus"] for row in jobs
                                                    if row.get("jobstatus") == 1 and type(row.get("enteredcurrentstatus")) is int])
        metrics["available_cpus"] = sum(int(row.get("cpus", 0)) for row in slots if row.get("state") == "Unclaimed")
        metrics["slots"] = len(slots)
        for side, (machine, identity, workload) in SITES.items():
            hits = [row for row in slots if (row.get("machine"), row.get("authenticatedidentity"), row.get("ciworkload"))
                    == (machine, identity, workload) and row.get("name") == "slot1@" + machine]
            heard = hits[0].get("lastheardfrom") if len(hits) == 1 else None
            if type(heard) is not int or heard > now + 5 or heard < 0:
                heard = 0
            sites[side] = (len(hits) == 1 and heard > 0 and -5 <= now - heard <= 60, heard)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        metrics["queue_ok"] = 0
    try:
        fs = os.statvfs("/var/lib/condor")
        metrics["guest_free_bytes"] = fs.f_frsize * fs.f_bavail
        metrics["guest_total_bytes"] = fs.f_frsize * fs.f_blocks
        for name, path in (("spool", "/var/lib/condor/spool"), ("logs", "/var/log/condor")):
            raw = subprocess.check_output(["du", "-sk", "-x", path], timeout=1, stderr=subprocess.DEVNULL)
            metrics[name + "_bytes"] = int(raw.split()[0]) * 1024
        metrics["storage_probe_ok"] = 1
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        metrics["storage_probe_ok"] = 0
    return metrics, sites


def main():
    metrics, sites = samples(int(time.time()))
    lines = [f"ci_{key} {value}\n" for key, value in sorted(metrics.items())]
    for side in SITES:
        up, total = sites.get(side, (False, 0))
        labels = '{site="' + side + '"}'
        lines.append(f"ci_production_slot_fresh{labels} {int(up)}\n")
        lines.append(f"ci_production_slot_last_heard_seconds{labels} {total}\n")
    dst = Path("/metrics/pool.prom")
    tmp = dst.with_name(f".pool.{os.getpid()}.new")
    try:
        with tmp.open("x") as stream:
            stream.writelines(lines)
        tmp.chmod(0o644)
        os.replace(tmp, dst)
    finally:
        if tmp.exists():
            tmp.unlink()
    return 0 if metrics.get("queue_ok") and metrics.get("storage_probe_ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
