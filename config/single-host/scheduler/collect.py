"""提交端的健康检查，顺便把调度指标写成文件给监控读。

指标名、单位和含义见 integration/contracts/metrics.py。读不到就不写那一项，不用 0 代替。
"""
import json
import os
import subprocess
import time
from pathlib import Path

JOB_STATES = ("idle", "running", "removing", "completed", "held", "transferring", "suspended")


def query(*args):
    """HTCondor 没有结果时什么都不输出，和没读到分不开。所以空输出一律当没读到。"""
    rows = json.loads(subprocess.check_output(args, timeout=3, stderr=subprocess.DEVNULL))
    if not isinstance(rows, list) or not rows:
        raise ValueError("unexpected reply")
    return rows


def whole(row, name):
    if type(row[name]) is not int:
        raise ValueError(name)
    return row[name]


def scheduler(now):
    # 合计总会有一行。它说有作业，才去要明细
    jobs = []
    if whole(query("condor_q", "-allusers", "-json", "-totals")[0], "Jobs"):
        jobs = query("condor_q", "-allusers", "-json", "-attributes", "JobStatus,EnteredCurrentStatus")
    states = [whole(job, "JobStatus") for job in jobs]
    if not all(1 <= state <= len(JOB_STATES) for state in states):
        raise ValueError("JobStatus")
    # 连调度中心自己也列出来，就不会是空的；没有执行槽时才能放心写 0
    slots = [row for row in query("condor_status", "-any", "-json", "-attributes", "MyType,State,Cpus")
             if row["MyType"] == "Machine"]
    found = {"jobs_" + name: states.count(code) for code, name in enumerate(JOB_STATES, 1)}
    found["oldest_idle_seconds"] = max([0] + [now - whole(job, "EnteredCurrentStatus") for job in jobs
                                              if job["JobStatus"] == 1])
    found["available_cpus"] = sum(whole(slot, "Cpus") for slot in slots if slot["State"] == "Unclaimed")
    found["slots"] = len(slots)
    return found


def storage():
    disk = os.statvfs("/var/lib/condor")
    found = {"guest_free_bytes": disk.f_frsize * disk.f_bavail, "guest_total_bytes": disk.f_frsize * disk.f_blocks}
    for name, path in (("spool", "/var/lib/condor/spool"), ("logs", "/var/log/condor")):
        used = subprocess.check_output(["du", "-sk", "-x", path], timeout=2, stderr=subprocess.DEVNULL)
        found[name + "_bytes"] = int(used.split()[0]) * 1024
    return found


def main():
    now = int(time.time())
    metrics = {"sample_seconds": now}
    for flag, probe in (("queue_ok", lambda: scheduler(now)), ("storage_probe_ok", storage)):
        try:
            metrics.update(probe())
            metrics[flag] = 1
        except (OSError, ValueError, LookupError, TypeError, subprocess.SubprocessError):
            metrics[flag] = 0
    fresh = Path("/metrics/pool.prom.%d" % os.getpid())
    fresh.write_text("".join("ci_%s %s\n" % item for item in sorted(metrics.items())))
    fresh.chmod(0o644)
    os.replace(str(fresh), "/metrics/pool.prom")
    return 0 if metrics["queue_ok"] and metrics["storage_probe_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
