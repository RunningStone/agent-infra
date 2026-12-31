"""Evidence for declared-command outputs and the existing Mac-to-remote SSH channel."""
import datetime as dt
import math
import os
import re
import select
import sys
import time

from .contracts import read_json


# The resident renderer substitutes these values in both copies. Direct imports
# use the synthetic site, including its separate storage and scheduler names.
def setting(value, example):
    return example if value.startswith("@") else value


REMOTE = setting("@@STORAGE_NODE@@", "node-b")
JOB_NODE = setting("@@STORAGE_JOB_NODE@@", "NODEB")
LABEL = setting("@@NAMESPACE@@", "agentinfra") + ".eval="
SHORT = JOB_NODE.lower() + "-eval"
APPROVAL_KEY = "generic_cleanup_approval"
APPROVAL = {
    "item": int(setting("@@JOB_CLEANUP_ITEM@@", "1002")),
    "date": setting("@@JOB_CLEANUP_DATE@@", "2026-12-30"), "workflow": "declared-command",
    "lanes": ["short", "long"], "scope": "declared-outputs",
    "policies": ["disposable", "after_days"],
}
REQUEST = "job_evidence"
PERMIT_SECONDS = 15
MAC_SECONDS = 10
ATTEMPT = re.compile(r"[0-9a-f]{32}")
RECORDS = {"record", "terminal.json", "usage.json", "process.json", "assessment.json",
           "job.log", "spec.json", "receipt.json", "returned.json", "retention.json"}


def approved(config):
    return config["node"] == REMOTE and config.get(APPROVAL_KEY) == APPROVAL


def lease_clock():
    # On the remote host a suspension counts against the Mac's time-limited grant.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def wait_ready(fd, event, deadline):
    # A long-lived process can have pipe descriptors above select()'s limit.
    poller = select.poll()
    poller.register(fd, event)
    seconds = deadline - time.monotonic()
    return seconds > 0 and bool(poller.poll(math.ceil(seconds * 1000)))


def write_frame(stream, payload, deadline):
    fd = stream.fileno()
    blocking = os.get_blocking(fd)
    os.set_blocking(fd, False)
    try:
        view = memoryview(payload)
        while view:
            if not wait_ready(fd, select.POLLOUT, deadline):
                raise TimeoutError("storage SSH write timed out")
            try:
                view = view[os.write(fd, view):]
            except BlockingIOError:
                continue
    finally:
        os.set_blocking(fd, blocking)


class Frames:
    """Bounded JSON lines on SSH pipes, with a limit on both bytes and waiting."""

    def __init__(self, stream):
        self.fd = stream.fileno()
        self.pending = bytearray()

    def read(self, deadline, limit):
        start = 0
        while True:
            end = self.pending.find(b"\n", start)
            if end >= 0:
                raw = bytes(self.pending[:end])
                del self.pending[:end + 1]
                return read_json(raw.decode("utf-8"))
            start = len(self.pending)
            if not wait_ready(self.fd, select.POLLIN, deadline):
                raise TimeoutError("storage SSH reply timed out")
            if start >= limit:
                raise ValueError("storage SSH reply too large")
            chunk = os.read(self.fd, min(65536, limit - start))
            if not chunk:
                raise EOFError("storage SSH reply ended")
            self.pending.extend(chunk)


class RemoteJobs:
    """Read the installed submission and lane records. This adapter has no write operations."""

    def __init__(self, resident):
        self.resident = resident
        paths = [str(resident / name / "code") for name in ("jobs", "eval-long", SHORT)]
        sys.path[:0] = [path for path in paths if path not in sys.path]
        import given_back
        import receive
        import site_adapter
        import trial_budget
        from long_resources import WORK
        self.back, self.receive, self.docker, self.budget = given_back, receive, site_adapter.docker, trial_budget
        self.lanes = {"short": resident / SHORT, "long": resident / "eval-long"}
        self.scopes = {"short": (self.lanes["short"] / "runs",),
                       "long": (self.lanes["long"] / "runs", WORK)}
        if receive.ROOT != resident or not WORK.is_absolute():
            raise ValueError("远端通用作业程序与目录不符")

    def root(self, run, lane):
        expected = (self.lanes[lane] / "runs" / run / "stage/out/job" if lane == "short"
                    else self.scopes[lane][-1] / run / "case/out")
        root = self.receive.results(run, lane)
        self.receive.need(root == expected, "作业产物根与通用作业批准范围不符")
        return str(root)

    def registration(self, run, lane):
        R, base = self.receive, self.lanes[lane]
        folder = self.resident / "jobs/runs" / run
        if not os.path.lexists(folder / "spec.json"):
            raise ValueError("没有统一入口提交件，保留旧票或探针")
        R.directory(folder, R.UID)
        try:
            _, raw, spec = R.job(run)
        except ValueError as exc:
            raise ValueError("通用提交件无效或没有保留标注") from exc
        sha = R.S.digest(raw)
        R.need(spec["run"] == run and spec["node"] in (JOB_NODE, "any")
               and R.read(folder / "lane", 16, R.UID) == lane.encode() + b"\n", "通用提交件或通路不符")
        _, order = self.back.paper(base / "authority/approvals" / run / "request.json", "签发文件")
        R.need((order["workflow"], order["run"], order["key"], order["parameters"]["spec_sha256"])
               == (APPROVAL["workflow"], run, spec["key"], sha), "签发文件与 declared-command 提交件不符")
        control = base / "runs" / run
        R.directory(control, R.UID)
        end_path = control / "terminal.json"
        end_raw, end = self.back.paper(end_path, "终态")
        terminal_sha = R.S.digest(end_raw)
        why = self.back.missing(base, run)
        R.need(why is None, "远端终态或占用归还未核：" + (why or ""))
        returned_raw, returned = self.back.paper(control / "returned.json", "归还回执")
        R.need(returned["terminal"] == terminal_sha and returned["native"]["numjobstarts"] == 1,
               "没有同一张已起跑作业的终态归还回执")
        end_time = end["finished_at"] if lane == "short" else end_path.stat().st_mtime
        utc = dt.datetime.fromtimestamp(end_time, dt.timezone.utc).isoformat()
        files = self.listed(run, lane, control, end, sha, terminal_sha)
        return dict(spec=spec, terminal_utc=utc, files=files, job=end["job"], spec_sha256=sha,
                    terminal_sha256=terminal_sha, returned_sha256=R.S.digest(returned_raw))

    def listed(self, run, lane, control, end, sha, terminal_sha):
        R = self.receive
        if end["outcome"] != "ok":
            return []
        if lane == "short":
            raw, record = self.back.paper(control / "stage/out/record/outputs.json", "产物清单")
            R.need([R.S.digest(raw)] == [item["sha256"] for item in end["result"]]
                   and (record["schema"], record["run"], record["spec_sha256"])
                   == ("agent-infra.outputs/1", run, sha), "远端产物清单摘要与终态不符")
            return record["files"]
        if not os.path.lexists(control / "assessment.json"):
            return []
        _, record = self.back.paper(control / "assessment.json", "产物核对")
        R.need(all(record[k] == end[k] for k in ("generation", "run", "job", "contract"))
               and record["returned"] == terminal_sha and record["assessment"]["run"] == run,
               "远端长票产物核对与终态不符")
        return record["assessment"]["files"] if record["assessment"]["accepted"] is True else []

    def idle(self, run, lane):
        R, base = self.receive, self.lanes[lane]
        with R.site_pool().transaction():
            booked = self.budget.state(self.resident)
            R.need(not booked["unread"] and not any(row["run"] == run for row in booked["used"]),
                   "远端占用账未核或仍有本作业占用")
            R.need(not self.docker(None, "ps", "--all", "--quiet", "--filter", "label=" + LABEL + run).strip()
                   and not self.back.alive({run: self.back.names(base, run)}), "远端仍有本作业的容器或进程")
