"""调度替身。作业轮转由模拟时钟推进，接口和实跑使用同一套场景。"""
from contextlib import nullcontext
from dataclasses import dataclass
from threading import Lock


@dataclass(frozen=True)
class Receipt:
    node: str
    output: str
    starts: int
    exit_code: int


@dataclass
class Job:
    number: str
    node: str
    payload: str
    duration: int
    exit_code: int
    priority: int
    state: str = "idle"
    until: int = 0
    starts: int = 0


class OfflineJobs:
    def __init__(self):
        self.now = 0
        self.jobs = []
        self.order = []
        self.submit_lock = Lock()

    def exclusive(self, node, lane="short"):
        return nullcontext()

    def submit(self, node, payload, duration=1, exit_code=0, priority=0, lane="short"):
        with self.submit_lock:
            job = Job(f"{len(self.jobs) + 1}.0", node, payload, duration, exit_code, priority)
            self.jobs.append(job)
            self.dispatch()
            return job

    def cleanup(self):
        for job in self.jobs:
            if job.state in ("idle", "running"):
                job.state = "cancelled"

    def dispatch(self):
        busy = {job.node for job in self.jobs if job.state == "running"}
        for job in sorted(self.jobs, key=lambda item: -item.priority):
            if job.state == "idle" and job.node not in busy:
                job.state = "running"
                job.until = self.now + job.duration
                job.starts += 1
                self.order.append(job.number)
                busy.add(job.node)

    def advance(self):
        self.now = min(job.until for job in self.jobs if job.state == "running")
        for job in self.jobs:
            if job.state == "running" and job.until <= self.now:
                job.state = "done"
        self.dispatch()

    def state(self, job):
        return job.state

    def wait(self, job, state):
        while job.state != state:
            if job.state in ("done", "cancelled") or not any(item.state == "running" for item in self.jobs):
                raise RuntimeError(f"作业 {job.number} 无法到达 {state}")
            self.advance()

    def cancel(self, job):
        if job.state != "idle":
            raise RuntimeError("撤销时作业已经启动")
        job.state = "cancelled"

    def result(self, job):
        self.wait(job, "done")
        return Receipt(job.node, job.payload.upper(), job.starts, job.exit_code)

    def start_order(self):
        return list(self.order)
