"""在登记的验收池里执行合成作业，添一个临时执行端。"""
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import threading
import time

from integration.engine import Engine, one_each
from integration.render import load_settings

from . import isolated
from .smoke_jobs import Receipt

RUN_ATTR = "ReleaseSmokeRun"
CASE_ATTR = "ReleaseSmokeCase"
OWNER_LABEL = "org.agent-infra.release-smoke"
SUBMIT_HOME = "/home/submituser"
JOB_NUMBER = re.compile(r"[0-9]+\.[0-9]+")
STATES = {1: "idle", 2: "running", 3: "cancelled", 4: "done", 5: "held", 6: "transferring", 7: "suspended"}
ADMISSION = "AgentInfraSmokeAdmission"
THREE_SLOTS = {
    "NUM_CPUS": "3", "NUM_SLOTS": "3",
    "NUM_SLOTS_TYPE_1": "1", "NUM_SLOTS_TYPE_2": "1", "NUM_SLOTS_TYPE_3": "1",
    "SLOT_TYPE_1": "cpus=1, memory=128, disk=45%, swap=0%",
    "SLOT_TYPE_2": "cpus=1, memory=128, disk=45%, swap=0%",
    "SLOT_TYPE_3": "cpus=1, memory=128, disk=10%, swap=0%",
    "SLOT_TYPE_1_PARTITIONABLE": "FALSE", "SLOT_TYPE_2_PARTITIONABLE": "FALSE",
    "SLOT_TYPE_3_PARTITIONABLE": "FALSE", "ENABLE_STARTD_DAEMON_AD": "FALSE",
    "START": "$(" + ADMISSION + ")", "STARTD_ATTRS": ADMISSION,
    ADMISSION: 'regexp("^slot[12]@", Name)',
}
SLOT_COUNTS = ("NUM_CPUS", "NUM_SLOTS", "NUM_SLOTS_TYPE_1", "NUM_SLOTS_TYPE_2", "NUM_SLOTS_TYPE_3")


def check_paths(box, url, home):
    socket = Path.home() / ".colima" / "infra-accept" / "docker.sock"
    if url != f"unix://{socket}" or home != box / "first" or not (box / "engine.id").is_file():
        raise RuntimeError("实跑只接受登记的 infra-accept 套接字和测试目录中的 first")
    if (box / "logs").is_symlink() or not (box / "logs").is_dir():
        raise RuntimeError("验收日志目录不存在或经过软链")


def vm_stopped():
    listing = subprocess.run(["colima", "list"], check=True, capture_output=True, text=True, timeout=10).stdout
    return any(line.split()[:2] == ["infra-accept", "Stopped"] for line in listing.splitlines())


def collector_slots(url, submit, logs, timeout, run=subprocess.run):
    # The collector requires the pool key. Job commands still run as submituser.
    command = ["docker", "--host", url, "exec", "--user", "0", submit, "condor_status", "-any",
               "-constraint", 'MyType == "Machine"', "-af", "Name", "Machine", "Cpus", ADMISSION]
    env = {key: os.environ[key] for key in ("PATH", "HOME", "DOCKER_CONFIG") if key in os.environ}
    output = run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, env=env)
    if output.returncode:
        (logs / "collector-status.exit").write_text(f"{output.returncode}\n", encoding="ascii")
        (logs / "collector-status.stderr").write_bytes(output.stderr)
        raise RuntimeError(f"condor_status 返回 {output.returncode}，原始标准错误见 collector-status.stderr")
    return output.stdout.decode()


@dataclass(frozen=True)
class NativeJob:
    number: str
    node: str
    folder: str


class Pool:
    def __init__(self, box, url, home, budget, log, host_check):
        self.box, self.url, self.home = box, url, home
        self.budget, self.log, self.host_check = budget, log, host_check
        self.run_id = secrets.token_hex(6)
        self.sidecar = f"release-smoke-node-b-{self.run_id}"
        self.folder = f"release-smoke-{self.run_id}"
        self.constraint = f'{RUN_ATTR} =?= "{self.run_id}"'
        self.locks = {slot: threading.Lock() for slot in (("mac", "short"), ("node-b", "short"), ("node-b", "long"))}
        self.probe_lock = threading.Lock()
        self.next_probe = 0.0
        self.engine, self.submit = None, None
        self.socket = Path(url.removeprefix("unix://"))
        self.socket_identity = None
        self.workspace_attempted = self.sidecar_attempted = False

    def socket_pin(self):
        identity = self.socket.stat()
        if not stat.S_ISSOCK(identity.st_mode):
            raise RuntimeError("登记的测试 Docker 地址不再是 Unix 套接字")
        return identity.st_dev, identity.st_ino

    def same_socket(self):
        if self.socket_identity is not None and self.socket_pin() != self.socket_identity:
            raise RuntimeError("登记的测试 Docker 套接字已换，停止执行")

    def check(self):
        self.budget.remaining()
        with self.probe_lock:
            now = time.monotonic()
            if now >= self.next_probe:
                try:
                    self.host_check()
                except Exception:
                    self.budget.stop.set()
                    raise
                self.next_probe = now + 15

    def engine_call(self, *args, **options):
        self.check()
        self.same_socket()
        return self.engine.run(*args, timeout=min(15, self.budget.remaining()), **options)

    def in_submit(self, *args, data=None, cleanup=False):
        command = ("exec", "-i", "-u", "submituser", "-w", SUBMIT_HOME, self.submit, *args)
        if cleanup:
            self.same_socket()
            return self.engine.run(*command, timeout=self.budget.cleanup_time(10), data=data)
        return self.engine_call(*command, data=data)

    def prepare(self, logs):
        # 先实际经过 iso 的引擎编号、挂载、项目、Compose 和告警隔离校验。
        probe = subprocess.run([str(Path(isolated.__file__)), "snapshot"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=min(25, self.budget.remaining()))
        if probe.returncode:
            raise RuntimeError("iso 隔离核对拒绝：" + probe.stderr.strip())
        self.socket_identity = self.socket_pin()
        values = load_settings(self.home)
        self.engine = Engine(self.url, values["PROJECT"])
        until = time.monotonic() + 45
        while True:
            ids = self.engine_call("ps", "-aq", "--filter", f"label=com.docker.compose.project={self.engine.project}").split()
            inspected = json.loads(self.engine_call("inspect", *ids)) if ids else []
            containers, _ = one_each(inspected, None)
            if all(containers.get(service, {}).get("State", {}).get("Health", {}).get("Status") == "healthy"
                   for service in ("cm", "submit", "execute")):
                break
            if time.monotonic() >= until:
                raise RuntimeError("验收调度中心、提交端和执行端未自行恢复健康")
            self.budget.pause(1)
        self.submit = containers["submit"]["Id"]
        self.log("实跑准备 核对验收队列为空")
        if self.in_submit("condor_q", "-allusers", "-af:j", "JobStatus").strip():
            raise RuntimeError("验收池已有作业，先由值守确认和处理")

        execute = containers["execute"]
        network = f"{self.engine.project}_pool"
        nets = set(execute["NetworkSettings"]["Networks"])
        data, = json.loads(self.engine_call("network", "inspect", network))
        if nets != {network} or not data["Internal"] or data["Labels"].get("com.docker.compose.project") != self.engine.project:
            raise RuntimeError("执行端连接的不是本项目的 Docker 内部调度网络")
        config = self.mount(execute, "/root/config/99-compute.conf", "bind")
        key = self.mount(execute, "/etc/condor/passwords-orig.d", "volume")
        if not isolated.inside(config["Source"], self.box) or key["Name"] != f"{self.engine.project}_pool":
            raise RuntimeError("执行端配置或池密钥不属于验收项目")

        image = execute["Image"]
        self.engine_call("image", "inspect", "--format", "{{.Id}}", image)
        self.sidecar_attempted = True
        self.log("实跑准备 用已缓存的执行镜像创建远端三槽替代容器，网络不出验收调度池")
        # HTCondor applies these after the image's own defaults and mounted config.
        overrides = [option for key, value in THREE_SLOTS.items() for option in ("--env", f"_CONDOR_{key}={value}")]
        self.engine_call("run", "-d", "--pull=never", "--name", self.sidecar, "--hostname", self.sidecar,
                         "--label", f"{OWNER_LABEL}={self.run_id}", "--network", network, "--restart=no",
                         "--cpus", "0.5", "--memory", "512m", "--memory-swap", "512m", "--pids-limit", "160",
                         "--security-opt", "no-new-privileges:true", "--tmpfs", "/tmp:size=32m,mode=1777",
                         "--env", "CONDOR_HOST=cm", "--env", "USE_POOL_PASSWORD=yes", "--env", "NUM_CPUS=3",
                         "--env", "MEMORY=384", "--env", "RESERVED_DISK=16", *overrides,
                         "--mount", f"type=bind,src={config['Source']},dst={config['Destination']},readonly",
                         "--mount", f"type=volume,src={key['Name']},dst={key['Destination']},readonly,volume-nocopy", image)
        expected = {"mac": execute["Config"]["Hostname"], "node-b": self.sidecar}
        until = time.monotonic() + 90
        raw = ""
        while time.monotonic() < until:
            self.check()
            self.same_socket()
            raw = collector_slots(self.url, self.submit, logs, min(15, self.budget.remaining()))
            if self.read_slots(raw, expected):
                break
            self.budget.pause(1)
        else:
            self.log(f"实跑准备 最后一次槽位读数 {raw.splitlines()!r}")
            values = self.engine_call("exec", self.sidecar, "condor_config_val", *SLOT_COUNTS)
            (logs / "execute-slot-counts.txt").write_text(values, encoding="utf-8")
            raise RuntimeError("验收调度池在 90 秒内未看到 Mac 一槽与开发位关闭的远端三槽")
        self.log("实跑准备 已从 Condor 核到 Mac 一槽、远端三槽且开发位关闭")
        self.in_submit("mkdir", "-m", "700", "--", self.folder)
        self.workspace_attempted = True

    def read_slots(self, raw, expected):
        slots = [line.split() for line in raw.splitlines() if line.strip()]
        if len(slots) != 4 or any(len(row) != 4 or row[2] not in ("1", "1.0") for row in slots):
            return False
        local = [(name, machine) for name, machine, _, _ in slots if machine.split(".", 1)[0] == expected["mac"]]
        remote = {name.split("@", 1)[0]: (name, machine, start.lower()) for name, machine, _, start in slots
                  if machine.split(".", 1)[0] == expected["node-b"]}
        if len(local) != 1 or set(remote) != {"slot1", "slot2", "slot3"}:
            return False
        if [remote[f"slot{i}"][2] for i in (1, 2, 3)] != ["true", "true", "false"]:
            return False
        self.machines = {"mac": local[0][1], "node-b": remote["slot1"][1]}
        self.slots = {("mac", "short"): local[0][0], ("node-b", "short"): remote["slot1"][0],
                      ("node-b", "long"): remote["slot2"][0]}
        return True

    @staticmethod
    def mount(container, destination, kind):
        found = [row for row in container["Mounts"] if row["Destination"] == destination]
        if len(found) != 1 or found[0]["Type"] != kind or found[0]["RW"]:
            raise RuntimeError("现有执行端的配置和池密钥必须分别是只读文件与只读卷")
        return found[0]

    def jobs(self, case):
        folder = f"{self.folder}/{case}"
        self.in_submit("mkdir", "--", folder)
        return NativeJobs(self, case, folder)

    def clear_jobs(self, constraint, folder):
        query = ("condor_q", "-allusers", "-constraint", constraint, "-af:j", "JobStatus")
        pending = self.in_submit(*query, cleanup=True)
        if pending.strip():
            self.in_submit("condor_rm", "-constraint", constraint, cleanup=True)
            for _ in range(4):
                pending = self.in_submit(*query, cleanup=True)
                if not pending.strip():
                    break
                time.sleep(0.5)
        if pending.strip():
            raise RuntimeError("撤销后还有本轮作业，保留提交目录")
        self.in_submit("rm", "-rf", "--", folder, cleanup=True)

    def cleanup(self):
        faults = []
        if self.workspace_attempted:
            try:
                self.clear_jobs(self.constraint, self.folder)
                self.log("整轮清场 本轮队列为空，合成提交文件已清理")
            except Exception as error:
                faults.append(str(error))
        if self.sidecar_attempted:
            try:
                self.same_socket()
                selector = ("ps", "-aq", "--filter", f"label={OWNER_LABEL}={self.run_id}")
                found = self.engine.run(*selector, timeout=self.budget.cleanup_time(10)).split()
                if len(found) > 1:
                    raise RuntimeError("同一轮有多个临时容器，拒绝删除")
                if found:
                    self.engine.run("rm", "-f", "-v", found[0], timeout=self.budget.cleanup_time(15))
                    if self.engine.run(*selector, timeout=self.budget.cleanup_time(10)).strip():
                        raise RuntimeError("临时执行容器仍存在")
                self.log("整轮清场 远端三槽替代容器和它的匿名卷已退出")
            except Exception as error:
                faults.append(str(error))
        if faults:
            raise RuntimeError("；".join(faults))


class NativeJobs:
    def __init__(self, pool, case, folder):
        self.pool, self.case, self.folder = pool, case, folder
        self.serial = 0
        self.submit_lock = threading.Lock()

    def cleanup(self):
        self.pool.clear_jobs(f"({self.pool.constraint}) && ({CASE_ATTR} =?= {self.case})", self.folder)

    @contextmanager
    def exclusive(self, node, lane="short"):
        lock = self.pool.locks[(node, lane)]
        while not lock.acquire(timeout=min(0.5, self.pool.budget.remaining())):
            self.pool.check()
        try:
            yield
        finally:
            lock.release()

    def submit(self, node, payload, duration=1, exit_code=0, priority=0, lane="short"):
        if (node, lane) not in self.pool.slots or not re.fullmatch(r"[a-z0-9-]+", payload) or \
                not (1 <= duration <= 30 and 0 <= exit_code <= 20 and 0 <= priority <= 100):
            raise ValueError("冒烟只允许固定节点和短小合成作业")
        if self.pool.budget.remaining() < 12:
            raise RuntimeError("工作时限不足，未提交新作业")
        with self.submit_lock:
            self.serial += 1
            folder = f"{self.folder}/{self.serial}"
        event_file = f"{SUBMIT_HOME}/{self.folder}/events.log"
        machine = self.pool.machines[node]
        slot = self.pool.slots[(node, lane)]
        if not re.fullmatch(r"[A-Za-z0-9.@-]+", slot) or not re.fullmatch(r"[A-Za-z0-9.-]+", machine):
            raise RuntimeError("匹配到的验收执行端名称格式不对")
        script = f"""set -eu
mkdir {shlex.quote(folder)}
cd {shlex.quote(folder)}
printf '%s\\n' {shlex.quote(payload)} > input.txt
cat > run.sh <<'JOB'
#!/bin/sh
set -eu
sleep {duration}
{{ cat /proc/sys/kernel/hostname; tr '[:lower:]' '[:upper:]' < input.txt; }} > result.txt
exit {exit_code}
JOB
chmod 700 run.sh
cat > job.sub <<'SUBMIT'
universe = vanilla
executable = run.sh
should_transfer_files = YES
transfer_input_files = input.txt
transfer_output_files = result.txt
when_to_transfer_output = ON_EXIT
request_cpus = 1
request_memory = 64MB
request_disk = 32MB
requirements = (TARGET.Machine == "{machine}") && (TARGET.Name == "{slot}")
priority = {priority}
log = {event_file}
+{RUN_ATTR} = "{self.pool.run_id}"
+{CASE_ATTR} = {self.case}
queue
SUBMIT
timeout 8s condor_submit -terse job.sub </dev/null
"""
        raw = self.pool.in_submit("sh", data=script).split()
        if not raw or not JOB_NUMBER.fullmatch(raw[0]):
            raise RuntimeError("提交未返回原生作业号")
        return NativeJob(raw[0], node, folder)

    def row(self, job, history=False):
        base = ("condor_history", job.number, "-limit", "1") if history else ("condor_q", job.number)
        text = self.pool.in_submit(*base, "-json", "-attributes", "JobStatus,NumJobStarts,ExitCode,ExitBySignal")
        rows = json.loads(text) if text.strip() else []
        return rows[0] if rows else None

    def state(self, job):
        row = self.row(job) or self.row(job, history=True)
        return STATES.get(row.get("JobStatus"), "unknown") if row else "unknown"

    def wait(self, job, state):
        until = time.monotonic() + 100
        while time.monotonic() < until:
            actual = self.state(job)
            if actual == state:
                return
            if actual in ("held", "suspended", "cancelled", "done"):
                raise RuntimeError(f"作业 {job.number} 处于 {actual}，期望 {state}")
            self.pool.budget.pause(0.5)
        raise RuntimeError(f"作业 {job.number} 未在 100 秒内到达 {state}")

    def cancel(self, job):
        if self.state(job) != "idle":
            raise RuntimeError(f"撤销时作业 {job.number} 已经不在排队")
        self.pool.in_submit("condor_rm", job.number)
        self.wait(job, "cancelled")
        if self.history(job).get("NumJobStarts", 0) != 0:
            raise RuntimeError(f"被撤销的作业 {job.number} 已经启动过")

    def history(self, job):
        until = time.monotonic() + 15
        while time.monotonic() < until:
            row = self.row(job, history=True)
            if row:
                return row
            self.pool.budget.pause(0.5)
        raise RuntimeError(f"作业 {job.number} 的历史回执未写入")

    def result(self, job):
        self.wait(job, "done")
        historical = self.history(job)
        if historical.get("ExitBySignal"):
            raise RuntimeError(f"作业 {job.number} 缺少正常退出的历史回执")
        host, output = self.pool.in_submit("cat", f"{job.folder}/result.txt").strip().splitlines()
        node = next((name for name, machine in self.pool.machines.items()
                     if machine.split(".", 1)[0] == host.split(".", 1)[0]), "unknown")
        return Receipt(node, output, historical["NumJobStarts"], historical["ExitCode"])

    def start_order(self):
        text = self.pool.in_submit("cat", f"{self.folder}/events.log")
        return [f"{int(cluster)}.{int(process)}" for cluster, process in
                re.findall(r"^001 \((\d+)\.(\d+)\.\d+\)", text, re.M)]
