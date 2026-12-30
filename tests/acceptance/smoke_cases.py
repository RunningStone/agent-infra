"""发布冒烟使用的合成场景。调度和执行的边界由 jobs 实现。"""
import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

from integration import steward_notice
from integration.contracts import alerts, allocation, retention

from .smoke_phase import check_entry, check_existing_runners, check_phase_restart
from .smoke_resident import long_policy, short_order
from .smoke_slots import three_slots


class Intake:
    """接单和按原业务号返回回执的替身。"""

    def __init__(self, case):
        self.case = case
        self.requests = {}
        self.jobs = {}

    def request(self, key, node):
        row = self.requests.setdefault(key, {
            "schema": "agent-infra-pending-workload/v1", "allocation_request_id": key,
            "site": node, "kind": "synthetic", "state": "registered_pending_allocation",
            "recorded_at": "2026-01-01T00:00:00Z", "native_job_id": None,
            "requested_limits": {"logical_cpus": 1, "memory_mib": 64},
        })
        self.case.check(not allocation.check(row), f"{key} 申请通过分配契约校验")
        return row

    def start(self, key, payload, **options):
        row = self.requests[key]
        if key not in self.jobs:
            row["state"] = "allocated_exclusive_pending_entry"
            self.jobs[key] = self.case.call("提交作业", self.case.jobs.submit, row["site"], payload, **options)
            row["native_job_id"] = self.jobs[key].number
        return self.jobs[key]

    def finish(self, key, expected):
        row = self.requests[key]
        job = self.jobs[key]
        receipt = self.case.call(f"取回 {job.number}", self.case.jobs.result, job)
        self.case.check((receipt.node, receipt.output, receipt.starts, receipt.exit_code) ==
                        (row["site"], expected, 1, 0), f"{job.number} 节点、结果、一次启动和退出码一致")
        row["state"] = "released_round_ended"
        self.case.check(not allocation.check(row) and not allocation.occupies(row["state"]), "分配账终态已释放")
        return receipt


class Renewal:
    """只模拟授权窗口；运行中的作业由对应执行器保管。"""

    def __init__(self, until):
        self.now, self.until = 0, until
        self.windows = {"old": (0, until // 2)}

    def allows(self, era, requested_until):
        start, end = self.windows[era]
        return start <= self.now < end and self.now < requested_until <= min(end, self.until)

    def rotate(self):
        self.now = self.windows["old"][1]
        self.windows["new"] = (self.now, self.until)


def short_mac(case):
    check_entry(case)
    short_order(case)
    intake = Intake(case)
    with case.jobs.exclusive("mac"):
        case.note("咨询 Mac 容量：批准 1 CPU、64 MiB（合成）")
        intake.request("short-mac", "mac")
        intake.start("short-mac", "short-mac-input")
        intake.finish("short-mac", "SHORT-MAC-INPUT")
    return "结果一致，分配释放"


def long_remote(case):
    intake = Intake(case)
    renewal = Renewal(until=120)
    with case.jobs.exclusive("node-b", lane="long"):
        intake.request("long-remote", "node-b")
        case.check(renewal.allows("old", 60), "旧身份接受首段作业授权")
        job = intake.start("long-remote", "long-remote-input", duration=10, lane="long")
        case.call(f"等待 {job.number} 运行", case.jobs.wait, job, "running")
        case.check(case.jobs.state(job) == "running", "换证前作业在运行")
        long_policy(case, job)
        case.call("模拟时钟推进 60 秒并轮换", renewal.rotate)
        case.check(not renewal.allows("old", 61) and renewal.allows("new", 120), "旧身份过期，新身份在同一边界可用")
        case.check(not renewal.allows("new", 121), "越过续时上限的请求拒绝")
        progress = intake.start("long-remote", "long-remote-input")
        case.check(progress.number == job.number and case.jobs.state(progress) == "running", "轮换后原作业仍运行，重复提交沿用原号")
        intake.finish("long-remote", "LONG-REMOTE-INPUT")
    return "跨模拟换证，同号回传，一次启动"


def dev_runner(case):
    check_existing_runners(case)
    intake = Intake(case)
    work = {"run": "alpha-dev-run", "state": "submitted", "runner": None}
    case.note("开发平台替身登记开发请求")
    with case.jobs.exclusive("mac"):
        intake.request(work["run"], "mac")
        work.update(state="claimed", runner="runner-one")
        case.check(work["state"] == "claimed" and work["runner"] == "runner-one", "Runner 按原 Run 领取")
        job = intake.start(work["run"], "alpha-dev-result")
        receipt = intake.finish(work["run"], "ALPHA-DEV-RESULT")
        path = case.folder / "writeback.json"
        path.write_text(json.dumps({**work, "state": "completed", "job": job.number, "result": receipt.output}))
        written = json.loads(path.read_text())
        case.check((written["run"], written["state"], written["job"], written["result"]) ==
                   (work["run"], "completed", job.number, receipt.output), "回写的 Run、作业号、状态和结果一致")
    return "Runner 回写完成，分配释放"


def competition(case):
    jobs = case.jobs
    with jobs.exclusive("mac"):
        blocker = case.call("占住 Mac 一槽", jobs.submit, "mac", "blocker", duration=18)
        case.call(f"确认 {blocker.number} 先运行", jobs.wait, blocker, "running")
        with ThreadPoolExecutor(max_workers=3) as workers:
            requests = [workers.submit(case.call, f"登记竞争请求 {name}", jobs.submit, "mac", name, priority=priority)
                        for name, priority in (("low", 10), ("cancel", 20), ("high", 30))]
            low, removed, high = (request.result() for request in requests)
        case.check(all(jobs.state(job) == "idle" for job in (low, removed, high)) and jobs.state(blocker) == "running",
                   "占用中三个请求排队，高优先级未抢占")
        case.call(f"撤销未启动的 {removed.number}", jobs.cancel, removed)
        for job, output in ((blocker, "BLOCKER"), (high, "HIGH"), (low, "LOW")):
            result = case.call(f"取回 {job.number}", jobs.result, job)
            case.check((result.node, result.output, result.starts, result.exit_code) == ("mac", output, 1, 0),
                       f"{job.number} 在 Mac 成功运行一次")
        case.check(jobs.start_order() == [blocker.number, high.number, low.number] and jobs.state(removed) == "cancelled",
                   "启动顺序为占位、高、低，撤销任务没有启动")
    return "无抢占，撤销有效，按优先级腾位"


def budget(node, protected):
    return {"schema": "agent-infra-node-allocation/v1", "host": node, "generation": "smoke",
            "capacity": [2000, 1024], "resident": [200, 128], "other_and_protected": [protected, 256],
            "commitments": {"personal": {"source": "synthetic-personal", "limit": [protected, 256]}},
            "remaining": [1800 - protected, 640]}


def mac_pressure(case):
    before, busy, other = budget("mac", 500), budget("mac", 1500), budget("node-b", 400)
    case.note("输入两次合成 Mac 压力读数和远端节点的合成余量")
    case.check(all(not allocation.check(row) for row in (before, busy, other)), "实际分配账校验通过")
    case.check(before["remaining"][0] >= 1000 > busy["remaining"][0], "Mac 压力上升后拒绝新增 1 CPU")
    def fits(row):
        cpu, memory = row["remaining"]
        return cpu >= 1000 and memory >= 64

    candidates = [row for row in (busy, other) if fits(row)]
    case.check([row["host"] for row in candidates] == ["node-b"], "只剩 node-b 可接手，Mac 的个人预算保留")
    with case.jobs.exclusive("node-b"):
        intake = Intake(case)
        intake.request("pressure-move", candidates[0]["host"])
        intake.start("pressure-move", "pressure-input")
        intake.finish("pressure-move", "PRESSURE-INPUT")
    case.check(not any(map(fits, (busy, budget("node-b", 1500)))), "两端都不足时保持等待")
    return "Mac 限新增，远端节点接手，双端不足等待"


def job_fault(case):
    with case.jobs.exclusive("mac"):
        failed = case.call("提交故意失败的作业", case.jobs.submit, "mac", "fault-input", exit_code=13)
        receipt = case.call(f"读 {failed.number} 失败回执", case.jobs.result, failed)
        case.check((receipt.node, receipt.starts, receipt.exit_code) == ("mac", 1, 13), "故障确有非零回执，原作业启动一次")
        item = {"labels": {"alertname": "SyntheticJobFailed", "job": failed.number},
                "fingerprint": "0123456798abcdef", "startsAt": "2026-01-01T00:00:00Z",
                "endsAt": alerts.ZERO_TIME, "status": "firing"}
        firing = {"version": "4", "receiver": "smoke", "groupKey": "fault", "status": "firing", "alerts": [item]}
        case.check(not alerts.check(firing), "合成触发通知通过真实告警契约")
        journal = {alerts.event_key(item): f"调查合成作业 {failed.number}，退出 {receipt.exit_code}，升级给值守"}
        case.note(next(iter(journal.values())))
        repair = case.call("修复后用独立探针确认", case.jobs.submit, "mac", "repair")
        outcome = case.call(f"取回恢复探针 {repair.number}", case.jobs.result, repair)
        case.check(outcome.exit_code == 0 and outcome.starts == 1 and repair.number != failed.number,
                   "恢复探针成功，原失败号未重复执行")
        resolved = deepcopy(firing)
        resolved["status"] = "resolved"
        resolved["alerts"][0].update(status="resolved", endsAt="2026-01-01T00:01:00Z")
        case.check(not alerts.check(resolved) and alerts.follow((firing, firing, resolved, firing)) ==
                   {alerts.event_key(item): "resolved"}, "重发与恢复追踪为同一事件，迟到触发不重开")
    return "失败回执保留，调查升级，恢复探针成功"


def disk_pressure(case):
    contents = {"scratch": b"s" * 40, "protected": b"p" * 11, "dependent": b"d" * 12,
                "milestone": b"m" * 13, "young": b"y" * 14}
    for name, content in contents.items():
        (case.folder / name).write_bytes(content)
    policies = {"scratch": "on_pressure", "protected": "protect", "dependent": "disposable",
                "milestone": "on_pressure", "young": "after_days"}
    document = {"version": 1, "node": "fixture", "project": "smoke", "job_id": "retention-check",
                "root": str(case.folder.resolve()), "items": [
                    {"path": name, "policy": policy, **({"days": 7} if policy == "after_days" else {})}
                    for name, policy in policies.items()]}
    case.check(not retention.check(document), "真实保留契约接受合成清单")
    dependencies, milestones = {"dependent"}, {"milestone"}
    free, pressure_limit, age_days = 10, 30, 2
    preview = []
    for item in document["items"]:
        name = item["path"]
        policy, reason = retention.policy_of(document, name)
        case.note(f"预览 {name} 为 {policy}（{reason}）")
        eligible = (policy == "disposable" or policy == "on_pressure" and free < pressure_limit
                    or policy == "after_days" and age_days >= item["days"])
        if eligible and name not in dependencies | milestones:
            preview.append(name)
    case.check(preview == ["scratch"] and all((case.folder / name).exists() for name in contents),
               "预览只选获准的临时文件，依赖、里程碑和未到期文件保留")
    remaining = sum((case.folder / name).stat().st_size for name in contents)
    for name in preview:
        case.call(f"回收合成文件 {name}", (case.folder / name).unlink)
    current = sum(path.stat().st_size for path in case.folder.iterdir())
    case.check(free + remaining - current == 50 and all((case.folder / name).read_bytes() == content
               for name, content in contents.items() if name not in preview), "复核模拟余量 50 字节，所有受保护内容完整")
    return "回收 40 个合成字节，保护项完整"


def resident_fault(case):
    check_phase_restart(case)
    health, memory = case.folder / "health.json", case.folder / "resident.json"
    owner, observed, journal, sent = "resident", {"job-a": "done"}, {"job-a": "running"}, []

    def notify(name):
        sent.append(name)
        return True

    def sample(instant, healthy):
        health.write_text(json.dumps({"at": instant, "checks": {"alertmanager": healthy}, "delivery_error": False}))
        return case.call("跑独立故障通知", steward_notice.main, health, memory, "synthetic-steward", instant, notify)

    case.check(sample(60, True) == 0 and sample(120, False) == 0 and not sent, "单次失败不接管")
    case.check(sample(180, False) == 0 and len(sent) == 1, "连续失败后独立通知触发一次")
    phase = json.loads(memory.read_text())["phase"]
    case.check(phase == "broken" and owner == "resident", "有独立故障证据才允许接管")
    owner = "temporary"
    case.note("临时接管常驻租约，修复读数后对账")
    case.check(sample(240, True) == 0 and owner == "temporary" and len(sent) == 2, "临时接替期间收到恢复通知")
    case.check(journal.keys() == observed.keys(), "对账沿用原作业号")
    journal.update(observed)
    case.check(journal == observed and json.loads(memory.read_text())["phase"] == "ok", "独立读数恢复，对账无待处理项")
    owner = "resident"
    events = [json.loads(line)["event"] for line in (case.folder / "events.jsonl").read_text().splitlines()]
    case.check(sample(300, True) == 0 and len(sent) == 2 and owner == "resident" and events == ["broken", "recovered"],
               "租约交还，临时接替退出，下一次检测正常")
    return "独立检测恢复，常驻接回，临时接替退出"


# 表的顺序就是验收文档的编号。
CASES = (
    ("短通道 / Mac", short_mac, "HTCondor 真实提交、匹配、执行、取回；短通道接单替身"),
    ("长通道 / 远端节点", long_remote, "HTCondor 真实执行、取回；接单、换证和时钟替身"),
    ("开发通道", dev_runner, "HTCondor 真实执行；开发平台、现有 Runner 领任务和回写替身"),
    ("竞争", competition, "HTCondor 真实排队、优先级、撤销与执行；合成请求"),
    ("Mac 压力", mac_pressure, "真实分配契约和 HTCondor；压力及分流决策替身"),
    ("作业异常", job_fault, "HTCondor 真实失败与恢复探针、真实告警契约；投递与值守替身"),
    ("磁盘压力", disk_pressure, "真实保留契约和临时文件回收；压力、依赖和里程碑替身"),
    ("常驻工具故障", resident_fault, "真实独立故障通知逻辑；读数、值守、时钟和接管替身"),
    ("三槽兼容性", three_slots, "三槽替代容器、真实 HTCondor 短票；异常公告、续期时钟和传输替身"),
)

OFFLINE = (
    "短通道平台、执行与取回替身；真实分配契约",
    "接单、执行、换证与时钟替身；真实分配契约",
    "开发平台、Runner、执行与回写替身；真实分配契约",
    "排队、优先级、撤销与执行替身",
    "真实分配契约；节点、压力与分流替身",
    "真实告警契约；作业、投递与值守替身",
    "真实保留契约和临时文件回收；压力、依赖和里程碑替身",
    "真实独立故障通知逻辑；读数、时钟、值守和接管替身",
    "调度、执行、异常公告和续期时钟替身",
)
