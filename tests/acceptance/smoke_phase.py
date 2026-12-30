"""测试期入口、照常领任务的 Runner 与总开关的合成夹具。"""
import json
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


SCHEMA = "agent-infra.phase/1"
REFUSAL = "测试期，请走原入口"
APPROVED = "ALPHA#900001"
UNLISTED = "ALPHA#9000010"


def trial():
    return {"schema": SCHEMA, "phase": "trial", "allow": [], "changed_at": 0, "go": None}


class FixturePhase:
    def __init__(self, path):
        self.path = path

    def read(self):
        try:
            row = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return trial()
        if (not isinstance(row, dict) or set(row) != {"schema", "phase", "allow", "changed_at", "go"}
                or row.get("schema") != SCHEMA or row.get("phase") not in ("trial", "handed-over")
                or not isinstance(row.get("allow"), list) or not all(isinstance(key, str) and key for key in row["allow"])
                or type(row.get("changed_at")) is not int
                or (row["go"] is not None if row["phase"] == "trial" else not isinstance(row["go"], str) or not row["go"])):
            return trial()
        return row

    def install(self):
        try:
            with self.path.open("x") as stream:
                json.dump(trial(), stream)
        except FileExistsError:
            pass

    def request(self, operation, key):
        if operation in ("check", "status"):
            return True, operation
        allowed = self.read()
        if operation == "submit" and (allowed["phase"] == "handed-over" or key in allowed["allow"]):
            return True, "accepted"
        return False, REFUSAL


def row(phase):
    return {"schema": SCHEMA, "phase": phase, "allow": [APPROVED], "changed_at": 60,
            "go": "fixture-handover" if phase == "handed-over" else None}


def check_entry(case):
    from .smoke_generic import check_intake

    path = case.folder / "phase.json"
    path.write_text(json.dumps(row("trial")))
    if check_intake(case, APPROVED, UNLISTED, REFUSAL):
        return
    gate = FixturePhase(path)
    case.implemented("试点名单与入口替身")
    admitted, reply = case.call("测试期提交与名单只差一个字符的键", gate.request, "submit", UNLISTED)
    case.check(not admitted and REFUSAL in reply, "名单按整串比，名单外拒绝并提示「测试期，请走原入口」")
    for operation in ("check", "status"):
        case.check(case.call(f"名单外 {operation}", gate.request, operation, UNLISTED)[0],
                   f"名单外仍可 {operation}")
    case.check(case.call("测试期名单内提交", gate.request, "submit", APPROVED)[0], "名单内可接单")


class ExistingRunner:
    def __init__(self, node, config, assigned):
        self.node, self.config, self.assigned = node, config, assigned

    def claim(self, work):
        stopped = json.loads(self.config.read_text()).get("stop_receiving", False) if self.config.exists() else False
        if stopped:
            return False
        self.assigned.append((self.node, work))
        return True


def check_existing_runners(case):
    config, claimed = case.folder / "defaults.json", []
    nodes = ("mac", "node-b")
    for node in nodes:
        runner = ExistingRunner(node, config, claimed)
        case.check(case.call(f"安装前 {node} 原 Runner 领取", runner.claim, "before"), "原 Runner 可以直接领任务")
    config.write_text(json.dumps({"phase": "trial", "stop_receiving": False}))
    for node in nodes:
        current = ExistingRunner(node, config, claimed)
        case.check(case.call(f"安装重启后 {node} 原 Runner 领取", current.claim, "after"), "停领默认关，安装重启后仍能领任务")
    case.check(claimed == [(node, stage) for stage in ("before", "after") for node in nodes], "两台原 Runner 安装前后都各领到任务")


def check_phase_restart(case):
    path = case.folder / "phase.json"
    phase_source = ROOT / "integration/phase.py"
    if phase_source.is_file():
        program = runpy.run_module("integration.phase", run_name="_release_smoke_phase")
        program["main"].__globals__["STATE"] = path
        read_state = lambda: program["read"](path)
        install = lambda: program["main"](["init", "--allow", APPROVED])
        case.implemented("真实总开关 init 与读回，状态文件和重启为合成")
    else:
        fixture = FixturePhase(path)
        read_state, install = fixture.read, fixture.install
        case.implemented("总开关尚未收编，使用替身")
    case.note("检查总开关的安装、模拟重启和读取失败")
    for phase in ("trial", "handed-over"):
        saved = row(phase)
        path.write_text(json.dumps(saved))
        before = path.read_bytes()
        case.call(f"模拟 {phase} 下重启安装", install)
        case.check(read_state() == saved and path.read_bytes() == before, f"重启保留 {phase}、名单和原文件")
    path.unlink()
    case.check(read_state() == trial(), "状态文件缺失时测试期且名单空")
    path.mkdir()
    case.check(read_state() == trial(), "状态文件读不出时测试期且名单空")
    path.rmdir()
    path.write_text("{invalid")
    case.check(read_state() == trial(), "状态文件格式错误时测试期且名单空")
