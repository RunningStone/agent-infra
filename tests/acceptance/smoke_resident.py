"""已收编的纯校验直接读仓库原实现，实际的公告和时钟仍用合成数据。"""
from tests.runtime_fixture import RUNTIME
import runpy


SHARED = RUNTIME / "resident" / "shared"


def short_order(case):
    file = SHARED / "order_model.py"
    if not file.is_file():
        case.note("当前克隆没有短票校验，继续用接单替身")
        return
    model = runpy.run_path(str(file), run_name="_release_smoke_order_model")
    order = {"schema": "agentinfra.eval-order/1", "team": "team-alpha", "requester": "fixture-user",
             "key": "ALPHA#900001", "run": "alpha-smoke-mac", "workflow": "synthetic-smoke",
             "environment": "synthetic-worker", "limits": {"cpus": 1, "memory_mib": 256, "disk_mib": 96, "seconds": 10},
             "input_sha256": model["digest"](b"short-mac-input"), "output_dir": "output/smoke",
             "retention": {"policy": "disposable"}, "parameters": {}}
    validated = case.call("真实短票输入校验", model["request"], order)
    case.check(validated == order, "短票原业务键、Run 和合成输入完整")
    case.implemented("真实短票校验")


def long_policy(case, job):
    file = SHARED / "coexist.py"
    if not file.is_file():
        case.note("当前克隆没有常驻长票策略，继续用模拟换证")
        return
    model = runpy.run_path(str(file), run_name="_release_smoke_coexist")
    opening = 1767225600  # 合成时钟的起点
    run = model["WORKLOAD"] + "-20260101T000000Z"
    original = f"submit@submit#{job.number}#1"
    bound = opening + model["RETURN_SECONDS"]
    ticket = model["Ticket"](run, "1" * 64, original, 1, opening, bound, bound + 60)
    ad = dict(ticket.signature, jobstatus=2, numjobstarts=1, remotehost=model["LONG"])
    owner = {"generation": model["GEN"], "run_id": run, "global_job_id": original, "starts": 1,
             "independent_owner": True, "main_pid": 42, "main_start_ticks": 1, "invocation_id": "a" * 32,
             "writer": f"/fixture/{run}/case", "hard_until": opening + model["UNIT_SECONDS"], "return_by": bound}
    pointer = {"locator_until": bound, "same_processes": True, "both_prepared": True}
    window = case.call("真实长票执行期限计算", model["execution_window"], ticket, opening + 1, opening + 60)
    case.check(window["hard_until"] < window["return_by"] == bound, "长票执行和回传期限依次成立")
    action = case.call("用合成公告核真实续期分支", model["rotation_action"], ticket, [ad], owner, pointer, opening + 60)
    case.check(action == "promote-in-place", "单一作业原持有者可原地交接")
    denied = case.call("用重复启动公告核拒绝分支", model["rotation_action"], ticket,
                       [dict(ad, numjobstarts=2)], owner, pointer, opening + 60)
    case.check(denied == "close-new-preserve-existing", "重复启动时关闭新增，保留现有执行")
    case.implemented("真实常驻长票策略，公告和时刻为合成")
