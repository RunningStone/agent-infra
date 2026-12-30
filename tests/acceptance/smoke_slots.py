"""远端三槽布局回归。实际读函数的输入是合成公告。"""
from importlib.util import find_spec
import json
from tests.runtime_fixture import RUNTIME
import runpy
import subprocess
from types import SimpleNamespace

from .smoke_condor import collector_slots
from .smoke_generic import SOURCE, short_return
from .smoke_jobs import OfflineJobs


RESIDENT = RUNTIME / "resident"


def check_collector_probe(case):
    diagnostic = b"fixture: collector authentication failed\n"

    def fixture(command, **_):
        case.check(command[3:11] == ["exec", "--user", "0", "fixture-submit", "condor_status", "-any",
                                     "-constraint", 'MyType == "Machine"'],
                   "Collector 用守护进程读权限且只读槽公告，作业仍用普通提交身份")
        return subprocess.CompletedProcess(command, 1, b"", diagnostic)

    try:
        collector_slots("fixture", "fixture-submit", case.folder, 5, run=fixture)
    except RuntimeError as error:
        case.check("返回 1" in str(error) and (case.folder / "collector-status.exit").read_bytes() == b"1\n"
                   and (case.folder / "collector-status.stderr").read_bytes() == diagnostic,
                   "Collector 查询失败保留退出码和原始错误字节")
    else:
        raise AssertionError("Collector 返回非零但未判失败")
    case.implemented("真实 Collector 调用构造和失败留档，命令返回替身")


def legacy_readers(short_name, long_name):
    def read(rows):
        roles = {short_name, long_name}
        selected = [row for row in rows if row.get("Name") in roles]
        if len(selected) != 2 or {row["Name"] for row in selected} != roles:
            raise ValueError("长短槽不完整或重名")
        return selected
    return ("槽位读取替身", read),


def readers():
    if not (RESIDENT / "shared/coexist.py").is_file() or not find_spec("tests.test_dev_slot_eval"):
        site = "fixture-node-b"
        return site, legacy_readers(f"slot1@{site}", f"slot2@{site}"), {"GEN": "fixture", "DISK_KIB": 1024}
    from tests.test_dev_slot_eval import read_functions

    model = runpy.run_path(str(RESIDENT / "shared/coexist.py"), run_name="_smoke_three_slots_coexist")
    base = runpy.run_path(str(RESIDENT / "shared/order_model.py"), run_name="_smoke_three_slots_order")
    base["sealed"] = SimpleNamespace()
    evaluator = read_functions(RESIDENT / "short-lane/lane.py", base)
    renewal = read_functions(RESIDENT / "renewal/eval_entry.py", base.copy())

    def query(fn, rows):
        fixture = SimpleNamespace(p={"cm_id": "fixture"}, command=lambda _: json.dumps(rows).encode())
        return fn(fixture)

    def split(rows):
        return model["split_station"]([{key.lower(): value for key, value in row.items()} for row in rows], 1)

    return model["SITE"], (("短票现役读取", lambda rows: query(evaluator, rows)),
                           ("续期现役读取", lambda rows: query(renewal, rows)), ("长短槽现役分流", split)), model


def rotate(case, folder, publish):
    pointer, archive = folder / "epochs.json", folder / "old.json"
    before = json.dumps({"active": "fixture-old", "issued_at": 0}).encode()
    after = json.dumps({"active": "fixture-new", "issued_at": 60}).encode()
    pointer.write_bytes(before)
    if publish:
        case.call("用真实写入器发布合成续期指针", publish, pointer, after, archive)
    else:
        archive.write_bytes(before)
        pointer.write_bytes(after)
    case.check(archive.read_bytes() == before and pointer.read_bytes() == after, "旧指针归档，新一期生效")


def three_slots(case):
    if isinstance(case.jobs, OfflineJobs):
        check_collector_probe(case)
    site, checks, model = readers()
    shared = {"Machine": site, "AuthenticatedIdentity": "ep-node-b@compute.internal", "AGENTINFRAGeneration": model["GEN"],
              "Gpus": 0, "MyAddress": "fixture", "DaemonStartTime": 9, "Disk": model["DISK_KIB"],
              "State": "Unclaimed", "Activity": "Idle"}
    short = dict(shared, Name=f"slot1@{site}", Cpus=1, Memory=256, CIWorkload="remote-digest-v1")
    long = dict(shared, Name=f"slot2@{site}", Cpus=4, Memory=16384)
    dev = dict(shared, Name=f"slot3@{site}", Cpus=1, Memory=256, AGENTINFRADevAdmission=False)
    baseline = [check([short, long]) for _, check in checks]
    variants = (("三槽开发位关", dev), ("第三槽缺字段", {"Name": dev["Name"]}),
                ("第三槽磁盘为零", dict(dev, Disk=0)), ("第三槽为 Claimed", dict(dev, State="Claimed")))
    pointer_source = RESIDENT / "shared/phase-pointer.py"
    publish = runpy.run_path(str(pointer_source), run_name="_smoke_slot_renewal")["publish"] if pointer_source.is_file() else None
    with case.jobs.exclusive("node-b"):
        for number, (variant, altered) in enumerate(variants, 1):
            for (label, read), expected in zip(checks, baseline):
                actual = case.call(f"{variant}，{label}", read, [short, altered, long])
                case.check(actual == expected, f"{variant}不改变 {label} 的长短槽结果")
            job = case.call(f"{variant}提交短票", case.jobs.submit, "node-b", f"slot-check-{number}")
            receipt = case.call(f"取回短票 {job.number}", case.jobs.result, job)
            case.check((receipt.node, receipt.output, receipt.starts, receipt.exit_code) ==
                       ("node-b", f"SLOT-CHECK-{number}", 1, 0), f"{variant}的短票原号执行和取回一次")
            folder = case.folder / str(number)
            short_return(case, folder, job, receipt.output)
            rotate(case, folder, publish)
    invalid = ([short, dev], [long, dev], [short, dev, short, long], [short, long, dev, long])
    for label, read in checks:
        for rows in invalid:
            try:
                read(rows)
            except ValueError:
                case.note(f"断言 通过：{label} 拒绝长短槽缺失或重名")
            else:
                raise AssertionError(f"{label} 接受长短槽缺失或重名")
    case.implemented("真实短票/续期/分流读函数，异常公告为合成" if len(checks) == 3 else "当前克隆用槽位读取替身")
    if SOURCE.is_file():
        case.implemented("真实短票自动回件和归还，跨站传输为替身")
    if publish:
        case.implemented("真实指针发布器，凭据和时间为合成")
    return "三槽下短票归还，续期读取正常，长短槽缺失或重名拒绝"
