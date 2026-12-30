"""调用收编入口的本地逻辑。只装载选中的定义，所有对外调用和状态目录都由夹具提供。"""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tempfile
import time
from types import SimpleNamespace


SOURCE = Path(__file__).resolve().parents[2] / "runtime/resident/jobs/job.py"
SWITCH = SOURCE.parents[1] / "shared/phase_switch.py"


class Unsupported(ValueError):
    pass


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def scope(root, *names):
    spec = SimpleNamespace(decode=json.loads, parse=json.loads, digest=digest, Refused=ValueError, Unsupported=Unsupported,
                           text=lambda value, pattern: bool(pattern.fullmatch(value)), RUN=re.compile(r"[a-z0-9-]+"),
                           relative=lambda name, _: name if name == "result.txt" else None,
                           file_digest=lambda path: digest(Path(path).read_bytes()))
    loaded = dict(ROOT=root, HOME=root / "entry", SHORT=root / "short", S=spec, os=os, hashlib=hashlib,
                  Path=Path, time=time, tempfile=tempfile, DONE={"returned", "failed", "cancelled"},
                  ERRORS=(ValueError, OSError, KeyError, TypeError), Later=RuntimeError, store=put,
                  phase_switch=SimpleNamespace(**runpy.run_path(str(SWITCH))))
    wanted = {"need", "load", "Job", *names}
    body = [node for node in ast.parse(SOURCE.read_bytes()).body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted]
    if {node.name for node in body} != wanted:
        raise RuntimeError("收编入口缺少预期的本地读取或回件函数")
    exec(compile(ast.Module(body=body, type_ignores=[]), str(SOURCE), "exec"), loaded)
    return loaded


def spec(key):
    return {"key": key, "run": "smoke-generic", "retention": {"policy": "disposable"}, "finish_by": 120,
            "resources": {"cpus": 1, "memory_mib": 256, "disk_mib": 96, "minutes": 1}}


def record(program, document, node):
    folder = program["HOME"] / "runs" / document["run"]
    put(folder / "job.json", {"spec": json.dumps(document), "site": node, "lane": "short", "queued_at": 1})
    return program["Job"](document["run"])


def check_intake(case, approved, unlisted, refusal):
    if not SOURCE.is_file():
        return False
    program = scope(case.folder, "phase", "admitted", "room", "submit", "check")
    program.update(TRIAL_ELSEWHERE=refusal, locked=lambda *_: os.open(case.folder, os.O_RDONLY),
                   where=lambda *_: ("Mac", "short"), node=lambda *_: {"state": "supported"})
    data = json.dumps(spec(unlisted)).encode()
    try:
        case.call("调用真实提交入口的名单闸门", program["submit"], data)
    except ValueError as error:
        case.check(refusal in str(error), "名单差一个字符，提交被拒并带正确提示")
    else:
        raise AssertionError("真实入口接受了名单外提交")
    case.check(not program["HOME"].exists(), "拒绝发生在任何接单文件被登记之前")
    answer = case.call("真实入口 check", program["check"], data)
    case.check(answer["state"] == "supported" and not answer["reserved"] and refusal in answer["gaps"],
               "名单外仍可 check 并得到容量意见")
    job = record(program, spec(unlisted), "Mac")
    viewed = case.call("真实入口 status 的记录读取", job.view)
    case.check(viewed["key"] == unlisted and viewed["state"] == "waiting", "原记录的 status 不受名单限制")
    case.call("名单内准入", program["admitted"], spec(approved))
    case.implemented("真实入口拒绝、check、状态读取；容量和已有记录为合成")
    return True


def short_return(case, root, job, output):
    if not SOURCE.is_file():
        case.note("当前副本没有收编的自动回件，按替身验证原作业号和返回内容")
        put(root / "returned.json", {"job": job.number, "output": output, "state": "returned"})
        answer = json.loads((root / "returned.json").read_text())
        case.check(answer == {"job": job.number, "output": output, "state": "returned"}, "替身回件完成")
        return
    program = scope(root, "short_step", "give_back", "receipt")
    document = spec("ALPHA#900002")
    current = record(program, document, "node-b")
    completed = program["SHORT"] / "runs" / current.run / "finished.json"
    put(completed, {"state": "verified", "job": job.number, "starts": 1})
    raw = output.encode()
    summary = {"usage": {"exit_code": 0}, "files": [
        {"path": "result.txt", "return": True, "bytes": len(raw), "sha256": digest(raw)},
    ]}

    def deliver(words, out, **_):
        if words[0] == "get" and words[-1] == "result.txt":
            out.write(raw)
        elif words[0] == "log":
            out.write(b"synthetic short job log\n")
        else:
            raise RuntimeError("收编回件请求了未准许的合成路径")

    program.update(ask=lambda *_args, **_kwargs: summary, far=deliver)
    answer = case.call(f"以原号 {job.number} 调用真实的短票自动回件和归还", program["short_step"], current)
    stored = json.loads((current.path / "receipt.json").read_text())
    case.check(answer["state"] == "returned" and stored["job"] == job.number and stored["exit_code"] == 0 and
               (current.path / "returned/files/result.txt").read_bytes() == raw, "回件的文件、摘要、原生编号和归还回执一致")
