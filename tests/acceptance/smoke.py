"""九条并行的发布冒烟。默认完全离线；实跑档沿用隔离验收虚拟机。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

from .smoke_cases import CASES, OFFLINE
from .smoke_jobs import OfflineJobs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WALL_LIMIT = 600
WORK_LIMIT = 480  # 留给清场、核对和停虚拟机
STATES = {"通过": "passed", "不通过": "failed", "没开始": "not-run"}


class Budget:
    def __init__(self, started):
        self.until = started + WORK_LIMIT
        self.cleanup_until = started + WALL_LIMIT - 55
        self.wall_until = started + WALL_LIMIT
        self.stop = threading.Event()

    def remaining(self):
        left = self.until - time.monotonic()
        if left <= 0 or self.stop.is_set():
            raise RuntimeError("工作时限已到或收到停止请求")
        return left

    def pause(self, seconds):
        if self.stop.wait(min(seconds, self.remaining())):
            self.remaining()

    def cleanup_time(self, cap):
        return min(cap, max(1, self.cleanup_until - time.monotonic()))


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def public_error(error):
    return str(error).replace(str(Path.home()), "~").replace("\n", " ")


class Case:
    def __init__(self, number, folder, jobs, budget, log):
        self.number, self.folder, self.jobs, self.budget, self.log = number, folder, jobs, budget, log
        self.executed = []

    def note(self, message):
        self.log(f"{utc()} [{self.number}] {message}")

    def call(self, message, operation, *args, **kwargs):
        self.budget.remaining()
        self.note(f"调用 {message}")
        answer = operation(*args, **kwargs)
        self.note(f"完成 {message}" + (f"，作业号 {answer.number}" if hasattr(answer, "number") else ""))
        return answer

    def check(self, condition, message):
        self.note(f"断言 {'通过' if condition else '失败'}：{message}")
        if not condition:
            raise AssertionError(message)

    def implemented(self, message):
        self.executed.append(message)


@dataclass
class Result:
    state: str
    elapsed: float
    detail: str
    implementations: tuple = ()
    cleanup_ok: bool = True


def run_cases(jobs_for, budget, log):
    barrier = threading.Barrier(len(CASES))

    def run(number, title, flow):
        barrier.wait(timeout=10)
        started = time.monotonic()
        log(f"{utc()} [{number}] 开始 {title}")
        state, detail = "通过", "完成"
        jobs, case = None, None
        cleanup_ok = True
        try:
            with tempfile.TemporaryDirectory(prefix="infra-smoke-case-") as temp:
                jobs = jobs_for(number)
                case = Case(number, Path(temp), jobs, budget, log)
                detail = flow(case)
        except Exception as error:
            state, detail = "不通过", public_error(error)
        try:
            if jobs:
                jobs.cleanup()
            message = "场景临时目录和本场景待处理作业已清理" if jobs else "未创建作业，已退出场景临时目录"
            log(f"{utc()} [{number}] 清场 {message}")
        except Exception as error:
            cleanup_ok = False
            state, detail = "不通过", f"{detail}；清场失败：{public_error(error)}"
            log(f"{utc()} [{number}] 清场失败 {public_error(error)}")
        elapsed = time.monotonic() - started
        log(f"{utc()} [{number}] 终态 {state}：{detail}")
        log(f"{utc()} [{number}] 结束，{elapsed:.2f} 秒")
        return Result(state, elapsed, detail, tuple(case.executed) if case else (), cleanup_ok)

    with ThreadPoolExecutor(max_workers=len(CASES), thread_name_prefix="smoke") as workers:
        futures = [workers.submit(run, number, title, flow)
                   for number, (title, flow, _) in enumerate(CASES, 1)]
        return [future.result() for future in futures]


def check_host(starting=False):
    def read(*args):
        return subprocess.run(args, check=True, capture_output=True, text=True, timeout=5).stdout

    memory = read("memory_pressure", "-Q")
    free = int(memory.rsplit("percentage:", 1)[1].strip().rstrip("%"))
    one, five, _ = map(float, read("sysctl", "-n", "vm.loadavg").strip().strip("{}").split())
    if free < (40 if starting else 25) or five > 14 or starting and one > 10:
        raise RuntimeError(f"资源闸门拒绝：空闲内存 {free}% ，1 分钟负载 {one:.2f}，5 分钟负载 {five:.2f}")


def vm_call(action, records, log_dir, budget):
    timeout = min(55, max(5, budget.wall_until - time.monotonic())) if action == "stop" else min(60, budget.remaining())
    with (log_dir / f"vm-{action}.log").open("x") as output:
        result = subprocess.run([str(HERE / "vm.sh"), action, str(records)], stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"vm {action} 返回 {result.returncode}，见验收日志中的 vm-{action}.log")


def run_suite(args):
    started = time.monotonic()
    started_at = utc()
    budget = Budget(started)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: budget.stop.set())
    output_lock = threading.Lock()

    def log(message):
        with output_lock:
            print(message, flush=True)

    log(f"{started_at} 整轮开始 {'实跑档' if args.vm_records else '离线档'}")
    results, faults = [], []
    cleanup = "not-run"
    if not args.vm_records:
        results = run_cases(lambda _: OfflineJobs(), budget, log)
        cleanup = "passed"
        log(f"{utc()} 整轮清场 离线替身随进程退出，临时目录已回收")
    else:
        from . import smoke_condor

        pool, log_dir, owns_vm = None, None, False
        try:
            records = args.vm_records.resolve(strict=True)
            if args.vm_records.is_symlink() or not records.is_dir() or records.stat().st_uid != os.getuid() or not (records / "before.core").is_file():
                raise RuntimeError("记录目录不是自己的 vm 基线记录目录")
            box = Path(os.environ["BOX"]).resolve(strict=True)
            url = os.environ["DOCKER"]
            home = Path(os.environ["AGENT_INFRA_HOME"]).resolve(strict=True)
            smoke_condor.check_paths(box, url, home)
            log_dir = Path(tempfile.mkdtemp(prefix="release-smoke-", dir=box / "logs"))
            log(f"验收机记录保存于测试日志目录下的 {log_dir.name}")
            # 记录目录或环境检查失败时，不拥有任何 VM。开机尝试后即使中途出错也收尾。
            if args.running:
                owns_vm = True
                vm_call("look", records, log_dir, budget)
                check_host()
            else:
                check_host(starting=True)
                owns_vm = smoke_condor.vm_stopped()
                if not owns_vm:
                    raise RuntimeError("infra-accept 未处在 Stopped 状态")
                vm_call("again", records, log_dir, budget)
            pool = smoke_condor.Pool(box, url, home, budget, log, check_host)
            pool.prepare(log_dir)
            results = run_cases(lambda number: pool.jobs(number) if number <= 6 or number == 9 else OfflineJobs(), budget, log)
        except Exception as error:
            faults.append(public_error(error))
        finally:
            if pool:
                try:
                    pool.cleanup()
                except Exception as error:
                    cleanup = "failed"
                    faults.append(f"作业或执行容器清场：{public_error(error)}")
            if owns_vm:
                try:
                    vm_call("stop", records, log_dir, budget)
                    log(f"{utc()} 整轮清场 测试机已停，线上只读核对通过")
                    if cleanup != "failed":
                        cleanup = "passed"
                except Exception as error:
                    cleanup = "failed"
                    faults.append(f"停机：{public_error(error)}")
    elapsed = time.monotonic() - started
    if any(not row.cleanup_ok for row in results):
        cleanup = "failed"
    if elapsed > WALL_LIMIT:
        faults.append(f"整轮超过 {WALL_LIMIT} 秒")
    for fault in faults:
        log(f"整轮不通过：{fault}")
    if not results:
        results = [Result("没开始", 0, "准备未通过") for _ in CASES]
    rows = []
    print("\n| 步骤 | 场景 | 实跑 / 替身 | 结果 | 秒 | 终态 |")
    print("|---|---|---|---|---:|---|")
    for number, ((title, _, native), result) in enumerate(zip(CASES, results), 1):
        mode = (native if args.vm_records else OFFLINE[number - 1]) if result.state != "没开始" else "未执行"
        if result.implementations:
            mode += "；" + "；".join(result.implementations)
        detail = result.detail.replace("|", "/")
        print(f"| {number} | {title} | {mode} | {result.state} | {result.elapsed:.2f} | {detail} |")
        rows.append(dict(number=number, name=title, execution=mode, result=STATES[result.state],
                         elapsed_seconds=round(result.elapsed, 2), detail=detail))
    passed = sum(row.state == "通过" for row in results)
    failed = len(CASES) - passed
    exit_code = int(bool(faults or failed or cleanup != "passed"))
    print(f"整轮墙钟耗时 {elapsed:.2f} 秒（含清场），{'不通过' if exit_code else '通过'}")
    return dict(mode="vm" if args.vm_records else "offline", started_at=started_at, ended_at=utc(),
                elapsed_seconds=round(elapsed, 2), cleanup=cleanup, passed=passed, failed=failed,
                exit_code=exit_code, faults=faults, results=rows)


class Tee:
    def __init__(self, terminal, original):
        self.terminal, self.original = terminal, original

    def write(self, text):
        self.original.write(text)
        return self.terminal.write(text)

    def flush(self):
        self.original.flush()
        self.terminal.flush()


def git(*words, check=True):
    return subprocess.run(["git", "-C", str(ROOT), *words], stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, check=check, timeout=10)


def identity(tag):
    if not (ROOT / ".git").exists():
        return dict(schema="agent-infra.smoke/v1", tag=tag or "", commit=None)
    commit = git("rev-parse", "HEAD").stdout.strip()
    if tag:
        ref = f"refs/tags/{tag}"
        git("check-ref-format", ref)
        resolved = git("rev-parse", "--verify", ref + "^{commit}", check=False)
        if resolved.returncode == 0 and resolved.stdout.strip() != commit:
            raise ValueError("给出的标签已存在，但指向另一个提交")
    else:
        tags = git("tag", "--points-at", "HEAD").stdout.splitlines()
        tag = tags[0] if len(tags) == 1 else ""
    return dict(schema="agent-infra.smoke/v1", tag=tag, commit=commit)


def finish_evidence(folder, report):
    original = folder / "stdout.txt"
    checksum = sha256(original.read_bytes()).hexdigest()
    report["stdout"] = {"name": original.name, "sha256": f"sha256:{checksum}"}
    result = folder / "result.json"
    with result.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    result_sum = sha256(result.read_bytes()).hexdigest()
    with (folder / "SHA256SUMS").open("x", encoding="ascii") as sums:
        sums.write(f"{result_sum}  {result.name}\n{checksum}  {original.name}\n")
    print(f"{result} sha256:{result_sum}\n{original} sha256:{checksum}", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm-records", type=Path, help="用登记的隔离虚拟机实跑，结束后停机")
    parser.add_argument("--running", action="store_true", help="值守已用 vm again 开机，先核对再运行")
    parser.add_argument("--tag", help="拟发布的标签；没有指定时使用 HEAD 上唯一的标签")
    parser.add_argument("--output-dir", type=Path, help="存放证据的新目录；默认建临时目录")
    args = parser.parse_args(argv)
    if args.running and not args.vm_records:
        parser.error("--running 要配合 --vm-records")
    try:
        version = identity(args.tag)
        if args.vm_records and git("status", "--porcelain").stdout.strip():
            raise ValueError("实跑请使用干净的克隆")
        if args.output_dir:
            folder = args.output_dir.resolve()
            folder.mkdir(mode=0o700)
        else:
            folder = Path(tempfile.mkdtemp(prefix="agent-infra-release-smoke-"))
        handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        try:
            with (folder / "stdout.txt").open("x", encoding="utf-8") as stream:
                with redirect_stdout(Tee(sys.stdout, stream)):
                    report = run_suite(args)
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
        finish_evidence(folder, {**version, **report})
        return report["exit_code"]
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"证据未写全：{public_error(error)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
