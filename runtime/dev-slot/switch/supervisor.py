"""开发位的前台主进程：起代理、闸门、takt 和 Runner，看着期限，最后收干净。

退出码：0 正常；1 内部错误；2 条件不满足，什么都没起；3 按时退了但有任务被中断；4 有残留。
"""
import asyncio
import json
import os
import shutil
import signal
import tempfile
import time
import traceback
from pathlib import Path

import cgroups
from broker import Broker
from gate import Gate
from machine_view import View
from takt_pod import Pod, Unavailable

MIB = 1 << 20
HERE = Path(__file__).resolve().parent
STALE = 30                      # 票的状态这么久没更新，就先停收
READY = 15                      # 开位后最多等 takt 这么多秒，再开始接任务
TAKEN = "开发位被收回"
RECEIPT_LIMIT = 4 << 20
ROUTE_NOTES = {
    "warn": "钩子报有测试命令，但 takt 提交数为 0",
    "record": "有未经过 takt 的测试命令",
    "ok": "钩子已改写并向 takt 提交",
    "legacy_ok": "钩子没有报过到，takt 有提交",
    "unreported": "没看到测试命令；钩子没有报过到",
    "none": "没看到测试命令",
    "audit_error": "测试统计异常，按零值写出",
}


def put(path, value, mode=0o600, limit=None):
    """整份替换，读的人不会看到半份。"""
    path = Path(path)
    raw = json.dumps(value, ensure_ascii=False, indent=1) + "\n"
    if limit is not None and len(raw.encode("utf-8")) > limit:
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"
    draft = path.with_name(f".{path.name}.{os.getpid()}")
    fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as f:
            fd = -1
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(draft, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        draft.unlink(missing_ok=True)
        raise


class Seat:
    """票给的条件。只读 seat.json，所有数都从它来。"""

    def __init__(self, path, name, unit):
        self.path, self.name, self.unit = Path(path), name, unit
        self.value = self.load()
        if self.value["state"] != "OPEN":
            raise cgroups.NotContained("开发位不在 OPEN 状态")

    def load(self):
        value = json.loads(self.path.read_text())
        if value.get("schema") != "@@NAMESPACE@@.lf-seat/1" or value.get("seat") != self.name:
            raise cgroups.NotContained("seat.json 不是这张票的")
        return value

    def order(self, now, _idle):
        """返回 (能不能收新任务, 收尾原因, 最晚时刻)。"""
        try:
            self.value = self.load()
        except (OSError, ValueError, cgroups.NotContained):
            pass                        # 读不到就沿用上一份，由下面的新旧判断兜住
        value = self.value
        stop = value["stop_at"] - 20
        if value["state"] != "OPEN":
            return False, value.get("reason") or value["state"], stop
        if now >= value["accept_until"]:
            return False, "TERM", stop
        if now >= stop:
            return False, "TERM", stop
        return now - value["at"] <= STALE, None, stop

    def limits(self):
        value = self.value
        return dict(memory_mib=value["memory_mib"], cpus=len(value["threads"]), slots=value["slots"])


class Alone:
    """没有票时自己开的位，只用于试跑和应急。"""

    name = "standalone"

    def __init__(self, config, seconds=None, stop=None, unit=None):
        self.unit = unit
        self.config, self.start, self.stop = config, time.time(), stop
        self.end = self.start + min(seconds or config["seconds"], config["seconds"])

    def order(self, now, idle):
        stop = self.end - 20
        if self.stop is not None and self.stop.exists():
            return False, "CLOSE", min(stop, self.stop.stat().st_mtime + float(self.stop.read_text() or 0) - 20)
        if now >= self.end - self.config["drain_s"]:
            return False, "TERM", stop
        if idle >= self.config["idle_s"]:
            return False, "IDLE", stop
        return now < self.end - min(self.config["last_claim_s"], (self.end - self.start) / 2), None, stop

    def limits(self):
        return dict(memory_mib=self.config["memory_mib"], cpus=len(self.config["threads"]), slots=self.config["slots"])


def runner_argv(config, tree, private, gate_port, slots, extra=()):
    """Runner 和它起的一切，都看不到 Docker、D-Bus、takt 的内部套接字，cgroup 只读。"""
    runner = config["runner"]
    hide = [path for path in (f"/run/user/{os.getuid()}", "/run/dbus", str(private)) if os.path.isdir(path)]
    words = ["/usr/bin/bwrap", "--die-with-parent", "--dev-bind", "/", "/"]
    for path in hide:
        words += ["--tmpfs", path]
    for path in ("/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock"):
        if os.path.exists(path):
            words += ["--ro-bind", "/dev/null", path]
    allowed = str(mounts_file(config))
    words += ["--ro-bind", allowed, allowed]
    words += ["--ro-bind", "/sys/fs/cgroup", "/sys/fs/cgroup", "--chdir", runner["workspace"], "--",
              runner["program"], "-server", f"http://127.0.0.1:{gate_port}", "-name", runner["name"],
              "-state", runner["state"], "-workspace", runner["workspace"],
              "-concurrency", str(slots), "-auto-update=false", *extra]
    return cgroups.enter(tree.branch("agents"), words) if tree else words


def mounts_file(config):
    return Path(config["runner"]["state"]).with_name("step-mounts.json")


def runner_environment(config, public=None):
    """只给点名的变量。不带 DOCKER_HOST、DBUS_SESSION_BUS_ADDRESS、XDG_RUNTIME_DIR。

    专用 Runner 的步骤沙箱先遮住整个 /home、/run 和 /data，再只读挂回名单里的几样。名单在这里写，步骤里看不到也改不了。"""
    put(mounts_file(config), [*config["runner"]["mounts"], *([str(public)] if public else [])])
    keep = {key: os.environ[key] for key in ("HOME", "USER", "LOGNAME", "LANG", "TZ") if key in os.environ}
    keep.update(config["runner"]["environment"], **{config["runner"].get("mounts_env", "@@RUNNER_MOUNTS_ENV@@"): str(mounts_file(config))})
    if public:
        keep.update(DEVSLOT_SOCKET=str(public), DEVSLOT_RUN=str(HERE / "devslot_run.py"))
    return keep


class Supervisor:
    def __init__(self, config, seat, tree, folder):
        self.config, self.seat, self.tree = config, seat, tree
        self.folder = Path(folder)          # 对外的文件和公开套接字
        self.private = Path(tempfile.mkdtemp(prefix="devslot-", dir="/tmp"))
        self.limits = seat.limits()
        self.began = time.time()
        self.phase, self.reason, self.deadline, self.accepting = "starting", None, None, False
        self.stop_at, self.runner, self.was_cut = None, None, False
        self.terms, self.last_busy, self.late = 0, time.time(), None

    def log(self, text):
        print(time.strftime("%H:%M:%S", time.gmtime()), text, flush=True)

    # ---- 起 ----

    async def start(self):
        config, limits = self.config, self.limits
        self.tree.verify(limits["memory_mib"], limits["cpus"], self.seat.unit)
        memory = self.tree.limits()["memory"]
        reserve = config["reserve_mib"] * MIB
        if config["trial"]["memory_mib"] * MIB > cgroups.command_top(memory, reserve):
            raise cgroups.NotContained(f"单条试跑的上限 {config['trial']['memory_mib']} MiB 太大，这个位里单条命令最多 "
                                       f"{cgroups.command_top(memory, reserve) // MIB} MiB")
        self.tree.build(memory, reserve)
        self.view = View(self.tree, self.private, memory, reserve, limits["cpus"])
        self.pod = Pod(self.tree, self.view, config["takt"]["program"], config["takt"]["digest"],
                       self.private / "takt", [str(HERE / "devslot_lease.py"), str(self.private / "lease.sock")],
                       self.log)
        trial = dict(config["trial"], cores=min(config["trial"]["cores"], limits["cpus"]))
        self.broker = Broker(self.tree, self.pod, trial, self.folder / "broker.sock", self.private / "lease.sock", self.log)
        host, port = config["platform"].rsplit(":", 1)
        beats = Path(config["runner"]["state"]).with_name("heartbeat.json")
        self.gate = Gate((host, int(port)), config["gate_port"], limits["slots"], self.log,
                         on_heartbeat=lambda body: put(beats, json.loads(body)))
        await self.gate.start()
        await self.broker.start()
        self.keeper = asyncio.ensure_future(self.keep_takt())
        environment = runner_environment(config, self.folder / "broker.sock")
        with open(self.folder / "runner.log", "ab") as out:
            self.runner = await asyncio.create_subprocess_exec(
                *runner_argv(config, self.tree, self.private, self.gate.port, limits["slots"], ["-drain-on-usr1"]),
                env=environment,
                stdin=asyncio.subprocess.DEVNULL, stdout=out, stderr=out)
        self.phase = "open"

    @staticmethod
    def takt_off():
        return (HERE / "takt.off").exists()

    async def keep_takt(self):
        """takt.off 这个文件在，就不起 takt；测试退回原来的步骤沙箱。"""
        watch = None
        while self.phase not in ("cutting", "closed"):
            if self.takt_off() and watch:
                self.log("takt 已被关掉")
                await self.pod.stop()
                watch.cancel()
                watch = None
            elif not self.takt_off() and watch is None:
                self.pod.stopping = False
                self.pod.process = None
                watch = asyncio.ensure_future(self.pod.keep())
            if self.takt_off():
                self.pod.why = "takt 已被关掉"
            elif watch.done():
                self.log("看护 takt 的任务出错，重新起")
                watch = None
            await asyncio.sleep(1)
        if watch:
            watch.cancel()

    # ---- 看着 ----

    def term(self):
        """TERM 就是马上停：切断在跑的，写回执，退出。"""
        self.terms += 1

    def write_status(self):
        put(self.folder / "status.json", dict(
            schema="devslot.status/1", seat=self.seat.name, at=time.time(), phase=self.phase, reason=self.reason,
            accepting=self.accepting, deadline=self.deadline, running_steps=len(self.gate.running()),
            running_commands=self.broker.count("running"), queued_commands=self.broker.count("queued"),
            last_activity=self.last_busy, takt=dict(healthy=self.pod.healthy, why=self.pod.why, late=self.late),
            direct_commands=self.broker.direct, commands=self.broker.records[-20:]))

    def settled(self, waited):
        """能不能开始接任务。先等 takt 就绪，免得最早的几条测试绕过它；takt 被关掉就不等，等满了也照样接，但要写明。"""
        if self.pod.healthy or self.takt_off():
            return True
        if waited < READY:
            return False
        self.late = f"开位 {READY} 秒后 takt 仍没就绪：{self.pod.why}。先接任务，测试在原来的沙箱里直接跑"
        self.log("告警：" + self.late)
        return True

    def busy(self):
        return bool(self.gate.running() or self.gate.claiming or self.broker.commands)

    async def watch(self):
        """每半秒看一次。返回时要么没活了，要么到点了。"""
        written, opened, settled = 0, time.monotonic(), False
        while True:
            now = time.time()
            if self.busy():
                self.last_busy = now
            accept, reason, stop = self.seat.order(now, now - self.last_busy)
            if self.terms:
                accept, reason, stop = False, reason or "TERM", now
            if self.runner.returncode is not None and self.phase == "open":
                self.log(f"Runner 自己退出了，退出码 {self.runner.returncode}")
                accept, reason = False, "RUNNER_EXITED"
            if self.broker.stuck:
                accept, reason = False, reason or "RESIDUE"
            if reason and self.phase == "open":
                self.phase, self.reason, self.stop_at = "draining", reason, now
                self.log(f"停收新任务，开始收尾：{reason}")
            settled = settled or self.phase == "open" and self.settled(time.monotonic() - opened)
            self.accepting = accept and settled and self.phase == "open"
            self.deadline = stop
            self.gate.set(self.accepting)
            self.view.refresh()
            if now - written >= 2:
                self.write_status()
                written = now
            if self.phase == "draining" and (now >= stop or not self.busy()):
                return self.busy()
            await asyncio.sleep(0.5)

    # ---- 收 ----

    async def close(self, cut):
        """停的顺序：先切测试，再停 Runner，最后停 takt。全程不超过 12 秒。"""
        self.phase, self.was_cut = "cutting", cut
        self.stop_at = self.stop_at or time.time()
        self.gate.set(False)
        if hasattr(self, "broker"):
            self.broker.cut(TAKEN)
            await self.broker.stop(3)
        agents = self.tree.branch("agents")
        if self.runner is not None:
            cgroups.terminate(agents)
            end = time.monotonic() + 5
            while cgroups.populated(agents) and time.monotonic() < end:
                await asyncio.sleep(0.1)
        self.gate.cut()
        await self.gate.stop()
        await self.pod.stop()
        await asyncio.sleep(0.05)               # 刚起到一半的 takt 先起完，下面一起停；3.12 退出时取消起到一半的子进程会卡住
        for name in ("agents", "jobs", "takt"):
            cgroups.kill(self.tree.branch(name))
        if self.runner is not None:
            await self.runner.wait()
        end = time.monotonic() + 2
        while any(cgroups.populated(self.tree.branch(name)) for name in ("agents", "jobs", "takt")) \
                and time.monotonic() < end:
            await asyncio.sleep(0.05)
        left = {name: len(cgroups.members(self.tree.branch(name))) for name in ("agents", "jobs", "takt")}
        for name in left:
            cgroups.remove(self.tree.branch(name))
        for name in ("broker.sock",):
            (self.folder / name).unlink(missing_ok=True)
        shutil.rmtree(self.private, ignore_errors=True)
        return left

    def audit(self, steps, commands):
        routed = int(self.broker.note_counts["routed"])
        missed = int(self.broker.note_counts["missed"])
        takt_submitted = sum(1 for row in commands if row.get("takt_job") is not None)
        missed_reasons = list(dict.fromkeys(
            row["why"] for row in self.broker.notes if row.get("kind") == "missed" and row.get("why")
        ))[:5]
        step_finished = any(step.get("outcome") == "finished" for step in steps)
        if (routed > 0 or missed > 0) and takt_submitted == 0:
            verdict = "warn"
        elif missed > 0:
            verdict = "record"
        elif routed > 0:
            verdict = "ok"
        elif takt_submitted > 0:
            verdict = "legacy_ok"
        elif step_finished:
            verdict = "unreported"
        else:
            verdict = "none"
        return routed, missed, takt_submitted, verdict, missed_reasons

    def receipt(self, left, code):
        steps, commands = self.gate.receipts(), self.broker.records
        audit_err = None
        try:
            routed, missed, takt_submitted, verdict, missed_reasons = self.audit(steps, commands)
        except Exception as error:
            audit_err = f"测试统计异常：{type(error).__name__}"
            routed, missed, takt_submitted, verdict, missed_reasons = 0, 0, 0, "audit_error", []
        note = ROUTE_NOTES[verdict]
        formal = dict(
            hook_routed=routed,
            hook_missed=missed,
            takt_submitted=takt_submitted,
            test_route_verdict=verdict,
        )
        put(self.folder / "summary.json", dict(
            schema="devslot.summary/1", seat=self.seat.name, started_at=self.began, ended_at=time.time(),
            tasks=[dict(id=step["task_id"], started_at=step["claimed_at"], ended_at=step["ended_at"],
                        exit_code=None, cpu_ms=None, memory_peak=None) for step in steps],
            commands=commands, **formal, test_route_note=note), limit=RECEIPT_LIMIT)
        put(self.folder / "drain-receipt.json", dict(
            schema="devslot.drain/1", seat=self.seat.name, stop_requested_at=self.stop_at, stop_reason=self.reason,
            claims_closed_at=self.gate.closed_at, steps=steps, takt_late=self.late,
            commands=[{key: row[key] for key in ("takt_job", "started_at", "ended_at", "exit_code", "outcome")}
                      for row in commands],
            **formal,
            processes_left=sum(left.values()), cgroup_populated=bool(sum(left.values())), mounts_left=0,
            finished_at=time.time(), exit_code=code), limit=RECEIPT_LIMIT)
        try:
            if audit_err:
                self.log(audit_err)
            elif verdict == "warn" or missed > 0:
                self.log(note)
        except Exception:
            pass
        try:
            notes = list(self.broker.notes)
            put(self.folder / "hook-notes.json", dict(
                schema="devslot.hook-notes/1", seat=self.seat.name,
                routed=routed, missed=missed, takt_submitted=takt_submitted,
                test_route_verdict=verdict, test_route_note=note,
                missed_reasons=missed_reasons, kept=len(notes), notes=notes))
        except Exception as error:
            try:
                self.log(f"写诊断说明失败：{type(error).__name__}")
            except Exception:
                pass

    async def run(self):
        loop = asyncio.get_running_loop()
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            loop.add_signal_handler(number, self.term)
        code, cut = 0, False
        try:
            await self.start()
            cut = await self.watch()
        except (cgroups.NotContained, Unavailable) as error:
            self.log(f"没有开工：{error}")
            shutil.rmtree(self.private, ignore_errors=True)         # 什么都没起，只有自己的临时目录要收
            return 2
        except Exception:
            self.log("内部错误\n" + traceback.format_exc())
            code, self.reason = 1, self.reason or "ERROR"
            if not hasattr(self, "pod") or not hasattr(self, "gate") or not hasattr(self, "broker"):
                shutil.rmtree(self.private, ignore_errors=True)
                return 1
            cut = self.busy()
        left = await self.close(cut)
        # 3 只表示停的时候切断了任务。中途因内存或 takt 被停的单条测试记在 commands 里，不算在这里
        cut = cut or any(step["outcome"] == "cut" for step in self.gate.history)
        if not code:
            code = 4 if sum(left.values()) else 3 if cut else 0
        self.phase = "closed"
        self.write_status()
        self.receipt(left, code)
        self.log(f"已收尾，退出码 {code}，残留进程 {sum(left.values())} 个")
        return code
