#!/usr/bin/python3 -BS
"""开发 slot 的一键冒烟，在 @@REMOTE_NODE@@ 上跑。替身平台、替身 Runner，真的 takt、cgroup 和 bwrap。

    python3 -BS smoke.py 目录 线程 [all|cap|term] [结果目录名]

目录里要有 switch/、smoke/ 和 takt/takt；线程例如 5,7,8,10,17,19,20,22，可以是三组或四组物理核，单元的 CPU 上限跟着线程数走。
cap 只跑总量封顶：开位、并行、排空、退净。term 只跑直接 TERM，一个单元，50 秒硬停。
结果目录不许已经存在。里面 platform.jsonl 是替身平台收到每条完成记录时当场写的，和闸门的回执分开；SHA256SUMS 列全部文件。

不碰现役 Runner、@@DEVSLOT_OWNER@@、HTCondor 和 Docker。只起 devslot-smoke- 开头的临时单元，不做任何重载。
整机可用内存低于 40 GiB 立刻停。
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(sys.argv[1]).resolve()
SWITCH, SMOKE, WORK = BASE / "switch", BASE / "smoke", BASE / "work"
FLOOR = 40 << 20                # kB
LIVE = "@@REMOTE_RUNNER_SERVICE@@"
MODE = (sys.argv[3:] or ["all"])[0]
KEEP = BASE / (sys.argv[4:] or [f"run-{os.getpid()}"])[0]
results, notes = [], {}


def show(unit, *names):
    text = subprocess.run(["systemctl", "--user", "show", unit, *("-p" + name for name in names)],
                          capture_output=True, text=True).stdout
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def available():
    return next(int(line.split()[1]) for line in open("/proc/meminfo") if line.startswith("MemAvailable"))


def live_runner():
    value = show(LIVE, "MainPID", "ControlGroup")
    group = Path("/sys/fs/cgroup" + value["ControlGroup"])
    return dict(pid=value["MainPID"], memory=(group / "memory.max").read_text().strip(), cpu=(group / "cpu.max").read_text().strip())


def check(name, good, detail=None):
    results.append(dict(name=name, ok=bool(good), detail=detail))
    print(("过   " if good else "没过 ") + name + ("" if good and detail is None else f"  {json.dumps(detail, ensure_ascii=False)[:900]}"), flush=True)
    return good


class Platform:
    """替身平台：只有一个任务队列。收到的完成记录先落盘，再答复。"""

    def __init__(self, port=0):
        self.lock, self.queue, self.leased, self.done, self.claims, self.serial = threading.Lock(), [], {}, {}, [], 0
        KEEP.mkdir(exist_ok=True)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                status, value = outer.answer(self.path, body)
                raw = json.dumps(value).encode() if value is not None else b""
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_: None          # 收位时长轮询的那一头先断，正常
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, path, body):
        if path == "/runners/tasks/claim":
            end = time.time() + (2 if body.get("preflight") else 0)
            while True:
                with self.lock:
                    if self.queue and body.get("preflight"):
                        return 200, {"taskAvailable": True}
                    if self.queue:
                        task = self.queue.pop(0)
                        self.leased[task["id"]] = time.time()
                        self.claims.append((task["id"], time.time()))
                        return 200, {"task": task}
                if time.time() >= end:
                    return 204, None
                time.sleep(0.05)
        if path.endswith("/complete"):
            row, output, name = dict(body, at=time.time()), str(body.get("output")).encode(), path.split("/")[3]
            with self.lock, open(KEEP / "platform.jsonl", "a") as f:
                (KEEP / f"platform-{name}.txt").write_bytes(output)
                f.write(json.dumps(dict(task_id=name, at=row["at"], code=body.get("code"), output_bytes=len(output),
                                        output_sha256=hashlib.sha256(output).hexdigest(), answered=[200, {"ok": True}])) + "\n")
                f.flush()
                os.fsync(f.fileno())
                self.done[name] = row
        return 200, {"ok": True}

    def add(self, script, **files):
        with self.lock:
            self.serial += 1
            name = f"t{self.serial}"
            source = {path.name: path.read_text() for path in (SMOKE / "test_probe.py", SMOKE / "test_case.py", SMOKE / "step.py", SMOKE / "trigger.py")}
            self.queue.append(dict(id=name, script=script, files={**source, **files}))
        return name

    def wait(self, name, seconds=90):
        end = time.time() + seconds
        while time.time() < end:
            guard()
            if name in self.done:
                return self.done[name]
            time.sleep(0.05)
        raise TimeoutError(f"{name} 在 {seconds} 秒内没有结束")

    def rows(self, name, seconds=90):
        output = self.wait(name, seconds)["output"]
        found = [json.loads(line[2:]) for line in output.splitlines() if line.startswith("@@")]
        if not found:
            raise ValueError("步骤没有给出结果：" + output[-500:])
        return found


def stand_in(platform, seat, unit):
    """正式配置换上替身平台和替身 Runner，不带登录目录。"""
    config = json.loads((SWITCH / "devslot.json").read_text())
    config.update(platform="127.0.0.1:%d" % platform.server.server_port, gate_port=18191, seat=seat, seat_unit=unit)
    config["takt"]["program"] = str(BASE / "takt/takt")
    fake = SMOKE / "fake_runner.py"
    config["runner"].update(program=str(fake), digest="sha256:" + hashlib.sha256(fake.read_bytes()).hexdigest(),
                            state=str(WORK / "state/runner.json"), workspace=str(WORK / "ws"),
                            mounts=[one.replace("~/@@DEVSLOT_HOME_DIR@@/devslot/switch", str(SWITCH)) for one in
                                    config["runner"]["mounts"][1:]] + [str(fake)])
    for name in ("CODEX_HOME", "CLAUDE_CONFIG_DIR"):
        config["runner"]["environment"].pop(name)
    return config


def seal():
    (KEEP / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                                             for path in sorted(KEEP.iterdir()) if path.name != "SHA256SUMS"))


def step(word, command):
    return f"python3 step.py {word} {SWITCH / 'agent/hook.py'} '{command}'\n"


def guard():
    if stopped:
        raise SystemExit("已停：" + stopped[0])


stopped = []


class Slot:
    """一个临时单元，限额和正式的一样。"""

    every = []

    def __init__(self, platform, hard=540):
        Slot.every.append(self)
        number = len(Slot.every)
        self.unit, self.seat = f"devslot-smoke-{os.getpid()}-{number}.service", f"smoke-{number}"
        self.dir = WORK / f"seat{number}"
        (self.dir / "view").mkdir(parents=True)
        (self.dir / "io").mkdir()
        config = stand_in(platform, str(self.dir), self.unit)
        (WORK / "state").mkdir(exist_ok=True)
        (WORK / "state/runner.json").write_text("{}")
        self.config = self.dir / "config.json"
        self.config.write_text(json.dumps(config))
        self.threads = [int(one) for one in sys.argv[2].split(",")]
        now = time.time()
        self.value = dict(schema="@@NAMESPACE@@.lf-seat/1", seat=self.seat, state="OPEN", reason=None, cores=self.threads[:len(self.threads) // 2],
                          threads=self.threads, memory_mib=16384, slots=3, opened_at=now, accept_until=now + hard,
                          stop_at=now + hard, at=now)
        self.alive = True
        self.write()
        threading.Thread(target=self.refresh, daemon=True).start()
        limits = dict(Delegate="yes", MemoryMax="16G", MemorySwapMax="0", CPUQuota=f"{len(self.threads)}00%", TasksMax="2048",
                      CPUAffinity=",".join(map(str, self.threads)), KillMode="mixed", TimeoutStopSec="30",
                      OOMPolicy="continue", RuntimeMaxSec=str(hard), UMask="0077")
        self.process = subprocess.Popen(
            ["systemd-run", "--user", "--wait", "--collect", "--quiet", f"--unit={self.unit}",
             *(f"--property={key}={value}" for key, value in limits.items()),
             f"--property=StandardOutput=append:{self.dir}/log", f"--property=StandardError=append:{self.dir}/log",
             "/usr/bin/python3", "-IBS", str(SWITCH / "devslot.py"), "--config", str(self.config), "run", "--seat", self.seat])
        self.peak_memory, self.trials, self.group, self.cpu = 0, 0, None, []
        threading.Thread(target=self.watch, daemon=True).start()

    def write(self, **change):
        self.value.update(change, at=time.time())
        draft = self.dir / "view/.seat"
        draft.write_text(json.dumps(self.value))
        os.replace(draft, self.dir / "view/seat.json")

    def refresh(self):
        while self.alive:
            time.sleep(5)
            self.write()

    def watch(self):
        """每 0.2 秒看一次单元的总用量，和同时在跑的试跑数。"""
        last = None
        while self.process.poll() is None:
            try:
                if self.group is None:
                    path = show(self.unit, "ControlGroup").get("ControlGroup")
                    self.group = Path("/sys/fs/cgroup" + path) if path else None
                else:
                    self.peak_memory = max(self.peak_memory, int((self.group / "memory.current").read_text()))
                    used = int((self.group / "cpu.stat").read_text().split()[1])
                    now = time.time()
                    if last and now - last[1] >= 1:
                        self.cpu.append((used - last[0]) / (now - last[1]) / 1e6)
                    if not last or now - last[1] >= 1:
                        last = (used, now)
                    busy = [one for one in (self.group / "jobs").glob("*.scope") if (one / "cgroup.procs").read_text().strip()]
                    self.trials = max(self.trials, len(busy))
            except (OSError, ValueError, IndexError):
                pass
            time.sleep(0.2)

    def status(self):
        try:
            return json.loads((self.dir / "io/status.json").read_text())
        except (OSError, ValueError):
            return {}

    def until(self, test, seconds, what):
        end = time.time() + seconds
        while time.time() < end:
            guard()
            if self.process.poll() is not None:
                raise RuntimeError("单元提前退出：" + (self.dir / "log").read_text()[-1500:])
            if test(self.status()):
                return True
            time.sleep(0.1)
        raise TimeoutError(f"{what}：等了 {seconds} 秒。" + json.dumps(self.status(), ensure_ascii=False))

    def ended(self, seconds):
        self.process.wait(seconds)
        self.alive = False
        return self.process.returncode, json.loads((self.dir / "io/drain-receipt.json").read_text())

    def kill(self):
        self.alive = False
        subprocess.run(["systemctl", "--user", "kill", "--signal=KILL", self.unit], capture_output=True)


def watchdog(*_):
    while True:
        free = available()
        notes["host_free_min_kib"] = min(notes.get("host_free_min_kib", free), free)
        if free < FLOOR:
            stopped.append("整机可用内存低于 40 GiB")
            [slot.kill() for slot in Slot.every]
            return
        time.sleep(1)


def same(platform):
    direct, hooked = platform.rows(platform.add(step("direct", "python3 test_case.py") + step("hook", "python3 test_case.py")))
    clean = lambda text: "\n".join(line for line in text.splitlines() if not line.startswith("Ran "))
    check("一条测试走通：钩子改了命令，退出码、标准输出、标准错误都和直接跑一样",
          hooked["changed"] and direct["code"] == hooked["code"] == 1 and direct["out"] == hooked["out"]
          and clean(direct["err"]) == clean(hooked["err"]), dict(direct=direct, hooked=hooked))
    notes["submit_to_done_s"] = dict(direct=round(direct["seconds"], 3), takt=round(hooked["seconds"], 3))
    direct, hooked = (json.loads(row["out"]) for row in platform.rows(
        platform.add(step("direct", "python3 test_probe.py view") + step("hook", "python3 test_probe.py view"))))
    differ = {key: [direct[key], hooked[key]] for key in direct if direct[key] != hooked[key]}
    check("沙箱对照：挂载、用户、权限、命名空间、环境变量、限额逐项相同", not differ, differ or None)
    (WORK / "view.json").write_text(json.dumps(dict(direct=direct, takt=hooked), ensure_ascii=False, indent=1))


def escapes(platform):
    row = platform.rows(platform.add(step("hook", "python3 test_probe.py escape")))[0]
    found = json.loads(row["out"]) if row["out"] else {"没有输出": row["err"][-600:]}
    check("反向测试：连不到 Docker、D-Bus、systemd 和 takt，出不了自己的 cgroup", found and not any(found.values()),
          {key: value for key, value in found.items() if value} or f"{len(found)} 项都不通")


def parallel(platform, slot):
    names = [platform.add(step("hook", "python3 test_probe.py burn 14 6")) for _ in range(4)]
    rows = [json.loads(platform.rows(name)[0]["out"]) for name in names]
    claimed = dict(platform.claims)
    first = min(platform.done[name]["at"] for name in names[:3])
    check("第四个任务等到有空位才被领走", claimed[names[3]] >= first - 0.5, round(claimed[names[3]] - first, 2))
    check("每条试跑 4 核、6 GiB、无 swap", all((row["memory.max"], row["memory.swap.max"], row["cpu.max"]) == (
        str(6 << 30), "0", "400000 100000") for row in rows), rows)
    most = len(slot.threads)
    check(f"并行时总 CPU 超过单条的 4、不超过 {most} 个线程，至少两条同时跑", 4.4 < max(slot.cpu) <= most + 0.2 and slot.trials >= 2,
          dict(cpu_max=round(max(slot.cpu), 2), trials=slot.trials))


def memory(platform, slot):
    big = platform.add(step("hook", "python3 test_probe.py grow 7000 3 5"))
    calm = platform.add(step("hook", "python3 test_probe.py burn 10 1"))
    big, calm = platform.rows(big)[0], platform.rows(calm)[0]
    check("一条超过 6 GiB 只停它自己", big["code"] == 137 and "内存超过单条上限" in big["err"] and calm["code"] == 0,
          dict(big=[big["code"], big["err"][-200:]], calm=calm["code"]))
    names = [platform.add(step("hook", "python3 test_probe.py grow 5200 8 12") + "echo @@$(wc -c < starts.txt)\n") for _ in range(3)]
    rows = [platform.rows(name, 240) for name in names]
    codes = sorted(row["code"] for row, _ in rows)
    check("三条合起来超过总量时，至少一条跑完，被停的给 75 并写明，没有一条被重复执行",
          codes[0] == 0 and set(codes) <= {0, 75} and all(starts == 1 for _, starts in rows)
          and all("没有测试结论" in row["err"] for row, _ in rows if row["code"] == 75),
          dict(codes=codes, starts=[starts for _, starts in rows], err=[row["err"][-200:] for row, _ in rows]))
    check("整个单元的内存没有超过 16 GiB", 0 < slot.peak_memory <= 16 << 30, round(slot.peak_memory / (1 << 30), 2))


def triggers(platform, cli):
    """真的 Claude 和 Codex，接本机假模型。不用任何登录。"""
    row = platform.rows(platform.add(
        f"python3 trigger.py {cli} \"$(command -v {cli})\" {SWITCH / 'agent/hook.py'} 'python3 test_case.py'"), 120)[0]
    got = json.dumps(row["model_got"], ensure_ascii=False)
    (KEEP / f"trigger-{cli}.json").write_text(json.dumps(row, ensure_ascii=False, indent=1))
    check(f"{row['version']} 触发钩子，改写被采用，原结果回到模型",
          row["hook"] and "devslot_run.py" in json.dumps(row["hook"][0]["answered"]) and "FAILED (failures=1)" in got
          and "直接运行" not in got, None if row["hook"] else row["error"])


def outer_layer(platform):
    """同样的步骤沙箱参数，在开发位外面和里面各看一次，列出多挡了什么。"""
    sys.path.insert(0, str(SWITCH))
    from supervisor import runner_environment
    config = json.loads((WORK / "seat1/config.json").read_text())
    home = str(Path.home())
    config["runner"]["state"] = str(WORK / "outside.json")          # 名单另写一份，不碰正在用的
    env = {key: value.replace("~/", home + "/") for key, value in runner_environment(config).items()}
    root = WORK / "outside"
    root.mkdir()
    shutil.copy(SMOKE / "test_probe.py", root)
    text = (SMOKE / "fake_runner.py").read_text()
    space = {"shutil": shutil}
    exec(text[text.index("def sandbox"):text.index("def step")], space)
    os.environ["PATH"] = env["PATH"]
    seen = subprocess.run([*space["sandbox"](str(root)), "/bin/bash", "-c", "python3 test_probe.py view"], env=env, text=True,
                          capture_output=True, stdin=subprocess.DEVNULL)
    outside = json.loads(seen.stdout)
    inside = json.loads((WORK / "view.json").read_text())["direct"]
    points = [{" ".join(line.split()[2:4]) for line in one["mounts"]} for one in (outside, inside)]
    notes["outer_layer"] = dict(only_outside=sorted(points[0] - points[1]), only_inside=sorted(points[1] - points[0]),
                                other={key: [outside[key], inside[key]] for key in outside
                                       if key not in ("mounts", "namespaces", "cwd") and outside[key] != inside[key]})
    check("开发位里外的步骤沙箱已对照，差别记在结果里", True)


def takt_down(platform, slot):
    running = platform.add(step("hook", "python3 test_probe.py burn 8 1"))
    slot.until(lambda now: now.get("running_commands") == 1, 30, "等试跑开始")
    (slot.group / "takt/cgroup.kill").write_text("1")
    row = platform.rows(running)[0]
    check("takt 中途死掉，在跑的测试给 75，不重跑也不改直跑", row["code"] == 75 and "takt 中途断开" in row["err"]
          and "直接运行" not in row["err"], [row["code"], row["err"][-200:]])
    slot.until(lambda now: now["takt"]["healthy"], 60, "等 takt 自己恢复")
    subprocess.run([sys.executable, "-IBS", SWITCH / "devslot.py", "takt", "off"], check=True, stdout=subprocess.DEVNULL)
    slot.until(lambda now: not now["takt"]["healthy"], 20, "等 takt 关掉")
    row = platform.rows(platform.add(step("hook", "python3 test_case.py")))[0]
    check("takt 关掉后退回原沙箱，并在输出里写明", row["code"] == 1 and "改在原来的沙箱里直接运行" in row["err"], row["err"][:200])
    subprocess.run([sys.executable, "-IBS", SWITCH / "devslot.py", "takt", "on"], check=True, stdout=subprocess.DEVNULL)
    slot.until(lambda now: now["takt"]["healthy"], 60, "等 takt 恢复")
    row = platform.rows(platform.add(step("hook", "python3 test_case.py")))[0]
    check("takt 重新打开后恢复排队", row["code"] == 1 and "直接运行" not in row["err"], row["err"][:200])


def leftovers(platform, slot):
    name = platform.add(step("hook", "python3 test_probe.py background") + "sleep 4; echo @@$(ls late.txt | wc -l)\n")
    row, late = platform.rows(name)
    check("测试留下的后台进程能写完结果，和原沙箱一样，并写明", row["code"] == 0 and late == 1 and "还有" in row["err"], row["err"][:200])
    check("步骤结束后，留下的后台进程没了，用量也结清了",
          slot.until(lambda now: now.get("commands") and all(one["usage_final"] for one in now["commands"]), 15, "等后台进程退"))


def gone(slot, code, receipt, expected):
    time.sleep(0.5)
    group = slot.group
    left = dict(unit=show(slot.unit, "ActiveState").get("ActiveState"), group=group.exists(),
                folders=[path for path in os.listdir("/tmp") if path.startswith("devslot-")],
                sockets=[path.name for path in (slot.dir / "io").glob("*.sock")])
    check(f"退出码 {expected}，回执票号对得上，单元、cgroup 和临时目录都没了",
          code == expected == receipt["exit_code"] and receipt["seat"] == slot.seat and receipt["processes_left"] == 0
          and not group.exists() and not left["folders"] and not left["sockets"], dict(code=code, left=left, receipt=receipt))


def drain(platform, slot):
    running = platform.add(step("hook", "python3 test_probe.py burn 8 1"))
    slot.until(lambda now: now.get("running_commands") == 1, 30, "等试跑开始")
    slot.write(state="DRAINING", reason="MEMORY", stop_at=time.time() + 60)
    asked = time.time()
    slot.until(lambda now: now.get("phase") == "draining" and not now["accepting"], 5, "等停收")
    late = platform.add("true")
    code, receipt = slot.ended(60)
    check("停收后在跑的跑完，新任务一个没领", platform.rows(running)[0]["code"] == 0 and late not in platform.leased,
          dict(seconds=round(time.time() - asked, 1)))
    platform.queue.clear()
    gone(slot, code, receipt, 0)


def heard():
    """平台那一侧自己写的完成记录，一条一行。"""
    path = KEEP / "platform.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def aligned(steps):
    """逐条比：回执记成结束的，平台那一侧的文件里必须有它，而且收到在先。其余的只能是中断。返回 (对不对得上, 逐条)。"""
    have = {row["task_id"]: row for row in heard()}
    rows = [dict(task_id=step["task_id"], receipt=step["outcome"], receipt_at=step["ended_at"],
                 platform_at=have.get(step["task_id"], {}).get("at")) for step in steps]
    (KEEP / "aligned.json").write_text(json.dumps(rows, indent=1))
    return bool(rows) and all(row["receipt"] == "cut" or (row["receipt"] == "finished" and row["platform_at"] and row["platform_at"] <= row["receipt_at"])
                              for row in rows), rows


def term(platform, hard=120):
    slot = Slot(platform, hard)
    opened = time.time()
    slot.until(lambda now: now.get("takt", {}).get("healthy") and now["accepting"], 40, "等第二次开位")
    notes["open_to_ready_s"] = round(time.time() - opened, 1)
    for _ in range(3):
        platform.add(step("hook", "python3 test_probe.py burn 100 4"))
    slot.until(lambda now: now.get("running_commands", 0) >= 2, 60, "等试跑开始")
    asked = time.time()
    subprocess.run(["systemctl", "--user", "kill", "--kill-whom=main", "--signal=TERM", slot.unit], check=True)
    code, receipt = slot.ended(30)
    took = time.time() - asked
    outputs = [path.read_text() for path in (WORK / "ws").glob("*/output.txt")]
    check("直接来 TERM，12 秒内写完回执退出", took <= 12, round(took, 1))
    good, rows = aligned(receipt["steps"])
    check("被切断的测试都记成中断并给 75；步骤要么中断，要么平台自己的记录里有它",
          good and {(row["outcome"], row["exit_code"]) for row in receipt["commands"]} == {("cut", 75)},
          dict(steps=rows, commands=receipt["commands"]))
    said = [json.loads(line[2:]) for text in outputs for line in text.splitlines() if line.startswith("@@")]
    check("被切断的测试看到 75 和“没有测试结论”", any(row.get("code") == 75 and "没有测试结论" in row["err"] for row in said if "err" in row))
    gone(slot, code, receipt, 3)


def together(*tests):
    """每组里的几项同时跑。一项出错只记它自己。"""
    def one(test, *given):
        try:
            test(*given)
        except (TimeoutError, ValueError, KeyError, OSError, RuntimeError) as error:
            check(test.__name__, False, f"{type(error).__name__}：{error}")
    jobs = [threading.Thread(target=one, args=test) for test in tests]
    [job.start() for job in jobs]
    [job.join() for job in jobs]
    guard()


def misplaced():
    """放进别的单元，或单元没有委派时，什么都不动就退出。"""
    good = True
    for number, (delegate, wanted, name) in enumerate((("yes", "lf-dev-seat.service", "放错单元"), ("no", None, "单元没有委派")), 1):
        unit = f"devslot-smoke-{os.getpid()}-wrong{number}.service"
        code = ("import sys; sys.path.insert(0, %r); import cgroups; t = cgroups.Tree(); b = sorted(p.name for p in t.root.iterdir())\n"
                "try: t.verify(16384, 8, %r); print('没拦住')\n"
                "except cgroups.NotContained as e: print('拦住', e, b == sorted(p.name for p in t.root.iterdir()), t.read('cgroup.procs').split())"
                ) % (str(SWITCH), wanted or unit)
        text = subprocess.run(["systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet", f"--unit={unit}",
                               f"--property=Delegate={delegate}", "--property=MemoryMax=256M", "--property=MemorySwapMax=0",
                               "--property=CPUQuota=100%", "--property=TasksMax=64", "/usr/bin/python3", "-IBSc", code],
                              capture_output=True, text=True, timeout=30).stdout
        good = check(f"{name}时原样退出", text.startswith("拦住") and "True" in text, text[:300]) and good
    return good


def main():
    free = available()
    if free < (56 << 20):
        raise SystemExit(f"整机可用内存只有 {free >> 20} GiB，不开始")
    KEEP.mkdir()
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir()
    runner, began = live_runner(), time.time()
    (SWITCH / "takt.off").unlink(missing_ok=True)
    threading.Thread(target=watchdog, daemon=True).start()
    platform = Platform()
    try:
        if MODE == "term":
            term(platform, 50)
            return 0 if all(row["ok"] for row in results) else 1
        if not misplaced():
            return 1
        slot = Slot(platform)
        slot.until(lambda now: now.get("takt", {}).get("healthy") and now["accepting"], 40, "等开位")
        if MODE == "cap":
            together((parallel, platform, slot))
            drain(platform, slot)
            return 0 if all(row["ok"] for row in results) else 1
        together((same, platform), (escapes, platform), (leftovers, platform, slot))      # 互不影响的一起跑
        together((parallel, platform, slot))
        together((memory, platform, slot))
        together((takt_down, platform, slot))
        together((triggers, platform, "claude"), (triggers, platform, "codex"), (outer_layer, platform))
        drain(platform, slot)
        term(platform)
    except SystemExit:
        raise
    except Exception:
        check("冒烟中断", False, traceback.format_exc()[-1500:])
    finally:
        [slot.kill() for slot in Slot.every if slot.process.poll() is None]
        check("现役 Runner 的进程号、内存和 CPU 上限没变", runner == live_runner(), dict(before=runner, after=live_runner()))
        notes.update(threads=sys.argv[2], began=began, ended=time.time(), disk_mib=sum(
            path.stat().st_size for path in BASE.rglob("*") if path.is_file()) >> 20)
        (KEEP / "result.json").write_text(json.dumps(dict(mode=MODE, results=results, notes=notes), ensure_ascii=False, indent=1))
        for slot in Slot.every:
            for path in (slot.dir / "log", slot.dir / "io/drain-receipt.json", slot.dir / "io/runner.log"):
                if path.exists():
                    shutil.copy(path, KEEP / f"{slot.seat}-{path.name}")
        for path in (*WORK.glob("ws/*/output.txt"), *WORK.glob("view.json")):
            shutil.copy(path, KEEP / (f"{path.parent.name}-output.txt" if path.name == "output.txt" else path.name))
        seal()
        print(json.dumps(notes, ensure_ascii=False))
        print("全部通过" if all(row["ok"] for row in results) else "有没过的")
    return 0 if all(row["ok"] for row in results) else 1


if __name__ == "__main__":
    sys.exit(main())
