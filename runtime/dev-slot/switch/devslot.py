#!/usr/bin/python3 -IBS
"""开发 slot 的开关。

    devslot.py run --seat 票号       由 HTCondor 长票起，前台运行到位子被收回
    devslot.py open | status | close  没有票时自己开位、看状态、收位
    devslot.py takt on | off          只开关 takt；关掉后测试退回原来的步骤沙箱
    devslot.py watch                  常驻：有活时向现场申请开位
    devslot.py register               首次登记专用 Runner，绑定码从标准输入读
    devslot.py watcher on | off | state  交接时打开、退回时关掉看门服务；state 退出 0 表示在跑
    devslot.py takt fetch | check | drop  下载固定版本的 takt 并核摘要；check 只核，drop 保留程序
    devslot.py runner put | check | drop  从标准输入放专用 Runner 的程序，摘要不对不放，drop 保留程序
    devslot.py check                  核对开位要用的全部程序，含专用 Runner，不启动任何东西

退出码：0 正常；1 内部错误；2 条件不满足，什么都没起；3 按时退了但有任务被中断；4 有残留。
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import argparse  # noqa: E402
import asyncio  # noqa: E402
import contextlib  # noqa: E402
import fcntl  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import pwd  # noqa: E402
import http.client  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import urllib.request  # noqa: E402

UNIT, WATCH_UNIT = "devslot-slot.service", "devslot-watch.service"
WATCH_LIMITS = {"MemoryMax": str(128 << 20), "MemorySwapMax": "0", "CPUQuotaPerSecUSec": "200ms", "TasksMax": "16",
                "DropInPaths": ""}


def say(text):
    print(text, flush=True)


def wrong_files(folder=HERE):
    """和 MANIFEST.sha256 对不上的文件。"""
    bad = []
    for line in (folder / "MANIFEST.sha256").read_text().splitlines():
        digest, _, name = line.partition("  ")
        path = folder / name
        if not path.is_file() or digest_of(path) != digest:
            bad.append(name)
    return bad


def expand(value, home):
    if isinstance(value, dict):
        return {key: expand(item, home) for key, item in value.items()}
    if isinstance(value, list):
        return [expand(item, home) for item in value]
    return value.replace("~/", home + "/") if isinstance(value, str) else value


def configuration(path=None):
    home = pwd.getpwuid(os.getuid()).pw_dir
    os.environ.setdefault("HOME", home)
    return expand(json.loads(Path(path or HERE / "devslot.json").read_text()), home)


@contextlib.contextmanager
def only_one(config):
    """同一个 Runner 身份同一时刻只许一处在用。拿不到锁就不起。"""
    folder = Path(config["runner"]["state"]).parent
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle = os.open(folder / "devslot.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(handle)


def missing_takt(config):
    """安装时就该在的：takt 和 bwrap。"""
    program = Path(config["takt"]["program"])
    wrong = ["没有 " + str(path) for path in (program, "/usr/bin/bwrap") if not os.path.isfile(path)]
    if program.is_file() and digest_of(program) != config["takt"]["digest"]:
        wrong.append("takt 程序的摘要和固定的不符")
    return wrong


def missing(config, registered=True):
    """起之前必须在、而且必须对的东西。返回哪几样不对。专用 Runner 和 takt 分开放，所以开位、登记和交接时才一起核。"""
    runner = config["runner"]
    lack = ["没有 " + path for path in [runner["program"]] + [runner["state"]] * registered if not os.path.isfile(path)]
    wrong = missing_takt(config) + lack
    wrong += ["步骤要用的不在：" + path for path in runner["mounts"] if path != runner["program"] and not os.path.exists(path)]
    return wrong + wrong_runner(runner)


def wrong_runner(runner):
    wrong, program = [], Path(runner["program"])
    if program.is_file():
        # 不认这个开关的 Runner 会自己刷新登录，和现役 Runner 抢，所以不许起
        if runner["must_know"].encode() not in program.read_bytes():
            wrong.append("Runner 程序不认 " + runner["must_know"])
        if digest_of(program) != runner["digest"]:
            wrong.append("Runner 程序的摘要和固定的不符")
    return wrong


def run(config, args):
    import cgroups
    from supervisor import Alone, Seat, Supervisor
    try:
        lack = missing(config)
        if lack:
            raise cgroups.NotContained("、".join(lack))
        if args.seat:
            base = Path(config["seat"])
            seat, folder = Seat(base / "view" / "seat.json", args.seat, config["seat_unit"]), base / "io"
        else:
            folder = Path(config["run"])
            seat = Alone(config["alone"], args.max_seconds, folder / "stop", UNIT)
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            (folder / "stop").unlink(missing_ok=True)
        Path(config["runner"]["workspace"]).mkdir(parents=True, exist_ok=True, mode=0o700)
        with only_one(config):
            return asyncio.run(Supervisor(config, seat, cgroups.Tree(), folder).run())
    except (OSError, ValueError, KeyError, cgroups.NotContained) as error:
        say(f"没有开工：{error}")
        return 2


def active(unit=UNIT):
    return subprocess.run(["systemctl", "--user", "is-active", "--quiet", unit]).returncode == 0


def start(config, args):
    alone = config["alone"]
    if active():
        say("已经开着")
        return 2
    with open("/proc/meminfo") as f:
        free = next(int(line.split()[1]) // 1024 for line in f if line.startswith("MemAvailable"))
    if free < alone["host_free_mib"]:
        say(f"整机可用内存只有 {free} MiB，不开")
        return 2
    limits = dict(Delegate="yes", MemoryMax=f"{alone['memory_mib']}M", MemorySwapMax="0", TasksMax="2048",
                  CPUQuota=f"{len(alone['threads'])}00%", CPUAffinity=",".join(map(str, alone["threads"])),
                  KillMode="mixed", TimeoutStopSec="30", OOMPolicy="continue",
                  RuntimeMaxSec=str(alone["seconds"] + 60))
    words = ["systemd-run", "--user", "--collect", f"--unit={UNIT}", "--description=开发 slot"]
    words += [f"--property={key}={value}" for key, value in limits.items()]
    tail = ["--config", args.config] if args.config else []
    return subprocess.run([*words, "/usr/bin/python3", "-IBS", str(HERE / "devslot.py"), *tail, "run"]).returncode


def status(config, _args):
    try:
        value = json.loads((Path(config["run"]) / "status.json").read_text())
    except (OSError, ValueError):
        value = {}
    value["unit_active"] = active()
    value["takt_off"] = (HERE / "takt.off").exists()
    say(json.dumps(value, ensure_ascii=False, indent=1))
    return 0


def close(config, args):
    """先请它收尾，到点再切断。只找这一个单元。"""
    if not active():
        say("没有开着")
        return 0
    (Path(config["run"]) / "stop").write_text(str(args.wait))
    end = time.monotonic() + args.wait
    while active() and time.monotonic() < end:
        time.sleep(1)
    if active():
        subprocess.run(["systemctl", "--user", "stop", UNIT], check=True)
    receipt = json.loads((Path(config["run"]) / "drain-receipt.json").read_text())
    say(f"已收位，退出码 {receipt['exit_code']}，残留进程 {receipt['processes_left']} 个")
    return receipt["exit_code"]


def takt(config, args):
    flag, program = HERE / "takt.off", Path(config["takt"]["program"])
    if args.word == "fetch":
        return fetch(config["takt"], program)
    if args.word == "check":
        wrong = missing_takt(config)
        say("、".join(wrong) or "takt 文件齐全，摘要相符")
        return 2 if wrong else 0
    if args.word == "drop":
        if active() or active(config["seat_unit"]):
            say("开发位还开着，不删 takt")
            return 2
        say("保留程序及同目录文件")
        return 0
    if args.word == "off":
        flag.touch(mode=0o600)
    else:
        flag.unlink(missing_ok=True)
    say("takt 已" + ("关掉，测试退回原来的步骤沙箱" if args.word == "off" else "打开"))
    return 0


def digest_of(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(pin, program):
    """已经有对的就不下载。压缩包和程序两道摘要都对才放进去。"""
    if os.path.lexists(program):
        if program.is_symlink() or not program.is_file() or digest_of(program) != pin["digest"]:
            say("已有的 takt 文件或摘要不对，保留原件")
            return 2
        say("takt 已经在，摘要相符")
        return 0
    program.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=program.parent) as folder:
        archive = Path(folder) / "takt.tar.gz"
        for attempt in range(2):
            try:
                with urllib.request.urlopen(pin["source"], timeout=60) as answer:
                    content = answer.read(1 << 27)
                break
            except (OSError, http.client.HTTPException):
                if attempt:
                    say("两次均未取到 takt 压缩包，没有安装")
                    return 2
        archive.write_bytes(content)
        if digest_of(archive) != pin["archive"]:
            say("takt 压缩包的摘要不对，没有安装")
            return 2
        with tarfile.open(archive) as packed:
            member = next(one for one in packed if one.isfile() and Path(one.name).name == "takt")
            draft = Path(folder) / "takt"
            draft.write_bytes(packed.extractfile(member).read())
        if digest_of(draft) != pin["digest"]:
            say("takt 程序的摘要不对，没有安装")
            return 2
        draft.chmod(0o700)
        os.link(draft, program)  # Refuse a concurrent placement, even after the download.
    say("takt 已放好，摘要相符")
    return 0


def runner(config, args):
    """专用 Runner 的程序。放之前先核摘要，开位还开着时不换也不删。"""
    program = Path(config["runner"]["program"])
    if args.word == "check":
        wrong = wrong_runner(config["runner"]) if program.is_file() else ["没有 " + str(program)]
        say("、".join(wrong) or "Runner 程序在，摘要相符")
        return 2 if wrong else 0
    if active() or active(config["seat_unit"]):
        say("开发位还开着，不动 Runner 程序")
        return 2
    if args.word == "drop":
        say("保留程序及同目录文件")
        return 0
    if os.path.lexists(program):
        if program.is_symlink() or not program.is_file() or wrong_runner(config["runner"]):
            say("已有的 Runner 程序或摘要不对，保留原件")
            return 2
        say("Runner 程序已在，摘要相符")
        return 0
    program.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=program.parent) as folder:
        draft = Path(folder) / "runner"
        draft.write_bytes(sys.stdin.buffer.read(1 << 27))
        wrong = wrong_runner(dict(config["runner"], program=str(draft)))
        if wrong:
            say("、".join(wrong) + "，没有放")
            return 2
        draft.chmod(0o700)
        os.link(draft, program)
    say("Runner 程序已放好，摘要相符")
    return 0


def watcher(config, args):
    """打开前先核专用 Runner 和登记，不齐就不接单。只用 start 和 stop。不许重载：重载会把现役 Runner 的内存上限改回旧值，也包括 enable 自带的那次。"""
    wrong = missing(config) if args.word == "on" else []
    if wrong:
        say("没有打开看门服务：" + "、".join(wrong))
        return 2
    if args.word == "on" and not active(WATCH_UNIT):
        subprocess.run(["systemctl", "--user", "start", WATCH_UNIT], check=True)
        wrong = unlike(WATCH_UNIT, WATCH_LIMITS)
        if wrong:
            subprocess.run(["systemctl", "--user", "stop", WATCH_UNIT])
            say("看门服务的限额和文件写的不一样，已停掉：" + "、".join(wrong))
            return 1
    elif args.word == "off":
        subprocess.run(["systemctl", "--user", "stop", WATCH_UNIT])
    return 0 if active(WATCH_UNIT) == (args.word != "off") else 1


def unlike(unit, limits):
    """单元实际生效的值里，和应有的不一样的。"""
    shown = subprocess.run(["systemctl", "--user", "show", unit, *(f"--property={name}" for name in limits)],
                           capture_output=True, text=True).stdout
    have = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    return [f"{name}={have.get(name)}" for name, value in limits.items() if have.get(name) != value]


def watch(config, _args):
    from watch import Watch
    Watch(config, say).loop()


def register(config, _args):
    """登记只走一次。闸门关着，所以这段时间 Runner 领不到任何活。"""
    from gate import Gate
    from supervisor import runner_argv, runner_environment
    state = Path(config["runner"]["state"])
    code = sys.stdin.readline().strip()

    async def go(private):
        host, port = config["platform"].rsplit(":", 1)
        gate = Gate((host, int(port)), config["gate_port"], 0, say)
        await gate.start()
        env = {**runner_environment(config), config["runner"].get("bootstrap_token_env", "@@RUNNER_BOOTSTRAP_ENV@@"): code}
        process = await asyncio.create_subprocess_exec(
            *runner_argv(config, None, private, gate.port, config["alone"]["slots"], ["-register-only"]), env=env,
            stdin=asyncio.subprocess.DEVNULL, start_new_session=True)
        try:
            await asyncio.wait_for(process.wait(), 90)
        except asyncio.TimeoutError:
            os.killpg(process.pid, signal.SIGKILL)
            await process.wait()
        await gate.stop()
        return process.returncode == 0 and state.exists()

    wrong = missing(config, registered=False)
    if wrong:
        say("没有登记：" + "、".join(wrong))
        return 2
    with only_one(config):
        if state.exists() and not code:
            say("已经登记过")
            return 0
        Path(config["runner"]["workspace"]).mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(prefix="devslot-") as private:
            good = asyncio.run(go(private))
    if not good:
        say("登记没有成功")
        return 1
    say("登记完成，Runner 编号 " + json.loads(state.read_text())["runnerId"])
    return 0


def check(config, _args):
    wrong = missing(config, registered=False)
    say("、".join(wrong) or "文件齐全，摘要相符")
    return 2 if wrong else 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config")
    words = parser.add_subparsers(dest="word", required=True)
    one = words.add_parser("run")
    one.add_argument("--seat")
    one.add_argument("--max-seconds", type=int)
    for name in ("open", "status", "watch", "register", "check"):
        words.add_parser(name)
    words.add_parser("close").add_argument("--wait", type=int, default=540)
    words.add_parser("takt").add_argument("switch", choices=("on", "off", "fetch", "check", "drop"))
    words.add_parser("runner").add_argument("switch", choices=("put", "check", "drop"))
    words.add_parser("watcher").add_argument("switch", choices=("on", "off", "state"))
    args = parser.parse_args(argv)
    os.umask(0o077)
    bad = wrong_files()
    if bad:
        say("这些文件和清单对不上，不启动：" + "、".join(bad))
        return 2
    action = args.word
    if action in ("takt", "runner", "watcher"):
        args.word = args.switch
    actions = dict(run=run, open=start, status=status, close=close, takt=takt, watch=watch, watcher=watcher, runner=runner,
                   register=register, check=check)
    return actions[action](configuration(args.config), args) or 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
