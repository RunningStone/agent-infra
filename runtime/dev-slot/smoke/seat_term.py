#!/usr/bin/python3 -BS
"""和看守进程合跑一次：平台和 Runner 是替身，席位、网络名单、takt、cgroup 和 bwrap 是真的。

    seat_term.py serve 目录 线程 结果目录名 端口 单元名      在席位外面跑：写好配置，起替身平台，放三个步骤，直到收到 TERM
    seat_term.py judge 目录 线程 结果目录名 io目录 退出码 写DRAINING的时刻 退出的时刻      判定，全过退出 0

配置写在 目录/term-work/config.json。网络和命令行怎么探、怎么判，都用看守那一侧的 nodeb_net_trial.py，不另写一份，跑之前把它放到 目录/net/。
t1 试网络名单，再经 takt 跑一条三十秒的测试；t2、t3 让 Claude、Codex 各用占位凭据向真地址发一次，再各经 takt 跑一条短测试。
t2、t3 报完而 t1 的测试还在跑时，结果目录里出现 ready。看到它再写 DRAINING，然后给本进程一次 USR1：它会再放一个不许被领走的任务。
"""
import importlib
import json
import os
import shutil
import signal
import sys
import time
import traceback
import types
from pathlib import Path

word, base, threads, keep, *rest = sys.argv[1:]
sys.argv = ["smoke.py", base, threads, "joint", keep]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import smoke  # noqa: E402

smoke.WORK, NET = smoke.BASE / "term-work", smoke.BASE / "net/nodeb_net_trial.py"

LONG = """import time
open("started", "a").write("1")
end = time.time() + 30
while time.time() < end:
    pass
print("跑完了")
"""
PROBE = '''"""在步骤沙箱里跑。先确认看不到登录，再探一样东西，打印一行 JSON。"""
import json, socket, sys, types
sys.modules["nodeb_trial"] = types.ModuleType("nodeb_trial")      # 那个文件只在席位外面用得到它
import nodeb_net_trial as net
from pathlib import Path
out = {"logins": net.logins()}
if sys.argv[1] == "net":
    out.update(hosts=Path("/etc/hosts").read_text().splitlines(), interfaces=[name for _, name in socket.if_nameindex()])
    out["open"] = {f"{n}:{p}": net.answer(n, p, path) for (n, p), path in zip(net.ALLOW, ("/healthz", "/v1/models", "/backend-api/codex/models"))}
    out["closed"] = {name: net.closed(name) for name in net.CLOSED}
    out["numeric"] = {address: net.numeric(address) for address in ("192.0.2.1", "1.1.1.1")}
elif not out["logins"]:
    net.program(sys.argv[1], out)
print("@@" + json.dumps(out))
'''


def serve(port, unit):
    if smoke.KEEP.exists():
        raise SystemExit("结果目录已经存在，不覆盖")
    shutil.rmtree(smoke.WORK, ignore_errors=True)
    for name in ("state", "ws"):
        (smoke.WORK / name).mkdir(parents=True)
    (smoke.WORK / "state/runner.json").write_text("{}")
    platform = smoke.Platform(int(port))
    (smoke.WORK / "config.json").write_text(json.dumps(smoke.stand_in(platform, "/run/lf-seat", unit), indent=1))
    files = {"joint_probe.py": PROBE, "nodeb_net_trial.py": NET.read_text(), "test_long.py": LONG}
    platform.add("python3 joint_probe.py net\n" + smoke.step("hook", "python3 test_long.py"), **files)
    for name in ("claude", "codex"):
        platform.add(f"python3 joint_probe.py {name}\n" + smoke.step("hook", "python3 test_case.py"), **files)
    late, stop = [], []
    signal.signal(signal.SIGUSR1, lambda *_: late.append(1))
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    print("替身平台已起，三个步骤在等", flush=True)
    while not stop:
        time.sleep(0.05)
        if late:
            late.clear()
            platform.add("true")
        if {"t2", "t3"} <= set(platform.done) and "t1" not in platform.done and (smoke.WORK / "ws/t1/started").exists():
            (smoke.KEEP / "ready").touch()
    (smoke.KEEP / "platform-claims.json").write_text(json.dumps(dict(
        claims=[dict(task_id=name, at=at) for name, at in platform.claims], waiting=[task["id"] for task in platform.queue])))
    os._exit(0)


def judge(io, code, asked, ended):
    """哪一条判不下去都记成没过，已经判了的和原件照样封存。"""
    try:
        weigh(io, code, asked, ended)
    except Exception:
        smoke.check("判定走到底", False, traceback.format_exc()[-1500:])
    finally:
        (smoke.KEEP / "result.json").write_text(json.dumps(dict(mode="joint", results=smoke.results), ensure_ascii=False, indent=1))
        smoke.seal()
    return 0 if all(row["ok"] for row in smoke.results) else 1


def weigh(io, code, asked, ended):
    check, names = smoke.check, ["t1", "t2", "t3"]
    sys.modules["nodeb_trial"] = types.ModuleType("nodeb_trial")
    sys.path.insert(0, str(NET.parent))
    net = importlib.import_module(NET.stem)
    receipt = json.loads((Path(io) / "drain-receipt.json").read_text())
    shutil.copy(Path(io) / "drain-receipt.json", smoke.KEEP / "seat-drain-receipt.json")
    asks, book = json.loads((smoke.KEEP / "platform-claims.json").read_text()), smoke.heard()
    good, rows = smoke.aligned(receipt["steps"])
    check("三条任务各领一次、各报一次", sorted(row["task_id"] for row in asks["claims"]) == names == sorted(row["task_id"] for row in book), asks)
    check("停收以后放的任务没有被领走", asks["waiting"] == ["t4"], asks["waiting"])
    check("停的时候 t1 还在跑，跑完才退", all(row["at"] > float(asked) for row in book if row["task_id"] == "t1") and float(asked) < float(ended),
          round(float(ended) - float(asked), 1))
    check("回执里三个步骤都是结束，平台自己的记录逐条对得上", good and len(rows) == 3 and all(row["receipt"] == "finished" for row in rows), rows)
    codes = [row["exit_code"] for row in receipt["commands"]]
    check("三条测试都经过 takt，各有一条记录", None not in codes and sorted(codes) == [0, 1, 1]
          and all(row["outcome"] == "finished" and row["takt_job"] for row in receipt["commands"]), receipt["commands"])
    check("开位后等到 takt 就绪才接任务", "takt_late" in receipt and receipt["takt_late"] is None, receipt.get("takt_late", "回执里没有这一项"))
    check("每条测试只起过一次", (smoke.WORK / "ws/t1/started").read_text() == "1")
    seen, codes, logins = {}, [], []
    for name in names:
        probe, test = [json.loads(line[2:]) for line in (smoke.KEEP / f"platform-{name}.txt").read_text().splitlines() if line.startswith("@@")]
        logins += probe["logins"]
        seen.update(probe)
        codes.append(test["code"])
    seen["logins"] = logins
    check("平台拿到的测试结果和预期一样", codes == [0, 1, 1], codes)
    for name, passed in net.judge(seen).items():
        check("网络：" + name, passed)
    check("退出码 0，和回执一致，残留进程 0", int(code) == 0 == receipt["exit_code"] and receipt["processes_left"] == 0, receipt["exit_code"])
    (smoke.KEEP / "probe.json").write_text(json.dumps(seen, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    sys.exit({"serve": serve, "judge": judge}[word](*rest))
