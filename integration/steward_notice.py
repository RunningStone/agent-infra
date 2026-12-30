"""Alertmanager 连续两次不可用时，不经过它，触发一条 Orca 自动任务去找管家。

线上的独立健康检查 check.py 每分钟写一次 last.json，但它只会往 Alertmanager 发。
这个程序只读那份结果，不改 check.py，也不碰 Docker。由登录用户的定时任务每 60 秒跑一次：

    /usr/bin/python3 -IBS steward_notice.py <last.json> <自己的状态文件> <自动任务编号>

自动任务要事先建好，编号是私有值，写在定时任务的参数里，不进仓库。

触发成功只说明 Orca 收下了，不说明任务跑成了，更不说明管家已经看到。所以故障期间每 60 分钟再触发一次，直到恢复；
恢复时触发一次。触发不了以 1 退出，下一分钟再试。偶尔会重复一次，可以接受。

起止时间和原因在状态文件旁边的 events.jsonl 里，每次故障和恢复追加一行，从不改写。自动任务读最后一行：
broken 是故障还在，recovered 是已恢复，at 是那一刻，since 是故障从何时开始，相同的是同一次。reset 是状态文件坏了，重新开始记。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ORCA = os.environ.get("ORCA_CLI_COMMAND") or shutil.which("orca")
STALE_SECONDS = 300     # check.py 最慢一轮不到两分钟
AGAIN_SECONDS = 3600
# sample 上次读到的结果，bad 连续坏了几次，first 这一串从何时开始，since 这次故障从何时开始，sent 上次触发成功的时间
QUIET = {"phase": "ok", "sample": 0, "bad": 0, "first": 0, "since": 0, "sent": 0}


def reading(path, now):
    """返回 (这次结果的编号, 哪里不对)。查不到也算不可用。"""
    try:
        last = json.loads(path.read_text(encoding="utf-8"))
        at, healthy, undelivered = int(last["at"]), last["checks"]["alertmanager"], last["delivery_error"]
        fresh = abs(now - at) <= STALE_SECONDS
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return now, "读不到独立健康检查的结果"
    if not fresh:
        return now, "独立健康检查超过 5 分钟没有新结果"
    if healthy is not True:
        return at, "它没在运行、不健康，或者查不到"
    return at, "告警交不给它" if undelivered else None


def recall(path):
    """返回 (上次的状态, 是不是坏了)。类型不对就当作没有。"""
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        good = {key: type(value) for key, value in state.items()} == {key: type(value) for key, value in QUIET.items()}
        return (state, False) if good and state["phase"] in ("ok", "broken", "recovered") else (dict(QUIET), True)
    except FileNotFoundError:
        return dict(QUIET), False
    except (OSError, ValueError, AttributeError):
        return dict(QUIET), True


def observe(state, sample, problem, now):
    """记下一次结果，返回发生了什么。连续两次不对才算故障。同一份结果读到两遍，只算一次。"""
    if sample == state["sample"]:
        return None
    state.update(sample=sample, bad=state["bad"] + 1 if problem else 0)
    if state["bad"] == 1:
        state["first"] = now
    if state["phase"] == "recovered" and problem:       # 恢复那次还没触发成又坏了，是同一次故障
        state["phase"] = "broken"
        return "broken"
    if state["phase"] == "ok" and state["bad"] >= 2:
        state.update(phase="broken", since=state["first"], sent=0)
        return "broken"
    if state["phase"] == "broken" and not problem:
        state["phase"] = "recovered"
        return "recovered"
    return None


def trigger(automation):
    if not ORCA:
        return False
    try:
        return subprocess.run([ORCA, "automations", "run", automation], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=30, env={"HOME": str(Path.home()), "PATH": "/usr/bin:/bin"}).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def write(path, value, how):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | how, 0o600), "w", encoding="utf-8") as stream:
        stream.write(json.dumps(value, ensure_ascii=False) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def main(health, memory, automation, now=None, trigger=trigger):
    now, memory = int(time.time()) if now is None else now, Path(memory)

    def save():
        fresh = memory.with_name(memory.name + ".new")
        write(fresh, state, os.O_TRUNC)
        os.replace(fresh, memory)

    state, broken = recall(memory)
    sample, problem = reading(Path(health), now)
    for event in ("reset" if broken else None, observe(state, sample, problem, now)):
        if event:
            write(memory.with_name("events.jsonl"),
                  {"at": now, "event": event, "since": state["since"], "problem": problem}, os.O_APPEND)
    save()
    if state["phase"] == "ok" or state["phase"] == "broken" and state["sent"] and now - state["sent"] < AGAIN_SECONDS:
        return 0
    if not trigger(automation):
        return 1
    state.update(sent=now, phase="ok" if state["phase"] == "recovered" else "broken")
    save()
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site-dir", default=os.environ.get("AGENT_INFRA_SITE_DIR"), type=Path)
    parser.add_argument("health")
    parser.add_argument("memory")
    parser.add_argument("automation")
    args = parser.parse_args()
    if args.site_dir and not os.environ.get("ORCA_CLI_COMMAND"):
        path = args.site_dir / "site-vars.env"
        if path.is_file():
            ORCA = next((line.partition("=")[2].strip() for line in path.read_text().splitlines()
                         if line.startswith(("ORCA_CLI_COMMAND=", "ORCA_BIN="))), ORCA)
    sys.exit(main(args.health, args.memory, args.automation))
