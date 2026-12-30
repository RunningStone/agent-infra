"""开发位关着时替专用 Runner 看门：有活就申请开位。

每一轮先看总开关。总开关只在 Mac 上，这里读的是 Mac 送来的副本，不是「已交接」就什么都不做。交接做到一半被打断，
这个服务可能已经在跑，靠的就是这一条。副本超过 15 分钟没有更新也不再申请开位，只照旧报到：按平台的规则，机器断线
两分钟，排队的任务就判失败；这一条没有实测过。Mac 每 5 分钟送一次，用的是 `watch.py take`，旧版本盖不掉新版本。

交接以后它做三件事，都用 Runner 自己登记时拿到的身份：
- Runner 没在线时替它报到。平台会把派给离线机器的排队任务在两分钟后判失败，所以不能断。
- 问平台有没有它能领的活。用的是预检，不领取，不占租约。
- 有活时每 30 秒向现场申请一次开位；没活了就撤。开不开由现场决定。
"""
import fcntl
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ALIVE = 45                      # Runner 自己这么多秒内报到过，就不替它报
EVERY = 30
TASK = "takt-development-queue"


def read_copy(path):
    """Mac 送来的总开关副本。不在、读不出、格式不对都是 None。"""
    try:
        row = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    good = (type(row) is dict and set(row) == {"schema", "phase", "version", "written_at"} and row["schema"] == "agent-infra.phase-copy/1"
            and row["phase"] in ("trial", "handed-over", "returning") and type(row["version"]) is type(row["written_at"]) is int)
    return row if good else None


def fresh(row, seconds):
    return -60 <= time.time() - row["written_at"] <= seconds


def take(path, text, seconds=None):
    """收下一份副本。版本比手上的旧就不收，免得晚到的「已交接」盖掉后来的「正在退回」。版本号相同，只许同一个状态来刷新时刻。

    「已交接」按本机的钟看已经过时的也不收：看门程序反正不认它，退出码不是 0，Mac 才知道要报警。"""
    path = Path(path)
    draft = path.with_name(path.name + ".new")
    with open(path.with_name(path.name + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with open(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        new, old = read_copy(draft), read_copy(path)
        if new is None or old and (new["version"], new["written_at"]) < (old["version"], old["written_at"]):
            draft.unlink()
            raise ValueError("副本的格式不对，或比手上的旧，没有收")
        if old and new["version"] == old["version"] and new["phase"] != old["phase"]:
            draft.unlink()
            raise ValueError("同一个版本号说的是另一个状态，手上是 %s，没有收" % old["phase"])
        if seconds is not None and new["phase"] == "handed-over" and not fresh(new, seconds):
            draft.unlink()
            raise ValueError("副本的写入时刻和本机的钟对不上，没有收")
        os.replace(draft, path)


class Watch:
    def __init__(self, config, log, seat_cli=None):
        runner = config["runner"]
        self.base = "http://" + config["platform"]
        self.state = Path(runner["state"])
        self.beats = self.state.with_name("heartbeat.json")
        self.providers, self.log = config["providers"], log
        self.seat_cli = seat_cli or ["/usr/bin/python3", "-IBS", config["seat_cli"]]
        self.phase = config["phase"]
        self.wanted, self.said, self.version = False, None, None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def say(self, text):
        """同一句话只记一次。"""
        if text != self.said:
            self.said = text
            self.log(text)

    def ask(self, path, body):
        """带着 Runner 的身份问平台。返回 (状态码, 内容)。"""
        token = json.loads(self.state.read_text())["sessionToken"]
        request = urllib.request.Request(self.base + path, json.dumps(body).encode(), {
            "Content-Type": "application/json", "Authorization": "Bearer " + token})
        try:
            with self.opener.open(request, timeout=20) as answer:
                raw = answer.read(1 << 20)
                return answer.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as error:
            return error.code, {}

    def beat(self):
        """Runner 不在线时替它报到，内容用它自己上次报的那一份。"""
        if time.time() - self.beats.stat().st_mtime < ALIVE:
            return True
        body = dict(json.loads(self.beats.read_text()), status="idle", runningTasks=0)
        status, _ = self.ask("/runners/heartbeat", body)
        if status != 200:
            self.say(f"平台不认这次报到（{status}）" + ("，专用 Runner 要重新登记" if status == 401 else ""))
        return status == 200

    def waiting(self):
        status, answer = self.ask("/runners/tasks/claim", dict(
            availableRuntimes=self.providers, capacity=1, preflight=True, noWait=True,
            supportsGitSshKnownHosts=True, supportsDockerSandboxLimits=True))
        if status not in (200, 204):
            raise OSError(f"平台回了 {status}")
        return bool(answer.get("taskAvailable"))

    def seat(self, word, **body):
        """现场只认本进程的直接子进程，所以每次直接起它的命令。"""
        done = subprocess.run([*self.seat_cli, word], input=json.dumps(body), text=True,
                              capture_output=True, timeout=20)
        if done.returncode:
            self.say(f"现场没有收下 {word}（退出码 {done.returncode}），30 秒后再试")
        return done.returncode == 0

    def switch(self):
        """"on"：已交接。"old"：说的是已交接，但太久没更新，或写入时刻在将来。"off"：其余一切。记下版本，申请开位时带上。"""
        row = read_copy(self.phase["copy"])
        if row is None or row["phase"] != "handed-over":
            return "off"
        self.version = row["version"]
        return "on" if fresh(row, self.phase["seconds"]) else "old"

    def let_go(self, why):
        if self.wanted and self.seat("done", task=TASK):
            self.wanted = False
        if not self.wanted:
            self.say(why)

    def once(self):
        switch = self.switch()
        if switch == "off":
            return self.let_go("还没有交接，不报到，也不申请开位")
        if not (self.state.exists() and self.beats.exists()):
            return self.say("专用 Runner 还没有登记，或还没开过一次位，先等着")
        if not self.beat():
            return None
        if switch == "old":
            return self.let_go("总开关的副本太久没有更新，在等 Mac 送来新的；先不申请开位，只替 Runner 报到")
        if self.waiting():
            if self.switch() != "on":                       # 问平台要时间，这期间可能收到了退回；带上的版本也是这一刻的
                return self.let_go("问平台的时候收到了别的状态，这一轮不申请开位")
            if self.seat("want", task=TASK, ttl_s=120, version=self.version):
                self.wanted = True
                self.say("平台上有等着的活，已申请开位")
        elif self.wanted and self.seat("done", task=TASK):
            self.wanted = False
            self.say("没有等着的活了")
        return None

    def loop(self):
        while True:
            try:
                self.once()
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                self.say(f"这一轮没问成：{type(error).__name__}")
            sys.stdout.flush()
            time.sleep(EVERY)


if __name__ == "__main__":
    if sys.argv[1:] != ["take"]:
        sys.exit(__doc__)
    os.umask(0o077)
    phase = json.loads(Path(__file__).with_name("devslot.json").read_text())["phase"]
    try:
        take(Path(phase["copy"]).expanduser(), sys.stdin.read(4096), phase["seconds"])
    except (OSError, ValueError) as error:
        sys.exit(str(error))
