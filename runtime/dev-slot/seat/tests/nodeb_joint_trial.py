"""Holder and switch script together on @@REMOTE_NODE@@: one short seat with the limits, the view and the network list of the real one.

  python3 -IBS nodeb_joint_trial.py FOLDER THREADS RESULT [term]
FOLDER holds switch/, smoke/ and takt/; THREADS is for example 5,7,8,10,17,19,20,22; RESULT is a new folder name below FOLDER.

This side starts the unit, keeps the dead-man's switch open, orders the stop and proves that everything is gone. The stand-in
platform, its tasks and the judgement are smoke/seat_term.py. The default stop is an ordered closing: seat.json says DRAINING, one more
task is offered and must not be taken. With "term" it is one TERM to the script. Nothing is installed and nothing is reloaded.
Records of this side go to seat-side/ beside this file as they happen, those of the platform to FOLDER/RESULT."""
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE/"code")]
import nodeb_trial as base

PORT, FLOOR_KB = 18195, 40 << 20
ALLOW = [["127.0.0.1", 18090], ["api.anthropic.com", 443], ["chatgpt.com", 443], ["127.0.0.1", PORT]]       # seat-order.json, then the stand-in
FOLDERS = [Path.home()/"@@DEVSLOT_HOME_DIR@@"/x for x in ("bin", "toolchains", "mirrors")]
OUT = HERE/"seat-side"


def note(what, **more):
    with open(OUT/"events.jsonl", "a") as f:
        f.write(json.dumps(dict(at=round(time.time(), 3), what=what, **more), ensure_ascii=False)+"\n")
        f.flush()
        os.fsync(f.fileno())


def available():
    return next(int(x.split()[1]) for x in open("/proc/meminfo") if x.startswith("MemAvailable"))


def helper(folder, *words):
    return ["/usr/bin/python3", "-BS", str(folder/"smoke/seat_term.py"), words[0], str(folder), *words[1:]]


def listening():
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def patient(test, seconds, what):
    end = time.monotonic()+seconds
    while not test():
        assert time.monotonic() < end, "timeout: "+what
        time.sleep(.1)


class Joint:
    def __init__(self, name, unit, threads):
        self.seat, self.value, self.lowest = base.Seat(unit, False), None, available()
        now = time.time()
        self.view = dict(schema="@@NAMESPACE@@.lf-seat/1", seat=name, state="OPEN", reason=None, cores=threads[:4], threads=threads, memory_mib=16384, slots=3,
                         opened_at=now, accept_until=now+100, stop_at=now+180)
        self.show()

    def show(self, **change):
        self.view.update(change)
        self.shown, t = time.time(), self.seat.top/"view/.seat"
        t.write_text(json.dumps(dict(self.view, at=self.shown)))
        os.replace(t, self.seat.top/"view/seat.json")

    def beat(self):
        """Once per turn: the switch, a fresh seat.json, the whole machine's memory."""
        self.seat.last = self.seat.ask("beat", seconds=10)
        if time.time()-self.shown > 4:
            self.show()
        free = available()
        self.lowest = min(self.lowest, free)
        assert free > FLOOR_KB, "@@REMOTE_NODE@@ memory below 40 GiB"
        return self.seat.last["state"]

    def until(self, test, seconds, what):
        end = time.monotonic()+seconds
        while not test():
            assert self.beat() == "RUNNING", "the script ended early: "+what
            assert time.monotonic() < end, "timeout: "+what
            time.sleep(.1)

    def status(self):
        return self.seat.read("status.json") or {}


def run(folder, threads, result, term, report):
    unit = "lf-dev-seat-trial-%s.service" % ("term" if term else "joint")
    began = time.time()
    platform = subprocess.Popen(helper(folder, "serve", sys.argv[2], result, str(PORT), unit), stdin=subprocess.DEVNULL, stdout=open(OUT/"serve.log", "w"), stderr=subprocess.STDOUT)
    j, asked, config = None, None, folder/"term-work/config.json"
    try:
        patient(lambda: listening() and config.exists() and config.stat().st_mtime >= began-1 or platform.poll() is not None, 15, "stand-in platform")
        assert platform.poll() is None, "stand-in platform did not start"
        base.EXTRA += ["BindReadOnlyPaths=%s" % p for p in (folder/"switch", folder/"smoke", folder/"takt", *FOLDERS)]
        base.EXTRA += ["BindReadOnlyPaths=-/run/systemd/resolve", "BindPaths=%s" % config.parent]
        base.ALLOW.extend(ALLOW)
        j = Joint("trial-"+result, unit, threads)
        report["limits"] = j.seat.start()
        note("unit started, limits as ordered", unit=unit, **report["limits"])
        child = j.seat.wake(["/usr/bin/python3", "-IBS", str(folder/"switch/devslot.py"), "--config", str(config), "run", "--seat", j.view["seat"]],
                            dict(HOME=str(Path.home()), USER=Path.home().name, LANG="C.UTF-8"))
        note("script started", child=child)
        if term:
            j.until(lambda: j.status().get("running_commands") == 3, 60, "three trial runs")
            asked = time.time()
            j.seat.ask("signal", name="TERM")
            note("one TERM to the script")
        else:
            j.until(lambda: (folder/result/"ready").exists(), 90, "platform says ready")
            note("platform ready", status=j.status())
            asked = time.time()
            j.show(state="DRAINING", reason="OWNER", accept_until=0, stop_at=asked+85)
            note("DRAINING")
            j.until(lambda: j.status().get("phase") == "draining", 5, "script stops accepting")
            platform.send_signal(signal.SIGUSR1)
            note("one more task offered, must not be taken", status=j.status())
        end = time.monotonic()+(20 if term else 90)
        while j.beat() != "EXITED":
            assert time.monotonic() < end, "the script did not end"
            time.sleep(.1)
        report.update(asked=asked, exited=time.time(), exit_code=j.seat.last["exit_code"])
        note("script ended", exit_code=report["exit_code"])
        report["return"] = j.seat.finish()
        note("unit returned", **report["return"])
    finally:
        try:
            if j:
                j.seat.end()                                     # stops the unit when it is still there
                report["lowest_available_mib"] = j.lowest >> 10
                shutil.copytree(j.seat.top/"io", OUT/"io", ignore=lambda d, n: [x for x in n if not (Path(d)/x).is_file()])
                shutil.copytree(j.seat.top/"log", OUT/"log")
                report["tmp_left"] = sorted(x.name for x in (j.seat.top/"tmp").glob("devslot-*"))
        finally:
            platform.terminate()                                # our own child
            try:
                platform.wait(10)
            except subprocess.TimeoutExpired:
                platform.kill()
    judged = subprocess.run(helper(folder, "judge", sys.argv[2], result, str(OUT/"io"), str(report["exit_code"]), str(asked), str(report["exited"])),
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
    report.update(judge_exit=judged.returncode, judge=judged.stdout.decode()[-6000:])


def main():
    os.umask(0o077)
    folder, threads, result, term = Path(sys.argv[1]).resolve(), [int(x) for x in sys.argv[2].split(",")], sys.argv[3], sys.argv[4:] == ["term"]
    assert len(threads) == len(set(threads)) == 8, "four cores with their siblings"
    base.CORES.extend(threads)
    base.MEMORY, base.QUOTA, base.TASKS, base.SECONDS = 16 << 30, 800, 2048, 200
    OUT.mkdir()

    def late(*_):
        raise TimeoutError("the time is over")
    signal.signal(signal.SIGALRM, late)
    signal.alarm(230)
    report, before = dict(began=time.time(), threads=threads), base.resident()
    note("resident Runner before", runner=before)
    try:
        assert available() >= 56 << 20, "less than 56 GiB available"
        run(folder, threads, result, term, report)
    except BaseException:
        report["error"] = traceback.format_exc()[-2000:]
    signal.alarm(0)
    after, back = base.resident(), report.get("return", {})
    note("resident Runner after", runner=after)
    report["checks"] = {"exit code": report.get("exit_code") == (3 if term else 0), "no process left in the seat": back.get("left_in_work") == [],
                        "unit and control group gone": back.get("group_exists") is False and not base.ctl("list-units", "--all", "--plain", "--no-legend", "lf-dev-seat-trial-*").strip(),
                        "no temporary folder left": report.get("tmp_left") == [], "resident Runner unchanged": before == after,
                        "judgement of the platform side": report.get("judge_exit") == 0, "nothing broke off": "error" not in report}
    report.update(runner=[before, after], ended=time.time(), passed=all(report["checks"].values()))
    text = json.dumps(report, indent=1, ensure_ascii=False)
    (OUT/"report.json").write_text(text)
    names = sorted(p for p in OUT.rglob("*") if p.is_file() and not p.is_symlink())
    (OUT/"SHA256SUMS").write_text("".join("%s  %s\n" % (hashlib.sha256(p.read_bytes()).hexdigest(), p.relative_to(OUT)) for p in names))
    print(text)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
