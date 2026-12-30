"""How much of NODEB the unified entry may use together during the trial, and what it uses now. The only place that says so.

Installed in eval-long/code on NODEB. It takes no lock, writes nothing but its own switch and raises nothing to its callers, who hold site.lock.
It speaks only about new starts: a renewal, a running job or a hand-back never asks. Tickets that did not come through the unified entry,
such as @@DEFAULT_TEAM@@'s own named ones, are neither limited nor counted here.

trial_budget.py state | lift | lifted | restore        lift and restore belong to the hand-over (phase-steps.json); no file means trial
trial_budget.py lift --until EPOCH --cpus N --memory-mib M     a higher ceiling for a time, for everything of the unified entry together, the
                                                       development seat included. It is no hand-over: lifted still says no"""
import json
import os
from pathlib import Path
import stat
import sys
import time
from types import SimpleNamespace

CPUS = 4                                            # physical cores
MEMORY_MIB = 16384
MOST = 10, 85 * 1024                                # what a time-limited lift may give at most: allocatable cores 0-9 of NODEB, and its 128658 MiB less the 40 GiB that stay free, rounded down to whole GiB
FULL = "测试期总量不足，等待归还"
MIB = 2 ** 20
ROOT = Path(__file__).resolve().parents[2]          # the generation folder
SWITCH = "trial-budget.json"


def content(path, limit=MIB):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o022 and info.st_size <= limit):
            raise ValueError("not a protected file: " + Path(path).name)
        return stream.read(limit + 1)


def ceiling(root=ROOT, now=None):
    """(cpus, MiB) that the unified entry may use together at this moment, or None once the hand-over has lifted the limit for good. A lift for
    a time counts only while it lasts and only with both its numbers; whatever else is in the file, or no file, means the trial's own numbers."""
    try:
        row, now = json.loads(content(root / SWITCH)), time.time() if now is None else now
        if type(row) is dict and row.get("schema") == "agent-infra.trial-budget/1" and row.get("limited") is False and type(row.get("at")) is int:
            if set(row) == {"schema", "limited", "at"}:
                return None
            if (set(row) == {"schema", "limited", "at", "until", "cpus", "memory_mib"} and type(row["until"]) is int and 0 < row["at"] <= now < row["until"]
                    and sensible(row["cpus"], row["memory_mib"])):
                return row["cpus"], row["memory_mib"]
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return CPUS, MEMORY_MIB


def sensible(cpus, memory_mib):
    return all(type(asked) is int and 0 < asked <= most for asked, most in zip((cpus, memory_mib), MOST))


def limited(root=ROOT):
    """Trial, unless the hand-over has lifted the limit for good. A lift for a time leaves it a trial with a higher ceiling."""
    return ceiling(root) is not None


def there(path, look=os.stat):
    """Only "no such file" is a no. Whatever else keeps us from seeing it is an error, and not read means taken."""
    try:
        look(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def tickets(root):
    """Tickets of the unified entry whose gate was opened here and that have not ended."""
    base = root / "jobs/runs"
    for name in sorted(os.listdir(base)) if there(base) else []:
        lane_file = base / name / "lane"
        if not there(lane_file):                  # its registration was broken off before anything could follow from it, or it is damaged
            for runs in (root / "nodeb-eval/runs", root / "eval-long/runs"):
                if there(runs / name) and os.listdir(runs / name) and not there(runs / name / "terminal.json"):
                    raise ValueError("no lane is registered for the open ticket " + name)
            continue
        lane = content(lane_file, 16).decode("ascii").strip()
        run = {"short": root / "nodeb-eval/runs", "long": root / "eval-long/runs"}[lane] / name
        if not there(run) or not os.listdir(run) or there(run / "terminal.json"):
            continue
        asked = json.loads(content(base / name / "spec.json"))["resources"]
        yield {"run": name, "lane": lane, "cpus": int(asked["cpus"]), "memory_mib": int(asked["memory_mib"])}


def seat(root, clock, own_box=False):
    """The development seat, by the same judgement with which @@DEFAULT_TEAM@@ subtracts it. Only for own_box, a word of the site service to its own ticket:
    a unit that is alive while a fresh list has nobody in it is that ticket's empty box, and no second seat."""
    if not there(root / "lf-site"):
        return
    import lf_eval_light as light
    path = root / "lf-site/ledger/dev-occupancy.json"
    told = light.EvalLight(SimpleNamespace(Booking=lambda *fields: fields), light.CORES, path, None, clock=clock).occupied()[1]
    if told is not None and own_box is True and told[1] == light.UNKNOWN:
        listed = light.read(path, os.getuid())
        if listed is not None and listed["jobs"] == [] and 0 <= clock() - listed["at"] <= light.FRESH:
            return
    if told is not None:
        yield {"run": told[1], "lane": "development", "cpus": len(told[2]), "memory_mib": told[3] // MIB - 128}      # 128 MiB of it are @@DEFAULT_TEAM@@'s margin


def state(root=ROOT, clock=lambda: int(time.time()), *, own_box=False):
    used, unread = [], None
    try:
        used += tickets(root)
        used += seat(root, clock, own_box)
    except Exception as why:                        # whatever it is: not read means taken
        unread = (type(why).__name__ + ": " + str(why))[:200]
    most = ceiling(root, clock())
    full = most or (CPUS, MEMORY_MIB)
    return {"limited": most is not None, "ceiling": most and {"cpus": most[0], "memory_mib": most[1]}, "used": used, "unread": unread,
            "cpus": full[0] if unread else sum(row["cpus"] for row in used), "memory_mib": full[1] if unread else sum(row["memory_mib"] for row in used)}


def refusal(cpus, memory_mib, run=None, root=ROOT, clock=lambda: int(time.time()), *, seat_run=None, own_box=False):
    """None when a new start of this size fits, else one sentence. run is the ticket itself: it is not counted against itself, and one that
    the unified entry does not know is not limited."""
    try:
        most = ceiling(root, clock())
        if most is None or run is not None and not there(root / "jobs/runs" / run, os.lstat):
            return None
        now = state(root, clock, own_box=own_box)
        if now["unread"]:
            return FULL + "：现在的占用读不出（" + now["unread"] + "）"
        # Rechecking an armed seat must not consume its allowance twice. The
        # named-@@DEFAULT_TEAM@@ exemption above applies only to run, never to seat_run.
        others = [row for row in now["used"]
                  if row["run"] != (seat_run if row["lane"] == "development" else run)]
        if cpus + sum(row["cpus"] for row in others) <= most[0] and memory_mib + sum(row["memory_mib"] for row in others) <= most[1]:
            return None
        return FULL + "：" + ("；".join("%s 占着 %d 核、%d MiB" % ("开发位" if row["lane"] == "development" else row["run"], row["cpus"], row["memory_mib"]) for row in others)
                             or "合计最多 %d 核、%d MiB" % most)
    except Exception as why:
        return FULL + "：现在的占用读不出（" + type(why).__name__ + "）"


def main(words):
    path = ROOT / SWITCH
    timed = len(words) == 7 and (words[0], *words[1::2]) == ("lift", "--until", "--cpus", "--memory-mib")
    if words == ["lift"] or timed:
        record = {"schema": "agent-infra.trial-budget/1", "limited": False, "at": int(time.time())}
        if timed:
            if not all(word.isascii() and word.isdecimal() for word in words[2::2]):
                return 2
            until, cpus, memory_mib = map(int, words[2::2])
            if until <= record["at"] or not sensible(cpus, memory_mib):
                return 2
            record.update(until=until, cpus=cpus, memory_mib=memory_mib)
        part = path.with_name(".%s.%d" % (SWITCH, os.getpid()))
        with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "w") as stream:
            stream.write(json.dumps(record) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        if timed:
            try:
                os.link(part, path)  # never replace another window or a permanent hand-over
            finally:
                part.unlink()
        else:
            os.replace(part, path)
    elif words == ["restore"]:
        path.unlink(missing_ok=True)
    elif words == ["lifted"]:
        return int(limited())
    elif words == ["state"]:
        print(json.dumps(state(), ensure_ascii=False))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main(sys.argv[1:]))
