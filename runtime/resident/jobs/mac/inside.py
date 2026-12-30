"""First process of a job's container. Starts the approved command once, watches time and disk, and ends the container by ending itself.

It sends no signal: when the first process of a container ends, the kernel takes the rest of it away.
Exit code: the command's own (at most 119), 0 only if nothing was wrong; 120 a limit, a signal or a cancel, told in end.json; 125 it ran before."""
import json
import os
import subprocess
import sys
import time

OUT, TMP, CONTROL = "/job/out", "/job/tmp", "/job-control"
STOP = "/job-ask/stop"                                       # read-only in here: only the Mac writes it
CGROUP = "/sys/fs/cgroup"


def used(*roots):
    """Bytes on disk below the roots. No link is followed; a file that goes away while we look does not count."""
    total, todo = 0, list(roots)
    while todo:
        try:
            with os.scandir(todo.pop()) as rows:
                for row in rows:
                    try:
                        total += row.stat(follow_symlinks=False).st_blocks * 512
                        if row.is_dir(follow_symlinks=False):
                            todo.append(row.path)
                    except FileNotFoundError:
                        pass
        except (FileNotFoundError, NotADirectoryError):
            pass
    return total


def number(name, key=None):
    try:
        with open(CGROUP + "/" + name) as f:
            text = f.read()
        return int(text if key is None else dict(line.split() for line in text.splitlines())[key])
    except (OSError, ValueError, KeyError):
        return None


def note(name, value):
    path = CONTROL + "/" + name
    with open(path + ".new", "w") as f:
        json.dump(value, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.rename(path + ".new", path)


def main(argv):
    seconds, stop_at, disk = int(argv[0]), int(argv[1]), int(argv[2])
    try:                                                    # once for ever: a second start of this container finds the mark and does nothing
        os.close(os.open(CONTROL + "/began", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400))
    except FileExistsError:
        return 125
    began = time.monotonic()
    row = {"began_at": round(time.time(), 3), "reason": None, "exit": None, "signal": None, "left": 0}
    peak, looks, widest, last = 0, 0, 0.0, began
    try:
        child = subprocess.Popen(argv[3:], cwd=OUT, stdin=subprocess.DEVNULL)
    except OSError as problem:
        row["reason"] = "the command could not be started: " + str(problem)[:300]
        child = None
    end = None
    while child is not None:
        try:
            while end is None:                              # every ended process, ours and those left to us
                pid, status = os.waitpid(-1, os.WNOHANG)
                if pid == 0:
                    break
                if pid == child.pid:
                    end = status
        except ChildProcessError:
            break
        now = time.monotonic()
        widest, last, looks = max(widest, now - last), now, looks + 1
        size = used(OUT, TMP, CONTROL)
        peak = max(peak, size)
        if size > disk:
            row["reason"] = "disk limit: %d bytes in /job/out and /job/tmp, at most %d" % (size, disk)
        elif end is None and (now - began >= seconds or time.time() >= stop_at):
            row["reason"] = "time limit: stopped after %d seconds" % round(now - began)
        elif end is None and os.path.exists(STOP):
            with open(STOP) as f:
                row["reason"] = f.read(300) or "stopped on request"
        if row["reason"] or end is not None:
            break
        time.sleep(1 if now - began > 5 else .1)
    if end is not None:
        row["exit"] = os.WEXITSTATUS(end) if os.WIFEXITED(end) else None
        row["signal"] = os.WTERMSIG(end) if os.WIFSIGNALED(end) else None
        row["left"] = sum(name.isdecimal() and name != "1" for name in os.listdir("/proc"))
    if number("memory.events", "oom_kill"):
        row["reason"] = row["reason"] or "memory limit: the kernel ended a process of this job"
    cpu = number("cpu.stat", "usage_usec")
    row.update(ended_at=round(time.time(), 3), wall_seconds=round(time.monotonic() - began, 3), disk_peak_bytes=peak, memory_peak_bytes=number("memory.peak"),
               cpu_seconds=None if cpu is None else round(cpu / 1e6, 3), looks=looks, widest_gap_seconds=round(widest, 3))
    if row["reason"] is None and row["signal"] is not None:
        row["reason"] = "the command ended by signal %d" % row["signal"]
    note("end.json", row)
    return 120 if row["reason"] else min(row["exit"], 119)


if __name__ == "__main__":
    code = main(sys.argv[1:])
    sys.stdout.flush()
    os._exit(code)
