"""The Mac node of the general job submission: one job at a time, in a container without network and without swap.

    python3 -IBS node.py check|submit|status|cancel|fetch      the specification on standard input, one line of JSON on standard output
    python3 -IBS node.py submit --inputs FOLDER                the inputs are taken from FOLDER/<path>, not from their source
    python3 -IBS node.py unprepare                             a run that was cut off just before its start gives back what it holds and waits on
    python3 -IBS node.py ready [--make]                        is everything here that a job needs; --make creates the empty state folder

A run is started at most once: its folder is made once, its container has a name that exists once, and the first process of the container
starts the command only if it finds no mark of an earlier start. Nothing here sends a signal to a process of the Mac, and HTCondor is not used."""
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import host      # noqa: E402
import ledger    # noqa: E402
import phase_switch  # noqa: E402
import spec      # noqa: E402

MIB = 2 ** 20
HOME = pwd.getpwuid(os.getuid()).pw_dir
LOG_BYTES = 8 * MIB
ENDED = ("returned", "failed", "cancelled")
PREPARED = "prepared, but not started"
TURNED = "总开关在起跑前一刻不再放行它：没有起跑，占的已经还回"


class Docker(RuntimeError):
    """Docker did not do what it was asked, or did not answer. Says nothing about whether it was done."""


class Held(RuntimeError):
    """Somebody has to look at this; the program does not decide it by itself."""


class Wrong(RuntimeError):
    """The job cannot be run as it was written. Nothing was started."""


def load(path):
    return json.loads(Path(path).read_bytes())


def setting(path=HERE / "settings.json"):
    s = load(path)
    for name in ("socket", "state", "account", "switch", "seat_program", "receipts"):
        s[name] = Path(HOME + s[name][1:] if s[name].startswith("~/") else s[name])
    return s


def save(path, value):
    """Written once, read-only, and on the disk before anything that relies on it."""
    raw = value if type(value) is bytes else spec.encode(value)
    new = path.with_name(path.name + ".new")
    with open(new, "wb") as f:
        os.fchmod(f.fileno(), 0o400)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.rename(new, path)
    folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def clear(folder):
    """A folder of ours, made writable first (inputs are read-only). Links are removed, never followed."""
    if os.path.lexists(folder):
        os.chmod(folder, 0o700)
        for base, folders, _ in os.walk(folder):            # before it goes down into them; a job may have closed one
            for name in folders:
                if not os.path.islink(os.path.join(base, name)):
                    os.chmod(os.path.join(base, name), 0o700)
        shutil.rmtree(folder)


def open_file(root, name):
    """The regular file `name` below root, opened without following any link; None if it is not there."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    parts = name.split("/")
    try:
        for part in parts:
            flags = os.O_NOFOLLOW | (os.O_RDONLY | os.O_NONBLOCK if part is parts[-1] else os.O_RDONLY | os.O_DIRECTORY)
            inner = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = inner
    except FileNotFoundError:
        os.close(fd)
        return None
    except OSError:
        os.close(fd)
        raise Held("output %s is not a plain file in plain folders" % name) from None
    f = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        f.close()
        raise Held("output %s is not a plain file" % name)
    return f


def sha256(f, to=None):
    total, seen = hashlib.sha256(), 0
    for block in iter(lambda: f.read(MIB), b""):
        total.update(block)
        seen += len(block)
        if to:
            to.write(block)
    return seen, total.hexdigest()


class Node:
    def __init__(self, settings, clock=time.time, look_at_mac=host.reading):
        self.s, self.clock, self.look_at_mac = settings, clock, look_at_mac
        self.jobs = settings["state"] / "jobs"
        self.inputs = None                                  # a folder that already holds copies; without it each input is read at its source

    # ---- docker ------------------------------------------------------------------------------------------------------------------------
    def docker(self, *words, timeout=40):
        try:
            done = subprocess.run([self.s["docker"], "-H", "unix://" + str(self.s["socket"]), *words], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                                  env={"PATH": "@@LOCAL_BIN_DIR@@:/usr/bin:/bin", "HOME": HOME, "DOCKER_CONFIG": str(self.s["state"] / "docker-empty")})
        except (OSError, subprocess.TimeoutExpired) as problem:
            raise Docker("docker %s: %s" % (words[0], type(problem).__name__)) from None
        if done.returncode:
            raise Docker("docker %s: %s" % (words[0], done.stderr.decode("utf-8", "replace").strip()[-300:]))
        return done.stdout

    def look(self, folder, order):
        """The container of this run as Docker tells it, or None if there is none. Raises if it is not shown to be ours."""
        name = self.s["prefix"] + folder.name
        found = [line.split() for line in self.docker("ps", "--all", "--no-trunc", "--filter", "name=" + name, "--format", "{{.ID}} {{.Names}}").decode().splitlines()]
        found = [row[0] for row in found if row[1:] == [name]]
        if not found:
            return None
        row = json.loads(self.docker("container", "inspect", found[0]))[0]
        labels = row["Config"]["Labels"] or {}
        started = folder / "start.json"
        if labels.get("agent-infra.run") != folder.name or labels.get("agent-infra.order") != spec.digest(order) or started.exists() and load(started)["container"] != row["Id"]:
            raise Held("the container named %s is not the one of this run" % name)
        return row

    # ---- may it run here, may it run now ------------------------------------------------------------------------------------------------
    def unfit(self, s):
        """What will never fit here. The checks across all nodes were made before; these are only this node's own limits."""
        r, limit, now, gaps = s["resources"], self.s["limits"], self.clock(), []
        if s["node"] == "NODEB":
            gaps.append("the job is for NODEB")
        if s["environment"] not in self.s["environments"]:
            gaps.append("environment %s is not installed on the Mac" % s["environment"])
        gaps += ["%s %d, at most %d on the Mac" % (k, r[k], limit[k]) for k in ("cpus", "memory_mib", "disk_mib") if r[k] > limit[k]]
        if r["seconds"] > limit["minutes"] * 60:
            gaps.append("%d seconds, at most %d on the Mac" % (r["seconds"], limit["minutes"] * 60))
        if any(row["at"] != "Mac" for row in s["inputs"]):
            gaps.append("inputs have to be on the Mac already")
        if sum(row["bytes"] for row in s["inputs"]) > self.s["inputs_bytes"]:
            gaps.append("inputs are at most %d bytes together" % self.s["inputs_bytes"])
        sizes = [row["max_bytes"] for row in s["outputs"] if row["return"]]
        if sizes and (max(sizes) > self.s["return_each_bytes"] or sum(sizes) > self.s["return_bytes"]):
            gaps.append("returned files are at most %d bytes each and %d together" % (self.s["return_each_bytes"], self.s["return_bytes"]))
        if not s["authority"]["not_before"] <= now < s["authority"]["not_after"]:
            gaps.append("the authority is not valid now")
        if now + r["seconds"] + self.s["overhead_seconds"] > s["finish_by"]:
            gaps.append("it cannot finish by finish_by any more")
        return gaps

    def not_now(self, s):
        """What speaks against a start at this moment. Asked again at the next call."""
        r, now, why = s["resources"], self.clock(), []
        end = now + r["seconds"] + self.s["overhead_seconds"]
        for first, last in self.s["quiet_local"]:           # the daily budget renewal counts every running container and stops at one it does not know
            for day in (0, 1):
                at = time.localtime(now + day * 86400)
                a, b = [time.mktime((at.tm_year, at.tm_mon, at.tm_mday, *map(int, t.split(":")), 0, 0, 0, -1)) for t in (first, last)]
                if now < b and a < end:
                    why.append("it would run into %s to %s, when the budget is renewed" % (first, last))
        busy = self.docker("ps", "--no-trunc", "--filter", "label=agent-infra.job=1", "--format", "{{.Names}}").decode().split()
        if busy:
            why.append("the Mac slot has a job: " + ", ".join(busy))
        cpu, memory = load(self.s["account"])["remaining"]
        if cpu < r["cpus"] * 1000 or memory < r["memory_mib"]:
            why.append("the container budget of the Mac has %d mCPU and %d MiB left" % (cpu, memory))
        seat = self.withheld(now)
        gaps = host.refusals({"cpus": r["cpus"] + seat["cpus"], "memory_mib": r["memory_mib"] + seat["memory_mib"], "disk_mib": r["disk_mib"]}, self.look_at_mac(self.s["state"]), self.s)
        if gaps and (seat["cpus"] or seat["memory_mib"]):
            gaps.append("kept free for development on the Mac: %.1f cores and %d MiB (%s)" % (seat["cpus"], seat["memory_mib"], seat["why"]))
        return why + gaps

    def withheld(self, now):
        """What a running development task may still take of its seat. If the seat's own program cannot tell, the whole seat."""
        seats = ledger.seats(self.s["state"], now)
        if not seats:
            return {"cpus": 0.0, "memory_mib": 0, "why": "no seat"}
        try:
            about = importlib.util.spec_from_file_location("mac_seat", self.s["seat_program"])
            seat = importlib.util.module_from_spec(about)
            about.loader.exec_module(seat)
            told = seat.withheld()
            return {"cpus": max(0.0, float(told["cpus"])), "memory_mib": max(0, int(told["memory_mib"])), "why": str(told["why"])[:200]}
        except Exception as problem:
            return {"cpus": sum(row["cpus"] for row in seats.values()), "memory_mib": sum(row["memory_mib"] for row in seats.values()),
                    "why": "the whole seat, its use cannot be read: " + type(problem).__name__}

    def make_way(self, folder):
        """A running job gives way when the Mac itself is over the protected share at several looks in a row; one spike is not enough."""
        over, now, path = host.over(self.look_at_mac(self.s["state"]), self.s), int(self.clock()), folder / "over.json"
        told = load(path) if path.exists() else None
        if not over:
            if told:
                path.unlink()
            return
        if told is None or now - told["last"] > 300:
            told = {"since": now, "looks": 0}
        told.update(last=now, looks=told["looks"] + 1)
        path.write_bytes(spec.encode(told))
        if told["looks"] >= self.s["way_looks"] and now - told["since"] >= self.s["way_seconds"] and not (folder / "ask/stop").exists():
            (folder / "ask/stop").write_text("stopped to make way: %s at %d looks in a row; the job itself did nothing wrong, run it again" % (" and ".join(over), told["looks"]))

    # ---- the way of a job ---------------------------------------------------------------------------------------------------------------
    def prepare(self, s, order):
        """The folder of the run, complete or not there at all: order, checked copies of the inputs, empty out, tmp and control."""
        new = self.jobs / (".new-" + s["run"])
        clear(new)
        new.mkdir(mode=0o700)
        try:
            for name in ("in", "out", "tmp", "control", "ask"):
                (new / name).mkdir(mode=0o755)
            for row in s["inputs"]:
                to = new / "in" / row["path"]
                to.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                try:
                    fd = os.open(self.inputs / row["path"] if self.inputs else row["source"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except OSError as problem:
                    raise Wrong("input %s cannot be read: %s" % (row["path"], problem.strerror)) from None
                with os.fdopen(fd, "rb") as f, open(to, "xb") as g:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_size != row["bytes"] or sha256(f, g) != (row["bytes"], row["sha256"]):
                        raise Wrong("input %s is not the file that was named" % row["path"])
                    os.fchmod(g.fileno(), 0o444)
            shutil.copyfile(HERE / "inside.py", new / "inside.py")
            save(new / "order.json", order)
            os.rename(new, self.jobs / s["run"])
        except BaseException:
            clear(new)
            raise

    def asked(self, run):
        """Where the first refused start of a run is written down, for the time it waited."""
        return self.s["state"] / "asked" / (run + ".json")

    def since(self, run, now):
        return load(self.asked(run))["at"] if self.asked(run).exists() else now

    def create(self, s, folder, order, stop_at):
        """A container that is not started yet, with its limits read back."""
        r, name = s["resources"], self.s["prefix"] + folder.name
        image, memory = self.s["environments"][s["environment"]], r["memory_mib"] * MIB
        words = ["create", "--name", name, "--pull", "never", "--restart", "no", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                 "--user", "%d:%d" % (os.getuid(), os.getgid()), "--cpus", str(r["cpus"]), "--cpu-shares", "128", "--memory", str(memory), "--memory-swap", str(memory),
                 "--pids-limit", "256", "--ulimit", "core=0", "--log-driver", "local", "--log-opt", "max-size=%d" % LOG_BYTES, "--log-opt", "max-file=1", "--log-opt", "compress=false", "--hostname", "job",
                 "--label", "agent-infra.job=1", "--label", "agent-infra.run=" + folder.name, "--label", "agent-infra.order=" + spec.digest(order), "--label", "agent-infra.team=" + s["team"]]
        for source, target, mode in ((folder / "in", spec.IN, ",readonly"), (folder / "out", spec.OUT, ""), (folder / "tmp", spec.TMP, ""),
                                     (folder / "control", "/job-control", ""), (folder / "ask", "/job-ask", ",readonly"), (folder / "inside.py", "/job-inside.py", ",readonly")):
            words += ["--mount", "type=bind,src=%s,dst=%s%s" % (source, target, mode)]
        for key, value in {**s["variables"], "HOME": spec.TMP, "TMPDIR": spec.TMP, "LANG": "C.UTF-8", "JOB_IN": spec.IN, "JOB_OUT": spec.OUT, "JOB_CPUS": str(r["cpus"]), "JOB_STOP_AT": str(stop_at)}.items():
            words += ["--env", key + "=" + value]
        words += ["--workdir", spec.OUT, "--entrypoint", "/usr/local/bin/python3", image, "-IBS", "/job-inside.py", str(r["seconds"]), str(stop_at), str(r["disk_mib"] * MIB), *s["command"]]
        self.docker(*words)
        row = self.look(folder, order)
        h = row["HostConfig"] if row else {}
        if not row or row["State"]["Status"] != "created" or (h["NanoCpus"], h["Memory"], h["MemorySwap"], h["NetworkMode"], h["ReadonlyRootfs"], h["RestartPolicy"]["Name"]) != \
                (r["cpus"] * 10 ** 9, memory, memory, "none", True, "no") or row["Image"] != image:
            raise Held("the container does not have the limits that were asked for; it was not started")
        return row

    def submit(self, s):
        order, folder = spec.encode(s), self.jobs / s["run"]
        if folder.exists():
            told = self.settle(s, folder)
            if told["state"] != "waiting":
                return told
        else:
            gaps = self.unfit(s)
            if gaps:
                return answer("unsupported", gaps)
        why = self.not_now(s)
        if why:
            if not self.asked(s["run"]).exists():
                save(self.asked(s["run"]), {"at": int(self.clock())})
            return answer("waiting", why)
        if not folder.exists():
            self.prepare(s, order)
        row = self.look(folder, order)
        if row:                                             # left by a call that was cut off before the start was ordered
            if row["State"]["Status"] != "created":
                raise Held("the container of this run is %s, but its start was not written down" % row["State"]["Status"])
            self.docker("rm", row["Id"])
        now = int(self.clock())
        stop_at = min(now + s["resources"]["seconds"], s["finish_by"], s["authority"]["not_after"])
        row = self.create(s, folder, order, stop_at)
        ledger.put(self.s["state"], row["Name"].lstrip("/"), {"kind": "job", "owner": s["team"], "cpus": s["resources"]["cpus"], "memory_mib": s["resources"]["memory_mib"],
                                                              "disk_mib": s["resources"]["disk_mib"], "until": stop_at, "note": s["requester"]})
        with phase_switch.still(self.s["switch"]):          # job.py looked before the inputs were copied. From this file on the job counts as let go
            admitted = phase_switch.admits(self.s["switch"], s["key"])
            if admitted:
                save(folder / "start.json", {"container": row["Id"], "ordered_at": now, "stop_at": stop_at, "waited_seconds": now - self.since(s["run"], now)})
        if not admitted:
            self.unprepare(s)
            return answer("waiting", [TURNED])
        return self.settle(s, folder)

    def settle(self, s, folder):
        """Where this run stands. An ended one is checked, written down and tidied up, once."""
        order = spec.encode(s)
        if (folder / "order.json").read_bytes() != order:
            return answer("failed", ["this run was already submitted with another specification; that one is unchanged"])
        if (folder / "result.json").exists():
            return self.told(folder, order)
        if not (folder / "start.json").exists():
            return answer("waiting", [PREPARED])
        start = load(folder / "start.json")
        job, row = start["container"][:12], self.look(folder, order)
        if row is None:
            return self.close(s, folder, None, "its container is gone and nobody saw how it ended")
        if row["State"]["Status"] == "created":             # not started yet, or the order got lost; a second order cannot run the command twice
            if self.clock() >= start["stop_at"]:
                return self.close(s, folder, None, "it was never started, and its time is over")
            try:
                self.docker("start", row["Id"])
            except Docker as problem:
                row = self.look(folder, order)
                if row and row["State"]["Status"] == "created" and row["State"]["Error"]:       # Docker itself says that this start failed for good
                    return self.close(s, folder, None, "it could not be started: " + row["State"]["Error"][:300])
                return answer("queued", ["its start was not confirmed: " + str(problem)], job)
            row = self.look(folder, order)
            if row is None or row["State"]["Status"] == "created":
                return answer("queued", [], job)
        status = row["State"]["Status"]
        if status in ("exited", "dead"):
            return self.close(s, folder, row)
        if self.clock() > start["stop_at"] + 60:            # its own first process should have ended it a minute ago
            self.docker("kill", row["Id"])
            return answer("running", ["it was past its time and has been stopped from outside; ask again for its end"], job)
        return answer("running", [], job)

    def close(self, s, folder, row, gone=None):
        """The end: how the container ended, what it left, each output by size and digest. Then the container and the copies go."""
        wrong, outputs, state = [gone] if gone else [], [], row["State"] if row else {}
        if row and (state["Running"] or state["Pid"]):
            raise Held("the container is not shown to be empty")
        end = self.last_words(folder)
        if row:
            code = state["ExitCode"]
            if code == 125 and end:                         # a second start found the mark of the first and did nothing; the first one's end counts
                code = 120 if end["reason"] else end["exit"]
            if code or not end or end["reason"]:
                wrong.append(end.get("reason") or "exit code %s" % code)
            if state["OOMKilled"] and not end.get("reason"):
                wrong.append("memory limit: the kernel ended a process of this job")
            log = b"" if (folder / "log.txt").exists() else self.docker("logs", "--tail", "20000", row["Id"], timeout=60)
            if not (folder / "log.txt").exists():
                save(folder / "log.txt", log[-LOG_BYTES:])
        for want in s["outputs"]:
            try:
                f = open_file(folder / "out", want["path"])
                if f is None:
                    if want["required"]:
                        wrong.append("output %s is missing" % want["path"])
                    continue
                with f:
                    size = os.fstat(f.fileno()).st_size
                    if size > want["max_bytes"]:
                        wrong.append("output %s has %d bytes, at most %d" % (want["path"], size, want["max_bytes"]))
                        continue
                    size, found = sha256(f)
                outputs.append({"path": want["path"], "bytes": size, "sha256": found})
            except Held as problem:
                wrong.append(str(problem))
        start = load(folder / "start.json")
        usage = {"asked": s["resources"], "waited_seconds": start["waited_seconds"], "gpu": "not-applicable", "exit_code": end.get("exit"),
                 **{k: end.get(k) for k in ("began_at", "ended_at", "wall_seconds", "cpu_seconds", "memory_peak_bytes", "disk_peak_bytes", "left")}}
        save(folder / "result.json", {"state": "failed" if wrong else "returned", "job": start["container"][:12], "gaps": wrong, "outputs": outputs, "usage": usage,
                                      "container": {k: state.get(k) for k in ("Status", "ExitCode", "OOMKilled", "StartedAt", "FinishedAt")}})
        return self.told(folder, spec.encode(s))

    @staticmethod
    def last_words(folder):
        """What the first process of the container wrote at its end. The command could write there too, so it is read as a stranger's file: no link, no pipe, no surprise."""
        try:
            f = open_file(folder / "control", "end.json")
            if f is None:
                return {}
            with f:
                end = json.loads(f.read(65536))
            figure = lambda v: v if type(v) in (int, float) and 0 <= v < 2 ** 60 else None
            return {"reason": end["reason"] and str(end["reason"])[:500], "exit": figure(end["exit"]),
                    **{k: figure(end.get(k)) for k in ("began_at", "ended_at", "wall_seconds", "cpu_seconds", "memory_peak_bytes", "disk_peak_bytes", "left")}}
        except (Held, OSError, ValueError, KeyError, TypeError):
            return {}

    def tidy(self, folder, order):
        """After the end only: the container by its number, then the copies of the inputs and /job/tmp. out, log and records stay."""
        done = folder / "released.json"
        if not done.exists():
            row = self.look(folder, order)
            if row:
                if row["State"]["Running"] or row["State"]["Pid"]:
                    raise Held("the container runs again after its end")
                self.docker("rm", row["Id"])
                if self.look(folder, order):
                    raise Docker("docker rm: the container is still there")
            ledger.drop(self.s["state"], self.s["prefix"] + folder.name, json.loads(order)["team"])
            freed = 0
            for name in ("in", "tmp"):
                if (folder / name).exists():
                    freed += sum(p.lstat().st_blocks * 512 for p in (folder / name).rglob("*"))
                    clear(folder / name)
            save(done, {"at": int(self.clock()), "container_gone": True, "freed_bytes": freed})
        if not (folder / "receipt.json").exists():
            self.receipt(folder, json.loads(order), load(done))
            if self.asked(folder.name).exists():
                self.asked(folder.name).unlink()
        return load(done)

    def receipt(self, folder, s, done):
        """The facts of this run for the usage receipt; what was not measured is null."""
        r, start = load(folder / "result.json"), folder / "start.json"
        at, used = load(start)["ordered_at"] if start.exists() else done["at"], r["usage"]
        save(folder / "receipt.json", {
            "spec": s, "site": "Mac", "lane": "mac-1", "job": r["job"], "state": r["state"], "queued_at": self.since(folder.name, at), "started_at": used.get("began_at"), "ended_at": used.get("ended_at"),
            "requested": {k: s["resources"][k] for k in ("cpus", "memory_mib", "disk_mib", "minutes")}, "exit_code": used.get("exit_code"), "reason": "; ".join(r["gaps"]) or None,
            "usage": {**{k: used.get(k) for k in ("memory_peak_bytes", "cpu_seconds", "wall_seconds", "disk_peak_bytes")}, "reclaimed_bytes": done["freed_bytes"]}, "returned": r["outputs"]})

    def hand_over(self):
        """Tidy up what an earlier call could not, and give receipts to the program that sends them, again at every call until it has taken them. Never holds a job back."""
        for path in self.jobs.glob("*/result.json"):
            if not (path.parent / "released.json").exists():
                try:
                    self.tidy(path.parent, (path.parent / "order.json").read_bytes())
                except (Docker, Held, OSError, ValueError):
                    pass
        try:
            for path in sorted(self.jobs.glob("*/receipt.json"))[-200:] if self.s["receipts"].exists() else []:
                sent = path.with_name("receipt-sent.json")
                if not sent.exists():
                    done = subprocess.run(["/usr/bin/python3", "-IBS", str(self.s["receipts"]), "record"], input=path.read_bytes(), capture_output=True, timeout=15)
                    if done.returncode not in (0, 3):       # 3: there is one for this run already
                        return
                    save(sent, {"exit": done.returncode, "at": int(self.clock())})
        except (OSError, subprocess.SubprocessError):
            pass

    def told(self, folder, order):
        """The end as it was written down. Whether the tidying worked does not change it; what is left is tried again at every later call."""
        r = load(folder / "result.json")
        try:
            released = self.tidy(folder, order)
        except (Docker, Held, OSError, ValueError) as problem:
            released = {"container_gone": False, "freed_bytes": None, "why": str(problem)[:300]}
        return answer(r["state"], r["gaps"], r["job"], r["outputs"], str(folder / "out"), {**r["usage"], "released": released})

    def check(self, s):
        gaps = self.unfit(s)
        return answer("unsupported", gaps) if gaps else answer("waiting", self.not_now(s))

    def status(self, s):
        folder = self.jobs / s["run"]
        if not folder.exists():
            return answer("waiting", ["this run was never submitted here"])
        told = self.settle(s, folder)
        if told["state"] == "running":
            self.make_way(folder)
        return told

    def fetch(self, s):
        told, folder = self.status(s), self.jobs / s["run"]
        for row in told["outputs"]:                         # still what it was at the end
            f = open_file(folder / "out", row["path"])
            if f is None:
                raise Held("output %s is not there any more" % row["path"])
            with f:
                if sha256(f) != (row["bytes"], row["sha256"]):
                    raise Held("output %s has changed since the end" % row["path"])
        return told

    def cancel(self, s):
        """Only what has not started. A run whose start was ordered is left alone: no stop, no kill, no second start."""
        order, folder = spec.encode(s), self.jobs / s["run"]
        if not folder.exists():                             # so that a late submit of the same run does not start it
            self.prepare({**s, "inputs": []}, order)
        if (folder / "order.json").read_bytes() != order or (folder / "result.json").exists():
            return self.settle(s, folder)
        if (folder / "start.json").exists():
            return answer("running", ["已经起跑，不能撤销"], load(folder / "start.json")["container"][:12])
        save(folder / "result.json", {"state": "cancelled", "job": None, "gaps": ["cancelled before it was started"], "outputs": [], "usage": {"asked": s["resources"]}, "container": {}})
        return self.told(folder, order)

    def unprepare(self, s):
        """The way back has begun, and this run was cut off between its container and its start order. The container that never ran and the row in the
        ledger go; the run is neither ended nor cancelled. Under the same lock as every start. Anything else is left exactly as it is."""
        folder, order = self.jobs / s["run"], spec.encode(s)
        told = self.status(s)
        if told["gaps"] != [PREPARED]:
            return told
        row = self.look(folder, order)
        if row:
            now = row["State"]
            if now["Status"] != "created" or now["Running"] or now["Pid"] or now["StartedAt"][:5] not in ("", "0001-"):
                raise Held("the container of this run is %s, but its start was not written down; nothing was given back" % now["Status"])
            self.docker("rm", row["Id"])                    # without force: Docker itself refuses one that runs
            if self.look(folder, order):
                raise Docker("docker rm: the container is still there")
        ledger.drop(self.s["state"], self.s["prefix"] + folder.name, s["team"])
        return told

    def ready(self, make=False):
        s, gaps = self.s, []
        if make:
            s["state"].mkdir(mode=0o700, parents=True, exist_ok=True)
            for folder in (self.jobs, s["state"] / "docker-empty", s["state"] / "asked"):
                folder.mkdir(mode=0o700, exist_ok=True)
        info = s["state"].lstat() if s["state"].exists() else None
        if info is None or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or any(not (s["state"] / name).is_dir() for name in ("jobs", "docker-empty", "asked")):
            gaps.append("the state folder is not there or not private")
        try:
            for name, image in s["environments"].items():
                if self.docker("image", "inspect", "--format", "{{.Id}}", image).decode().strip() != image:
                    gaps.append("the image of %s is not the expected one" % name)
            if len(load(s["account"])["remaining"]) != 2:
                gaps.append("the container budget of the Mac cannot be read")
        except (Docker, OSError, ValueError, KeyError) as problem:
            gaps.append(str(problem))
        return {"ready": not gaps, "gaps": gaps}


def answer(state, gaps=(), job=None, outputs=(), folder=None, usage=None):
    return {"state": state, "job": job, "gaps": list(gaps), "outputs": list(outputs), "folder": folder, "usage": usage or {}}


def locked(state, seconds=30):
    """One call at a time. The lock is the open file itself, so it goes with the process."""
    fd = os.open(state / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    until = time.monotonic() + seconds
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= until:
                os.close(fd)
                return None
            time.sleep(.2)


def run(node, verb, raw):
    try:
        s = spec.parse(raw)
    except spec.Refused as problem:
        return answer("unsupported", [str(problem)])
    lock = locked(node.s["state"])
    if lock is None:
        return answer("waiting", ["another call is at work here; ask again"])
    folder = node.jobs / s["run"]
    try:
        return getattr(node, verb)(s)
    except Held as problem:
        return answer("held", [str(problem)])
    except Wrong as problem:
        return answer("failed", [str(problem) + "; nothing was started"])
    except (Docker, OSError, ValueError, KeyError) as problem:  # not known is never told as an end
        open_start = (folder / "start.json").exists()
        return answer("running" if open_start else "waiting", ["not known just now: %s: %s" % (type(problem).__name__, str(problem)[:300])],
                      load(folder / "start.json")["container"][:12] if open_start else None)
    finally:
        node.hand_over()
        os.close(lock)


def main(argv):
    node = Node(setting())
    if argv in (["ready"], ["ready", "--make"]):
        told = node.ready(len(argv) == 2)
        print(json.dumps(told, sort_keys=True))
        return 0 if told["ready"] else 1
    if len(argv) == 3 and argv[:2] == ["submit", "--inputs"] and os.path.isabs(argv[2]):
        node.inputs, argv = Path(argv[2]), argv[:1]
    if len(argv) != 1 or argv[0] not in ("check", "submit", "status", "cancel", "fetch", "unprepare"):
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps(run(node, argv[0], sys.stdin.buffer.read(spec.MIB + 1)), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
