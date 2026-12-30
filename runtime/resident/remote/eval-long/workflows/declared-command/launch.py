"""One command from one job specification (agent-infra.job/1), as a long job on NODEB. No job needs a program of its own.

long_owner.py starts what plan() returns inside the limited unit. input.json is the specification itself, environment.json the installed catalogue."""
import importlib.util
import json
import os
from pathlib import Path
import time

from coexist import need
from joint import directory, pinned
from long_resources import BASE, WORK
from long_ticket import digest

HERE = Path(__file__).resolve().parent
NAME, MIB, CLOSE_OUT = "declared-command", 2**20, 30
SPEC = "@@PIN_JOB_SPEC@@"

# First process inside the sandbox. It runs the command once, keeps its combined output, and lists the outputs when it has ended.
KEEPER = r"""
import json, os, resource, signal, subprocess, sys, time
sys.path.insert(0, '/job/code')
import spec
s = spec.parse(open('/job/spec.json', 'rb').read())
log = os.open('/job/case/command.log', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
began = time.time()
child = subprocess.Popen(s['command'], cwd=spec.OUT, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
signal.signal(signal.SIGTERM, lambda *_: child.terminate())
code = child.wait()
ended, used, problem, files = time.time(), resource.getrusage(resource.RUSAGE_CHILDREN), None, []
if code == 0:
    try:
        files = spec.collect(s, spec.OUT)
    except (OSError, ValueError) as why:
        problem = str(why)[:300]
row = dict(schema='agent-infra.outputs/1', run=s['run'], exit=code, problem=problem, files=files, started_at=int(began), ended_at=int(ended),
           wall_seconds=round(ended - began, 3), cpu_seconds=round(used.ru_utime + used.ru_stime, 3))
with open('/job/case/manifest.json', 'xb') as stream:
    stream.write(spec.encode(row))
    stream.flush()
    os.fsync(stream.fileno())
sys.exit(0 if code == 0 and problem is None else code if 0 < code < 126 else 1)
"""


def specification():
    raw = pinned(HERE / "spec.py", 131072)
    need(digest(raw) == SPEC, "installed file differs: spec.py")
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("@@NAMESPACE@@_job_spec", loader=None))
    exec(compile(raw, str(HERE / "spec.py"), "exec"), module.__dict__)
    return module


S = specification()


def check(verified):
    """The specification of this Run and its tools, once the signed order says exactly what the specification says."""
    o, _, g, _ = verified
    folder = directory(BASE / "authority/approvals" / o["run"])
    raw, catalogue = pinned(folder / "input.json", MIB), pinned(HERE / "catalog.json", 131072)
    s = S.parse(raw)
    r = s["resources"]
    need(o["workflow"] == NAME and digest(raw) == o["input_sha256"] and digest(catalogue) == g["environment_sha256"]
         and pinned(folder / "environment.json", 131072) == catalogue, "another specification or catalogue")
    need(o["parameters"] == {"spec_sha256": digest(raw), "catalogue_sha256": digest(catalogue)}, "order names another specification")
    need((o["key"], o["run"], o["retention"]) == (s["key"], s["run"], s["retention"])
         and o["limits"] == {"cpus": r["cpus"], "memory_mib": r["memory_mib"], "disk_mib": r["disk_mib"], "seconds": r["seconds"]}, "order and specification differ")
    row = json.loads(catalogue)["environments"][s["environment"]]["NODEB"]
    need(row["lock"] is None and os.access("/usr/bin/bwrap", os.X_OK), "this environment is for short jobs only")
    for name, _ in row["readonly"]:
        need(os.path.realpath(name) == name and os.path.isdir(name), "tool folder is absent or not direct: " + name)
    given = directory(BASE / "inputs" / o["run"])
    need({p.name for p in given.iterdir()} == {"in"}, "input folder")
    return s, row, directory(given / "in"), folder


def plan(verified, out, stop):
    s, row, given, folder = check(verified)
    need(directory(out) == WORK / s["run"] / "case" and not any(out.iterdir()) and time.time() + 2 * CLOSE_OUT < stop, "not an empty folder of this Run, or too late")
    listed = {r["path"]: (r["bytes"], r["sha256"]) for r in s["inputs"]}
    found = {p.relative_to(given).as_posix(): p for p in given.rglob("*") if not p.is_dir() or p.is_symlink()}
    need(set(found) == set(listed), "staged inputs are not the listed ones")
    for name, path in found.items():
        info = path.lstat()
        need(info.st_nlink == 1 and (info.st_size, S.file_digest(path)) == listed[name], "staged input differs: " + name)
    (out / "out").mkdir(mode=0o700)
    env = {"PATH": row["path"], "HOME": S.TMP, "TMPDIR": S.TMP, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", **row["variables"], **s["variables"],
           "JOB_IN": S.IN, "JOB_OUT": S.OUT, "JOB_CPUS": ",".join(map(str, sorted(os.sched_getaffinity(0)))), "JOB_STOP_AT": str(int(stop) - CLOSE_OUT),
           "JOB_HOST_PIDNS": os.readlink("/proc/self/ns/pid")}
    argv = ["/usr/bin/bwrap", "--unshare-all", "--new-session", "--die-with-parent", "--clearenv", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--size", str(512 * MIB), "--tmpfs", "/dev/shm", "--size", str(256 * MIB), "--tmpfs", "/tmp",
            "--ro-bind", "/sys/devices/system", "/sys/devices/system"]
    for name in ("/etc/ld.so.cache", "/etc/alternatives", "/etc/passwd", "/etc/group", "/etc/hosts", "/etc/nsswitch.conf", "/etc/openmpi", "/etc/pmix"):
        argv += ["--ro-bind-try", name, name]
    for name, seen in row["readonly"]:
        argv += ["--ro-bind", name, seen]
    # Temporary files count as memory here: long_owner.py accepts nothing but plain files in the job's folder on disk.
    argv += ["--ro-bind", str(given), S.IN, "--bind", str(out), "/job/case", "--bind", str(out / "out"), S.OUT, "--size", str(s["resources"]["memory_mib"] * MIB // 4),
             "--tmpfs", S.TMP, "--ro-bind", str(folder / "input.json"), "/job/spec.json", "--ro-bind", str(HERE / "spec.py"), "/job/code/spec.py", "--chdir", S.OUT]
    for name, value in sorted(env.items()):
        argv += ["--setenv", name, value]
    return [*argv, "--", "/usr/bin/python3", "-IBS", "-c", KEEPER]
