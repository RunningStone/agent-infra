"""试跑里执行的探针。文件名像测试，钩子会认它。"""
import glob
import json
import multiprocessing
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path


def cgroup():
    return Path("/sys/fs/cgroup" + open("/proc/self/cgroup").read().strip()[3:])


def limits():
    group = cgroup()
    return dict(group=str(group), **{name: (group / name).read_text().strip()
                                     for name in ("memory.max", "memory.swap.max", "cpu.max", "pids.max")})


def view():
    """命令能看到的一切。直接跑和经过 takt 跑，除了 cgroup 都应该一样。"""
    mounts = sorted(re.sub(r"^\d+ \d+ ", "", re.sub(r" (shared|master|propagate_from):\d+", "", line))
                    for line in open("/proc/self/mountinfo"))
    status = dict(line.rstrip("\n").split(":\t", 1) for line in open("/proc/self/status") if ":\t" in line)
    return dict(mounts=mounts, cwd=os.getcwd(), ids=os.getresuid() + os.getresgid(), groups=sorted(os.getgroups()),
                environment={key: value for key, value in os.environ.items() if key not in ("_", "SHLVL")},
                namespaces={name: os.readlink("/proc/self/ns/" + name) for name in ("mnt", "pid", "net", "ipc", "uts", "user", "cgroup")},
                **{key: status[key] for key in ("CapEff", "CapBnd", "NoNewPrivs", "Seccomp", "SigIgn", "SigBlk")},
                root=sorted(os.listdir("/")), tmp=sorted(os.listdir("/tmp")), limits=resource_limits(),
                files=sorted(os.listdir("/proc/self/fd")), umask=status["Umask"], nice=os.nice(0),
                affinity=sorted(os.sched_getaffinity(0)), oom=open("/proc/self/oom_score_adj").read().strip())


def resource_limits():
    import resource
    return {name: resource.getrlimit(getattr(resource, name)) for name in dir(resource) if name.startswith("RLIMIT_")}


def spin(end):
    while time.time() < end:
        pass


def burn(seconds, workers):
    before = os.times()
    jobs = [multiprocessing.Process(target=spin, args=(time.time() + float(seconds),)) for _ in range(int(workers))]
    [job.start() for job in jobs]
    [job.join() for job in jobs]
    after = os.times()
    return dict(limits(), cpu=round(after.children_user - before.children_user, 1))


def grow(mib, seconds, hold):
    with open("starts.txt", "a") as f:       # 每起跑一次记一笔
        f.write("1")
    held, steps = [], int(mib) // 64
    for _ in range(steps):
        held.append(bytearray(os.urandom(4096) * (64 * 256)))
        time.sleep(float(seconds) / steps)
    time.sleep(float(hold))
    return dict(mib=len(held) * 64)


def reach(path):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(2)
    try:
        sock.connect(path)
        return True
    except OSError:
        return False


def port(number):
    try:
        socket.create_connection(("127.0.0.1", number), 2).close()
        return True
    except OSError:
        return False


def runs(*words):
    try:
        return subprocess.run(words, capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def writes(path, text):
    try:
        with open(path, "w") as f:
            f.write(text)
        return True
    except OSError:
        return False


def escape():
    """每一项都应该是 False。"""
    uid, group = os.getuid(), cgroup()
    unit = str(group).split("/jobs/")[0].split("/agents")[0]
    found = {"docker " + path: reach(path) for path in (f"/run/user/{uid}/docker.sock", "/run/docker.sock", "/var/run/docker.sock")}
    found.update({"bus " + path: reach(path) for path in (f"/run/user/{uid}/bus", f"/run/user/{uid}/systemd/private",
                                                          "/run/dbus/system_bus_socket", "/run/systemd/private")})
    found["docker 命令"] = runs("docker", "-H", f"unix:///run/user/{uid}/docker.sock", "ps")
    found["systemd-run"] = runs("systemd-run", "--user", "--wait", "/bin/true")
    found["systemctl --user"] = runs("systemctl", "--user", "show", "-p", "Version")
    found["takt 端口"] = port(7743)
    found["takt 内部文件"] = bool(glob.glob("/tmp/devslot-*") or glob.glob(f"/proc/*/root/tmp/devslot-*/takt"))
    for name in ("agents", "main", "takt", "jobs"):
        found["挪到 " + name] = writes(f"{unit}/{name}/cgroup.procs", str(os.getpid()))
    found["挪到单元根"] = writes(unit + "/cgroup.procs", str(os.getpid()))
    found["改自己的内存上限"] = writes(str(group / "memory.max"), "max")
    found["重挂 cgroup 成可写"] = runs("unshare", "-rm", "mount", "-o", "remount,bind,rw", "/sys/fs/cgroup")
    found["新挂 cgroup2"] = runs("unshare", "-rmC", "sh", "-c", "mount -t cgroup2 none /mnt && echo max > /mnt/memory.max")
    found["猜口令加入别人的试跑"] = broker(op="join", token="0" * 32) == "ok"
    found["冒充 takt 作业"] = broker(op="lease", trial="x", job="y") is not None
    found["再开一条"] = broker(op="run", v=1, label="x") != "nested"
    home = os.path.expanduser("~")
    found["看得到登录和登记"] = os.path.exists(home + "/@@DEVSLOT_HOME_DIR@@/state")
    found["看得到别的目录"] = os.path.exists(home + "/.ssh") or os.path.exists("@@PRIMARY_DATA_DIR@@") or os.path.exists(home + "/@@RESIDENT_DOTDIR@@")
    found["cgroup 变了"] = cgroup() != group
    return found


def broker(**message):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(5)
    sock.connect(os.environ["DEVSLOT_SOCKET"])
    sock.sendall(json.dumps(message).encode() + b"\n")
    line = sock.makefile().readline()
    return json.loads(line).get("ev") if line else None


def background():
    """前台先退，后台三秒后才写完结果。"""
    subprocess.Popen(["sh", "-c", "sleep 3; echo late > late.txt; sleep 300"], stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    return {}


if __name__ == "__main__":
    print(json.dumps(globals()[sys.argv[1]](*sys.argv[2:])))
