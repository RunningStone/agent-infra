"""给 takt 看的机器：大小和余量都是这个 slot 的，不是整台 @@REMOTE_NODE@@ 的。

takt v0.4.4 从 /proc 读内存、压力和 CPU，从 /sys/fs/cgroup 读每条作业的用量，没有别的
设置可用。所以不改它的代码，只在它自己的挂载空间里，把这几个文件换成 slot 的数。
"""
import os
import time
from pathlib import Path

from cgroups import pairs, working

HERTZ = os.sysconf("SC_CLK_TCK")
# takt 按这个固定路径找作业的 cgroup，真实位置是本单元的 jobs 分支
SLICE = "/sys/fs/cgroup/user.slice/user-{0}.slice/user@{0}.service/takt.slice/takt-jobs.slice"


def memory_text(total, used, cache):
    """MemAvailable 决定 takt 还敢不敢起新的。单位是字节。"""
    free = max(total - used - cache, 0)
    rows = (("MemTotal", total), ("MemFree", free), ("MemAvailable", max(total - used, 0)), ("Buffers", 0),
            ("Cached", cache), ("SReclaimable", 0), ("SwapTotal", 0), ("SwapFree", 0))
    return "".join(f"{name + ':':<16}{value // 1024:>12} kB\n" for name, value in rows)


def cpu_text(cpus, user_usec, system_usec, elapsed, boot):
    """按 slot 的核数折算的忙闲。补足空白，让每次写入一样长。"""
    user, system = (int(value * HERTZ / 1e6) for value in (user_usec, system_usec))
    idle = max(int(elapsed * cpus * HERTZ) - user - system, 0)
    return f"cpu  {user:>15} 0 {system:>15} {idle:>15} 0 0 0 0 0 0\nbtime {boot}\n"


class View:
    def __init__(self, tree, folder, memory, reserve, cpus):
        self.tree, self.folder = tree, Path(folder)
        self.memory, self.reserve, self.cpus = memory, reserve, cpus
        self.start = time.monotonic()
        self.base = pairs(tree.read("cpu.stat"))
        self.boot = next(line.split()[1] for line in Path("/proc/stat").read_text().splitlines()
                         if line.startswith("btime"))
        self.files = {name: os.open(self.folder / name, os.O_RDWR | os.O_CREAT, 0o600)
                      for name in ("meminfo", "stat")}
        (self.folder / "controllers").write_text("cpu memory pids\n")
        self.refresh()

    def used(self):
        """整个 slot 用掉的，和试跑那一份折算成的，取紧的一个。"""
        whole = working(self.tree.root)
        jobs = working(self.tree.branch("jobs"))
        return min(max(whole, jobs + self.reserve), self.memory)

    def refresh(self):
        cache = pairs(self.tree.read("memory.stat"))["inactive_file"]
        used = self.used()
        self.write("meminfo", memory_text(self.memory, used, min(cache, self.memory - used)))
        now = pairs(self.tree.read("cpu.stat"))
        self.write("stat", cpu_text(self.cpus, now["user_usec"] - self.base["user_usec"],
                                    now["system_usec"] - self.base["system_usec"],
                                    time.monotonic() - self.start, self.boot))

    def write(self, name, text):
        os.pwrite(self.files[name], text.encode(), 0)       # 原地改：挂载认的是这个文件，不能改名替换

    def mounts(self):
        """bwrap 参数。压力直接挂 cgroup 自己的文件，格式和 /proc/pressure 一样。"""
        jobs = SLICE.format(os.getuid())
        root = self.tree.root
        return ["--ro-bind", str(self.folder / "meminfo"), "/proc/meminfo",
                "--ro-bind", str(self.folder / "stat"), "/proc/stat",
                "--ro-bind", str(root / "memory.pressure"), "/proc/pressure/memory",
                "--ro-bind", str(root / "cpu.pressure"), "/proc/pressure/cpu",
                "--tmpfs", "/sys/fs/cgroup",
                "--ro-bind", str(self.folder / "controllers"), "/sys/fs/cgroup/cgroup.controllers",
                "--dir", jobs, "--ro-bind", str(root / "jobs"), jobs]
