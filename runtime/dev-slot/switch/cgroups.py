"""slot 自己那棵 cgroup。只在本单元的子树里建目录和设上限，不找 systemd，不碰别处。"""
import os
import signal
import subprocess
import time
from pathlib import Path

MIB = 1 << 20
MOUNT = Path("/sys/fs/cgroup")
CONTROLLERS = ("cpu", "memory", "pids")
COMMAND_MOST = 16383 * MIB      # 和@@EXTERNAL_PEER_LABEL@@ 的约定：单条命令到 16 GiB 就要先拿书面空档，所以位里任何一条都到不了


class NotContained(Exception):
    """总量封不住，不能开工。"""


def path_of(pid="self"):
    """进程在本 cgroup 名字空间里的路径，例如 /agents。"""
    for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return line[3:]
    raise NotContained("这台机器不是 cgroup v2")


def number(text):
    text = text.strip()
    return None if text == "max" else int(text)


def pairs(text):
    return {key: int(value) for key, value in (line.split() for line in text.splitlines())}


class Tree:
    """本单元的根和四个分支：main 是开关脚本，takt、agents（Runner 和步骤）、jobs（试跑）。"""

    BRANCHES = ("main", "takt", "agents", "jobs")
    KEEPER = "owner"            # 长票那一侧的看守进程自己待的子组，不碰

    def __init__(self, root=None):
        self.root = Path(root) if root else MOUNT / path_of().lstrip("/")

    def read(self, name):
        return (self.root / name).read_text()

    def limits(self):
        quota, period = self.read("cpu.max").split()
        return dict(memory=number(self.read("memory.max")), swap=number(self.read("memory.swap.max")),
                    cpus=None if quota == "max" else int(quota) / int(period), pids=number(self.read("pids.max")))

    def verify(self, memory_mib, cpus, unit):
        """动手之前先确认：这是给我们的那个单元，已经委派，里面没有别的东西，外层上限已经封好。只读。"""
        self.alone(unit)
        have = self.limits()
        if have["memory"] is None or have["memory"] > memory_mib * MIB:
            raise NotContained("单元的内存上限没有封住，或大于票上的数")
        if have["swap"] != 0:
            raise NotContained("单元还能用 swap，内存总量封不住")
        if have["cpus"] is None or have["cpus"] > cpus:
            raise NotContained("单元的 CPU 上限没有封住，或大于票上的数")
        if have["pids"] is None:
            raise NotContained("单元没有进程数上限")
        missing = set(CONTROLLERS) - set(self.read("cgroup.controllers").split())
        if missing:
            raise NotContained("单元没有委派这些控制器：" + "、".join(sorted(missing)))
        return have

    def delegated(self, unit):
        """用户级的 systemd 255 不在 cgroup 上写委派标记，所以直接问它。看不到 systemd 时，认长票那一侧核过以后写的标记。"""
        if self.root != MOUNT:
            return subprocess.run(["systemctl", "--user", "show", "--property=Delegate", "--value", unit],
                                  capture_output=True, text=True, timeout=10).stdout.strip() == "yes"
        try:
            return os.getxattr(self.root, "user.delegate") == b"1"
        except OSError:
            return False

    def alone(self, unit):
        """单元专属：名字对得上，根里只有本进程，没有来历不明的子组。有一样不对就原样退出。"""
        if self.root == MOUNT:                  # 有自己的 cgroup 名字空间，看不到单元名，只看得到自己这一棵
            if not (self.root / "memory.max").exists():
                raise NotContained("不在自己的单元里")
        elif self.root.name != unit:
            raise NotContained(f"现在在 {self.root.name} 里，不是 {unit}")
        if not self.delegated(unit):
            raise NotContained("systemd 没有把这个单元委派给我们")
        if self.read("cgroup.procs").split() != [str(os.getpid())]:
            raise NotContained("单元根里还有别的进程")
        strange = sorted(path.name for path in self.root.iterdir() if path.is_dir() and path.name != self.KEEPER)
        if strange:
            raise NotContained("单元里已经有别的子组：" + "、".join(strange))

    def build(self, memory, reserve):
        """建分支，只挪本进程。根里不能留进程，否则内核不让子 cgroup 设内存上限。"""
        for name in self.BRANCHES:
            (self.root / name).mkdir()          # 已经有同名的就失败，不接手
        (self.root / "main" / "cgroup.procs").write_text(str(os.getpid()))
        enable = " ".join("+" + name for name in CONTROLLERS)
        (self.root / "cgroup.subtree_control").write_text(enable)
        (self.root / "jobs" / "cgroup.subtree_control").write_text(enable)
        # 试跑合起来到不了整个 slot 的上限，给 agent 自己留出一块。先压慢，再到顶。
        jobs, agents = self.root / "jobs", self.root / "agents"
        (jobs / "memory.high").write_text(str(memory - reserve - 1024 * MIB))
        (jobs / "memory.max").write_text(str(memory - reserve))
        (agents / "memory.low").write_text(str(reserve))
        # 没走试跑的命令和 agent 自己都在这个分支里。它也封顶，命令从哪条路起都到不了 16 GiB。
        (agents / "memory.max").write_text(str(command_top(memory, reserve)))
        for name in ("main", "takt"):
            (self.root / name / "memory.min").write_text(str(128 * MIB))
            (self.root / name / "cpu.weight").write_text("500")

    def branch(self, name):
        return self.root / name


def command_top(memory, reserve):
    """位里随便哪一条命令最多能用多少。留出的 reserve 给开关脚本、takt、看守进程和另一个分支。"""
    return min(memory - reserve, COMMAND_MOST)


def enter(group, argv):
    """让 argv 从第一条指令起就在这个 cgroup 里。"""
    return ["/bin/sh", "-c", 'echo $$ > "$0/cgroup.procs" && exec "$@"', str(group), *argv]


def working(group):
    """用掉而且要不回来的内存：不算可以随时丢掉的文件缓存。"""
    stat = pairs((group / "memory.stat").read_text())
    return max(int((group / "memory.current").read_text()) - stat["inactive_file"], 0)


def members(group):
    """这个 cgroup 和它下面所有的进程号。"""
    found = []
    for folder, _, _ in os.walk(group):
        try:
            found += [int(pid) for pid in Path(folder, "cgroup.procs").read_text().split()]
        except OSError:
            pass
    return found


def populated(group):
    try:
        return pairs((group / "cgroup.events").read_text())["populated"] == 1
    except FileNotFoundError:
        return False


def terminate(group):
    """先礼貌地请它们停。只发给此刻确实在这个 cgroup 里的进程。"""
    for pid in members(group):
        try:
            handle = os.pidfd_open(pid)
        except ProcessLookupError:
            continue
        try:
            if pid in members(group):
                signal.pidfd_send_signal(handle, signal.SIGTERM)
        except ProcessLookupError:
            pass
        finally:
            os.close(handle)


def kill(group):
    """内核一次停掉整个 cgroup，不按名字也不按进程号找。"""
    try:
        (group / "cgroup.kill").write_text("1")
    except FileNotFoundError:
        pass


def remove(group):
    """自底向上删空目录。还有进程时内核会拒绝，那就留着。"""
    for folder, _, _ in os.walk(group, topdown=False):
        try:
            os.rmdir(folder)
        except OSError:
            pass
    return not group.exists()


class Trial:
    """一条试跑的 cgroup。名字按 takt 认作业的写法，takt 就能量到它真实的用量。"""

    def __init__(self, tree, job, attempt, memory, cpus, pids):
        self.path = tree.branch("jobs") / f"takt-{job}-r{attempt}.scope"
        self.path.mkdir()
        self.write("memory.max", memory)
        self.write("memory.swap.max", 0)
        self.write("memory.oom.group", 1)       # 超限时整条一起停，不留半条
        self.write("cpu.max", f"{int(cpus * 100000)} 100000")
        self.write("pids.max", pids)

    def write(self, name, value):
        (self.path / name).write_text(str(value))

    def admit(self, pid):
        self.write("cgroup.procs", pid)

    def used(self):
        """结束后的用量。own_limit 表示撞的是自己的上限，不是整个 slot 的。"""
        event = pairs((self.path / "memory.events").read_text())
        return dict(peak=int((self.path / "memory.peak").read_text()),
                    cpu_ms=pairs((self.path / "cpu.stat").read_text())["usage_usec"] // 1000,
                    killed=event["oom_kill"] > 0, own_limit=event["oom"] > 0)

    def close(self, wait=10):
        """停掉剩下的进程并删目录。返回停掉了几个。"""
        left = len(members(self.path))
        if left:
            kill(self.path)
        end = time.monotonic() + wait
        while not remove(self.path) and time.monotonic() < end:
            time.sleep(0.02)
        return left
