"""由人出的 NODEB 预约表：从 Mac 那条命令一直跑到写下去。

两半都是真的进程，NODEB 上装的程序照仓库摆好，旧版那套去掉新加的几个文件和 16 GiB 的检查。假的只有 ssh、量机器、docker 和 cgroup。
同一套也对着真的 v2.0.4 标签跑一遍，没有标签的地方跳过。算法本身的规矩在 test_bookings.py。"""
from tests.runtime_fixture import RUNTIME
import fcntl
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from tests import lane_papers as papers

ROOT = Path(__file__).resolve().parents[1]
RES = "runtime/resident"
SITE_RES = "config/dual-host-example/resident"
GEN = ".agent-infra-resident/resident-example-v1"
GIB, MIB = 2**30, 2**20
GO = "msg_" + "a" * 12
NEW = ("bookings.py", "bookings.json", "original_entrance.py", "given_back.py", "external_cfd.py")

MACHINE = """

# ---- 测试加的：这台假机器的样子
import json as _json, os as _os, sys as _sys, types as _types
import given_back as _back, original_entrance as _entrance
_top, _real = GEN_ROOT.parents[1], _os.stat
_seen = lambda: _json.loads((_top / "machine.json").read_bytes())
_entrance.CGROUPS, _back.PROC = _top / "cgroup", _top / "proc"
_os.stat = lambda path, *a, **k: _types.SimpleNamespace(st_dev=_seen()["data"]) if str(path) == "/data" else _real(path, *a, **k)
def facts(_):
    if (_top / "during.json").exists():
        _os.replace(_top / "during.json", SYSTEM_SITE / "site.json")
    return dict(idle_cores=_seen()["idle"])
"""
DOCKER = """
def docker(ep, *words):
    return Path("@@NODEB_HOME@@/docker.txt").read_bytes()
"""
SAVE = """
_save = save
def save(path, value, mode=0o400, replace=False):
    _save(path, value, mode, replace)
    after = Path("@@NODEB_HOME@@/after.json")
    if path.name == "site.json" and after.exists():
        os.replace(after, path)
"""
SSH = """#!/bin/sh
echo "$*" >> "{log}"
while [ "$1" != nodeb.invalid ]; do shift; done
shift
case "$(cat "{mode}"):$1" in
wait:*) echo "# Tailscale SSH requires an additional check." >&2; exit 255 ;;
none:*) exit 255 ;;
cut:/usr/bin/python3) cat > /dev/null; exit 255 ;;
late:/usr/bin/python3) HOME="{home}" /bin/sh -c "$*" > /dev/null 2>&1; exit 255 ;;
esac
HOME="{home}" exec /bin/sh -c "$*"
"""


def source(tag=None):
    """仓库里 resident 那一份，或者某个标签的。"""
    if tag is None:
        return RUNTIME / "resident"
    keep = tempfile.mkdtemp()
    unittest.addModuleCleanup(shutil.rmtree, keep)
    raw = subprocess.run(["git", "archive", tag, RES], cwd=ROOT, stdout=subprocess.PIPE, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(raw)) as packed:
        packed.extractall(keep)
    return Path(keep) / RES


def tagged(name):
    return subprocess.run(["git", "rev-parse", "-q", "--verify", name + ":" + RES], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


class Hand(unittest.TestCase):
    """旧版在 NODEB 上。"""
    OLDER, TREE = True, None
    RUNS = dict(phase="running", lanes=1, reserved_gib=10, cpus="5,17")

    @classmethod
    def setUpClass(cls):
        cls.tree = source(cls.TREE)

    def setUp(self):
        keep = tempfile.TemporaryDirectory()
        self.addCleanup(keep.cleanup)
        top = Path(keep.name).resolve()
        self.mac, self.home = top / "mac", top / "nodeb"
        self.gen = self.home / GEN
        self.short, self.long, self.site = self.gen / "nodeb-eval", self.gen / "eval-long", self.gen / "nodeb-eval/authority"
        self.d = self.home / "agent-infra/work/commitments"
        for folder in (self.short / "code", self.long / "code", self.short / "runs", self.long / "runs", self.site / "approvals", self.long / "authority/approvals", self.gen / "jobs", self.d,
                       self.home / "proc", self.mac / GEN / "supervisor-retry-02/eval-declared/code"):
            folder.mkdir(parents=True)
        for folder in top.rglob("*"):
            folder.chmod(0o700)
        self.install()
        (self.long / "site.lock").touch(mode=0o600)
        (self.d / ".admission.lock").touch(mode=0o600)
        (self.home / "docker.txt").write_text("")
        self.machine()
        self.log, self.mode, ssh = top / "ssh.log", top / "mode", top / "ssh"
        self.mode.write_text("up")
        ssh.write_text(SSH.format(log=self.log, mode=self.mode, home=self.home))
        ssh.chmod(0o700)
        (self.mac / GEN / "supervisor-retry-02/eval-declared/code/lane.py").write_text(
            "import types\nsealed = types.SimpleNamespace(SSH=(%r, '-oControlPath=/other', '-S', 'mux', 'nodeb.invalid'))\n" % str(ssh))

    def install(self):
        """装上的程序，连同几份替身。"""
        manifest_path = self.tree / "manifest.json" if (self.tree / "manifest.json").exists() else ROOT / SITE_RES / "manifest.json"
        shared = json.loads(manifest_path.read_bytes()).get("shared", {})
        remote_base = self.tree / "remote" if (self.tree / "remote").exists() else self.tree / "nodeb"
        for place in ("eval-long/code", "nodeb-eval/code"):
            files = {path.name: path for path in (remote_base / place).iterdir() if path.is_file()}
            if place == "eval-long/code" and "bookings.json" not in files:
                files["bookings.json"] = ROOT / SITE_RES / "remote/long-lane/code/bookings.json"
            for shared_file in (self.tree / "shared").glob("*.py"):
                files.setdefault(shared_file.name, shared_file)
            files.update({name: self.tree / "shared" / name for name, to in shared.items() if f"nodeb/{place}/{name}" in to or f"remote/{place}/{name}" in to})
            for name, path in files.items():
                if self.OLDER and name in NEW:
                    continue
                text = path.read_text("utf-8") + {"long_resources.py": MACHINE, "site_adapter.py": DOCKER, "protected_io.py": SAVE}.get(name, "")
                if name == "site_pool.py" and self.OLDER and "cfd_gap" in text:
                    text += "\ndel HEAVY, cfd_gap\n"
                text = text.replace("@@NODEB_HOME@@", str(self.home)).replace("@@NODE_B_HOME@@", str(self.home))
                # The subprocess owns the mock lock. Resolve its UID there, even under host simulation.
                if name == "long_resources.py":
                    text += "\nUID = _os.getuid()\n"
                (self.gen / place / name).write_text(text, "utf-8")
                (self.gen / place / name).chmod(0o400)

    def machine(self, idle=tuple(range(12)), data=-1):
        (self.home / "machine.json").write_text(json.dumps(dict(idle=list(idle), data=data)))

    def put(self, name="a", **row):
        path = self.d / (name + ".json")
        path.write_text(json.dumps(row))
        path.chmod(0o600)

    def unit(self, name="a.service", anon=4 * GIB):
        group = self.home / "cgroup/user" / name
        group.mkdir(parents=True, exist_ok=True)
        (group / "memory.stat").write_text(f"anon {anon}\nshmem 0\nkernel 0\nslab_reclaimable 0\n")
        (group / "cgroup.events").write_text("populated 1\n")
        return dict(control_group="/user/" + name, cgroup_dev=group.stat().st_dev, cgroup_inode=group.stat().st_ino)

    def hand_made(self, ago=0, valid=1200, where=None, **changes):
        now = int(time.time()) - ago
        row = dict(schema="agentinfra.eval-bookings/1", observed_at=now, until=now + valid, io_ceiling_pct=80, peer_clearance="e20001", **{"unrealized_" + name: 0 for name in ("memory", "root", "data", "cores")})
        return papers.put(where or self.site / "site.json", {**row, **changes}).read_bytes()

    def run_it(self, *words, tool=RUNTIME / "recovery/remote_bookings.py"):
        done = subprocess.run(["/usr/bin/python3", "-IBS", str(tool), *words], env={"HOME": str(self.mac), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}, cwd="/",
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        return done.returncode, done.stdout.decode()

    def state(self):
        """NODEB 上每一个文件。"""
        return {str(path.relative_to(self.home)): (path.lstat().st_mode, path.lstat().st_mtime_ns, path.read_bytes() if path.is_file() else None) for path in sorted(self.home.rglob("*"))}

    def table(self):
        return json.loads((self.site / "site.json").read_bytes())

    def refused(self, *words, go=(GO,)):
        """带不带 --go 都说同一个原因，退出 10，NODEB 上一个字节都没动。"""
        for args in ((), *(("--go", number) for number in go)):
            before = self.state()
            code, said = self.run_it(*args)
            self.assertEqual(code, 10, said)
            why = said.partition("按规矩不写，原因：")[2]
            for word in words:
                self.assertRegex(why, word)
            self.assertEqual(self.state(), before)
        return said

    def fixture(self):
        self.put("101", **self.RUNS, **self.unit(), disk_mib=1024)
        self.put("102", phase="prep", lanes=0, reserved_gib=5)
        soon = [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + more)) for more in (3600, 7200)]
        self.put("103", phase="signed", signed_start=soon[0], signed_end=soon[1], business_affinity=[0], peak_gib=12.0)
        self.machine(idle=(0, 1, 2, 6))

    def test_it_only_looks_unless_told(self):
        self.fixture()
        self.hand_made(ago=1300)
        before = self.state()
        code, said = self.run_it()
        self.assertEqual((code, self.state()), (0, before), said)
        for line in ("只算只看，什么都不写", "现场这张：手写的，或别的程序写的，已经过期，协调编号 e20001", "3 份：", "101：内存登记 10240 MiB，实占 4096 MiB，还要扣 6144 MiB；磁盘登记 1024 MiB；核 5",
                     "102：内存登记 5120 MiB，实占 0 MiB，还要扣 5120 MiB；磁盘没写，按 32768 MiB；核 没有", "103：内存登记 12288 MiB", f"unrealized_memory = {23 * GIB}  ← 上面「还要扣」的内存相加，23552 MiB",
                     f"unrealized_root = {65 * GIB}  ←", f"unrealized_data = {65 * GIB}  ← 登记没说用哪块盘", "unrealized_cores = 1  ← 登记的核里眼下闲着的：0。现在量到闲着的核：0,1,2,6",
                     "io_ceiling_pct = 80  ← 仓库里的 bookings.json", "peer_clearance = e20001  ← 仓库里的 bookings.json", "现在可以写"):
            self.assertIn(line, said)
        self.assertEqual("只有统一入口的短票和 peer-scorer 自己会查" in said, self.OLDER, said)

    def test_written_whole_with_a_copy_and_read_back(self):
        self.fixture()
        old, since = self.hand_made(ago=1300), int(time.time())
        others = {name: row for name, row in self.state().items() if not name.startswith((GEN + "/jobs", GEN + "/nodeb-eval/authority"))}
        code, said = self.run_it("--go", GO)
        self.assertEqual(code, 0, said)
        row = self.table()
        self.assertTrue(since <= row["observed_at"] <= time.time())
        self.assertEqual(row, dict(schema="agentinfra.eval-bookings/1", observed_at=row["observed_at"], until=row["observed_at"] + 600, unrealized_memory=23 * GIB, unrealized_root=65 * GIB,
                                   unrealized_data=65 * GIB, unrealized_cores=1, io_ceiling_pct=80, peer_clearance="e20001"))
        raw = (self.site / "site.json").read_bytes()
        self.assertEqual((raw, (self.site / "site.json").stat().st_mode & 0o777), (papers.encode(row), 0o400))
        (copy,) = (self.gen / "jobs/bookings-before").iterdir()
        self.assertEqual((copy.read_bytes(), copy.stat().st_mode & 0o777), (old, 0o400))
        self.assertRegex(copy.name, r"^site\.json\.20[0-9]{6}T[0-9]{6}Z\." + GO + "$")
        self.assertIn(str(copy), said)
        self.assertEqual(json.loads((self.gen / "jobs/bookings.json").read_bytes()), dict(sha256=papers.digest(raw), at=row["observed_at"], go=GO))
        self.assertEqual({name: row for name, row in self.state().items() if name in others}, others)
        self.assertEqual(sorted(path.name for path in self.site.iterdir()), ["approvals", "site.json"])
        self.assertIn(time.strftime("有效到 %H:%M:%S UTC", time.gmtime(row["until"])), said)

        before = self.state()                       # 三分钟以内不重写
        code, said = self.run_it("--go", GO)
        self.assertEqual((code, self.state()), (0, before))
        self.assertIn("没有改动", said)
        self.put("104", **dict(self.RUNS, cpus="6"))
        papers.put(self.site / "site.json", dict(row, observed_at=row["observed_at"] - 200, until=row["until"] - 200))
        papers.put(self.gen / "jobs/bookings.json", dict(sha256=papers.digest((self.site / "site.json").read_bytes()), at=1))
        code, said = self.run_it("--go", GO[:-1] + "b")     # 到点以前再跑一次：自己写的那张可以换，数是新算的
        self.assertEqual((code, self.table()["unrealized_memory"], self.table()["unrealized_cores"]), (0, 33 * GIB, 2), said)
        self.assertEqual(len(list((self.gen / "jobs/bookings-before").iterdir())), 2)

    def test_no_table_there_and_nothing_registered(self):
        self.machine(data=os.stat("/").st_dev)
        code, said = self.run_it("--go", GO)
        self.assertEqual((code, self.table()["unrealized_memory"], self.table()["unrealized_data"]), (0, 0, 0), said)
        for line in ("现场这张：没有", "一份也没有", "是同一块盘"):
            self.assertIn(line, said)
        self.assertFalse((self.gen / "jobs/bookings-before").exists())

    def test_somebody_else_replaces_it_meanwhile(self):
        for place, go, word in (("during.json", GO, "算的时候现场的表被别人换了"), ("after.json", GO[:-1] + "b", "刚写下去就被别人换掉了")):
            with self.subTest(place):
                self.hand_made(ago=1300)
                theirs = self.hand_made(where=self.home / place, unrealized_memory=3 * GIB)
                code, said = self.run_it("--go", go)
                self.assertEqual((code, (self.site / "site.json").read_bytes(), (self.gen / "jobs/bookings.json").exists()), (10, theirs, False), said)
                self.assertIn(word, said)
                self.refused("手写的表优先")

    def test_what_is_not_written_and_why(self):
        self.hand_made()
        self.refused(r"手写的表优先：现场这张到 \d\d:\d\d:\d\d UTC 才过期")
        self.hand_made(more=1)
        self.refused("现场的预约表格式不对，不覆盖")
        self.hand_made(ago=1300)
        (self.site / "site.json").chmod(0o644)
        self.refused("现场的预约表格式不对，不覆盖：protected file")
        self.hand_made(ago=1300)
        papers.put(self.site / "bookings.hold", b"x")
        self.put(phase="new word")
        self.refused("值守人停了刷新", "a.json")     # 每条原因都说
        (self.site / "bookings.hold").unlink()
        self.put(**self.RUNS, **dict(self.unit(), cgroup_inode=1))
        self.refused("unit is gone")
        (self.d / "a.json").unlink()
        with open(self.d / ".admission.lock") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.refused("choosing")
        self.d.chmod(0o300)
        self.refused("the folder")
        self.d.chmod(0o700)
        self.assertEqual(self.run_it()[0], 0)

    def test_our_own_tickets(self):
        now = int(time.time())
        armed = papers.opened(self.short, "short-run-0001", now - 9000, memory=512) / "armed.json"
        self.assertEqual(self.run_it()[0], 0)       # 过点了，可是什么都不剩
        (self.home / "docker.txt").write_text("short-run-0001 " + "c" * 64 + "\n")
        self.refused("自己的票过了归还时间还没归还：short-run-0001")
        papers.put(armed, b"{}")
        self.refused("自己的票读不全：short-run-0001")

    def test_the_old_number_is_kept_for_what_waits(self):
        self.hand_made(ago=1300, peer_clearance="msg_" + "b" * 12)
        for name, value in (("lf-site/service/state.json", dict(box=dict(run="seat-run-00001"), offers={"seat-run-00001": dict(peer_clearance="msg_" + "b" * 12)})),
                            ("lf-site/ledger/dev-occupancy.json", dict(jobs=[]))):
            papers.put(self.gen / name, value)
        self.refused("协调编号 msg_b{12}，等它起跑或归还再换：seat-run-00001")
        papers.put(self.gen / "lf-site/ledger/dev-occupancy.json", dict(jobs=[dict(run="seat-run-00001", phase="ACTIVE")]))
        self.assertEqual((self.run_it("--go", GO)[0], self.table()["peer_clearance"]), (0, "e20001"))

    def test_a_replacement_that_was_cut_short(self):
        """换签断在中间，留下 .old：编号变没变、开没开过场，都不写，按号列出来。"""
        self.hand_made(ago=1300)
        for base in (self.short, self.long):
            for _ in papers.leftovers(base, "half-run-00001"):
                self.refused(r"换签没做完，原票还没改回去：\.half-run-00001\.old")

    def test_heavy_tickets_that_nobody_checks(self):
        def ticket(base, run, workflow, memory=16384, until=3000):
            papers.signed(base, run, memory, int(time.time()) + until)
            papers.put(base / "authority/approvals" / run / "request.json", dict(run=run, workflow=workflow, limits=dict(memory_mib=memory)))
        ticket(self.short, "generic-heavy-1", "declared-command")
        ticket(self.short, "score-heavy-001", "peer-scorer")
        ticket(self.short, "named-light-001", "batch-solver-short", memory=16383)
        ticket(self.short, "named-over-0001", "batch-solver-short", until=-5)
        ticket(self.long, "long-light-0001", "declared-command", memory=8192)
        ticket(self.short, "named-begun-001", "batch-solver-short")
        papers.put(self.short / "runs/named-begun-001/armed.json", dict(return_by=int(time.time()) + 900))
        self.assertEqual(self.run_it()[0], 0)
        ticket(self.short, "named-heavy-001", "batch-solver-short")
        ticket(self.long, "long-heavy-0001", "declared-command")
        (self.long / "runs/long-heavy-0001").mkdir(mode=0o700)      # 签长票时先建的空目录
        papers.put(self.short / "authority/approvals/named-torn-0001/request.json", b"{")
        if self.OLDER:
            said = self.refused("不会替它查外部同伴重任务的来信", r"named-heavy-001（短票，16384 MiB，最晚 20\d\d-\d\d-\d\d \d\d:\d\d:\d\d UTC 起跑）", "long-heavy-0001（长票", "named-torn-0001（签发文件读不明白")
            self.assertFalse(re.search("generic-heavy|score-heavy|light|over|begun", said), said)
        else:
            self.assertEqual(self.run_it()[0], 0)   # 起跑那一步自己会查


class Whole(Hand):
    """新版在 NODEB 上：同一条命令，数和后台那一轮算的一样，互相认得。"""
    OLDER = False

    def refresh(self):
        """装上的 v2.1.0 后台那一轮。"""
        code = f"import sys, json; sys.path[:0] = [{str(self.long / 'code')!r}, {str(self.short / 'code')!r}]; import bookings; print(json.dumps(bookings.refresh()))"
        done = subprocess.run(["/usr/bin/python3", "-IBSc", code], env={"HOME": str(self.home)}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr.decode()[-500:])
        return json.loads(done.stdout)

    def test_the_same_numbers_as_the_background(self):
        def unreadable():
            (self.home / "cgroup/user/a.service/memory.stat").unlink()

        def more_than_registered():
            self.unit(anon=11 * GIB)
        for change in (lambda: None, unreadable, more_than_registered, lambda: self.machine(data=os.stat("/").st_dev), lambda: self.machine(idle=(12, 17)), lambda: self.put("101", phase="done")):
            self.fixture()
            change()
            tables = []
            for write in (self.refresh, lambda: self.assertEqual(self.run_it("--go", GO)[0], 0)):
                (self.site / "site.json").unlink(missing_ok=True)
                write()
                row = self.table()
                tables.append(dict(row, observed_at=0, until=row["until"] - row["observed_at"]))
            self.assertEqual(tables[0], tables[1])

    def test_each_knows_the_table_of_the_other(self):
        self.assertEqual(self.run_it("--go", GO)[0], 0)
        self.assertEqual([self.refresh()[key] for key in ("state", "by")], ["kept", "program"])
        (self.site / "site.json").unlink()
        self.assertEqual(self.refresh()["state"], "written")
        code, said = self.run_it("--go", GO)
        self.assertEqual((code, "没有改动" in said, "现场这张：程序写的" in said), (0, True, True), said)


@unittest.skipUnless(tagged("v2.0.4"), "没有这个标签")
class V204(Hand):
    TREE = "v2.0.4"


class Way(Hand):
    """去 NODEB 的那一段。"""

    def test_wrong_words_ask_nobody(self):
        for words in (("--go",), ("--go", "yes"), ("--go", GO + "0"), (GO,), ("--go", GO, "more"), ("--help",)):
            self.assertEqual((self.run_it(*words)[0], self.log.exists()), (20, False))

    def test_the_way_there(self):
        self.assertEqual(self.run_it("--go", GO)[0], 0)
        first, second = self.log.read_text().splitlines()
        self.assertEqual((first, second), ("-S mux nodeb.invalid /usr/bin/true", "-S mux nodeb.invalid /usr/bin/python3 -IBS - --go " + GO))      # 先单独登录

    def test_not_during_a_renewal(self):
        pause = self.mac / GEN / "supervisor-retry-02/ROTATION-PAUSE"
        pause.touch()
        for words in ((), ("--go", GO)):
            code, said = self.run_it(*words)
            self.assertEqual((code, "续期或恢复的暂停还在" in said, self.log.exists()), (10, True, False), said)
        pause.unlink()
        self.assertEqual(self.run_it()[0], 0)

    def test_no_way_there(self):
        before = self.state()
        for mode, words, line in (("wait", ("--go", GO), "登录在等主人批准，什么都没做"), ("none", (), "连不上，什么都没做"), ("cut", (), "没有写任何东西"), ("cut", ("--go", GO), "写没写成不知道")):
            self.mode.write_text(mode)
            code, said = self.run_it(*words)
            self.assertEqual((code, line in said, self.state()), (20, True, before), said)
        self.mode.write_text("late")                # 写了，回话丢了
        self.assertEqual(self.run_it("--go", GO)[0], 20)
        self.mode.write_text("up")
        self.assertIn("现场这张：程序写的，有效到", self.run_it()[1])

    def test_it_waits_for_the_lock_and_gives_up(self):
        with open(self.long / "site.lock", "r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.run_it()[0], 0)   # 只看的不拿锁
            before = self.state()
            code, said = self.run_it("--go", GO)
        self.assertEqual((code, "拿不到 site.lock，什么都没做" in said, self.state()), (20, True, before), said)

    def test_a_failure_is_no_refusal(self):
        (self.home / "docker.txt").unlink()
        papers.opened(self.short, "short-run-0001", int(time.time()) - 9000, memory=512)
        for words, line in (((), "程序出错"), (("--go", GO), "写没写成要核")):
            code, said = self.run_it(*words)
            self.assertEqual((code, line in said.splitlines()[-1], (self.site / "site.json").exists()), (20, True, False), said)
        (self.home / "docker.txt").write_text("")
        old = self.hand_made(ago=1300)              # 留不了底，就不换
        (self.gen / "jobs/bookings-before").touch()
        code, said = self.run_it("--go", GO)
        self.assertEqual((code, "算出来的表" in said, "写没写成要核" in said.splitlines()[-1], (self.site / "site.json").read_bytes()), (20, True, True, old), said)
        (self.site / "site.json").unlink()
        shutil.rmtree(self.gen / "jobs")
        self.assertEqual((self.run_it()[0], self.run_it("--go", GO)[0], (self.site / "site.json").exists()), (20, 20, False))

    def test_the_settings_of_the_repository(self):
        """另抄一份仓库里的几个文件，改坏 bookings.json。"""
        copy = self.mac / "copy/runtime"
        for name in ("recovery/remote_bookings.py", "resident/shared/nodeb_login.py", *("resident/remote/eval-long/code/" + name for name in NEW if name != "bookings.json")):
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(RUNTIME / name, copy / name)
        settings = copy / "resident/remote/eval-long/code/bookings.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / SITE_RES / "remote/long-lane/code/bookings.json", settings)
        for text, code in ((settings.read_text(), 0), (settings.read_text().replace("e20001", "e1"), 10), ("{", 10)):
            settings.write_text(text)
            got, said = self.run_it(tool=copy / "recovery/remote_bookings.py")
            self.assertEqual((got, "配置里没有可用的协调编号和磁盘上限" in said), (code, code == 10), said)

    def test_closing_registration_is_counted_and_cleared(self):
        self.put("a", **self.RUNS, **self.unit(name="a.service", anon=4 * GIB))
        shutil.rmtree(self.home / "cgroup/user/a.service")
        b_unit = self.unit(name="b.service", anon=4 * GIB)
        (self.home / "cgroup/user/b.service/cgroup.events").write_text("populated 0\n")
        self.put("b", **self.RUNS, **b_unit)
        code, said = self.run_it("--go", GO)
        self.assertEqual(code, 0, said)
        self.assertIn("等销账，全扣", said)
        self.assertIn("备注 等销账：a，从", said)
        self.assertEqual(self.table()["unrealized_memory"], 20 * GIB)
        self.assertTrue((self.gen / "jobs/bookings-closing.json").exists())
        (self.d / "a.json").unlink()
        (self.d / "b.json").unlink()
        self.hand_made(ago=1300)
        code, said = self.run_it("--go", GO)
        self.assertEqual((code, self.table()["unrealized_memory"]), (0, 0), said)
        self.assertFalse((self.gen / "jobs/bookings-closing.json").exists())


def load_tests(loader, tests, pattern):
    """Way 只跑自己的，不把 Hand 的再跑一遍。"""
    suite = unittest.TestSuite()
    for case in (Hand, Whole, V204):
        suite.addTests(loader.loadTestsFromTestCase(case))
    suite.addTests(Way(name) for name in loader.getTestCaseNames(Way) if name in vars(Way))
    return suite


if __name__ == "__main__":
    unittest.main()
