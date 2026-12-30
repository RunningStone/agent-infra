"""虚拟机停没停、能不能拉起。docker、colima、ps、lsof、launchctl 全是假的，不给任何真进程发信号。重点：虚拟机还活着时，任何一种看法下都不会用 -k。"""
from tests.runtime_fixture import RUNTIME
import json, os, runpy, subprocess, tempfile, types, unittest
from pathlib import Path
from unittest import mock

SITE = RUNTIME
WATCH = runpy.run_path(str(SITE / "recovery/reboot_watch.py"), run_name="try")["main"].__globals__
AGENT = "local.someone.colima-default"


class Mac:
    """One Mac with one guest. Each sign can be bent by itself. It knows no command but these, and no way to reach a real process."""

    def __init__(self, alive=False, agent="running"):
        self.agent, self.did = agent, []
        self.engine = self.process = self.disk = alive
        self.status = "Running" if alive else "Stopped"
        self.others, self.more, self.odd = ["Stopped"], [], {}
        self.stopped_a_live_one = False

    def alive(self):
        return self.engine or self.process or self.disk or self.status == "Running"

    def start(self):
        self.engine = self.process = self.disk = True
        self.status = "Running"

    def run(self, argv, **options):
        assert not any(name in options for name in ("shell", "preexec_fn")), options
        name = Path(argv[0]).name
        if name in self.odd:
            answer = self.odd[name]
            if isinstance(answer, BaseException):
                raise answer
            return types.SimpleNamespace(returncode=answer[0], stdout=answer[1].encode(), stderr=answer[2].encode())
        code, out, err = getattr(self, name)(argv[1:])
        return types.SimpleNamespace(returncode=code, stdout=out.encode(), stderr=err.encode())

    def docker(self, args):
        assert args[0] == "--host" and args[1].endswith("/.colima/default/docker.sock") and args[2] == "version", args
        return (0, "29.1.0\n", "") if self.engine else (1, "", "Cannot connect")

    def colima(self, args):
        assert args == ["list", "--json"], args
        rows = [("default", self.status)] + [("infra-accept", one) for one in self.others]
        return 0, "".join(json.dumps(dict(name=name, status=status)) + "\n" for name, status in rows), ""

    def ps(self, args):
        lines = ["%d 00:01 /usr/bin/python3 test" % os.getpid(), "11 19-14:57:58 colima start default --activate=false --foreground",
                 "12 02:00:00 /opt/homebrew/bin/limactl usernet -p /x/.colima/_lima/_networks/user-v2/usernet_user-v2.pid",
                 "13 05:00 /opt/homebrew/bin/limactl hostagent --pidfile /x/.colima/_lima/colima-infra-accept/ha.pid colima-infra-accept",
                 "14 00:02 /bin/zsh -c limactl hostagent /_lima/colima/ha.pid; colima start default", *self.more]
        if self.process:
            lines.append("15 06-18:49:37 /opt/homebrew/bin/limactl hostagent --pidfile /x/.colima/_lima/colima/ha.pid --socket /x/.colima/_lima/colima/ha.sock colima")
        return 0, "\n".join(lines) + "\n", ""

    def lsof(self, args):
        own, *disks = args[args.index("--")+1:]
        assert [path.rsplit("/_lima/")[1] for path in disks] == ["colima/disk", "_disks/colima/datadisk"], disks
        return (0 if self.disk else 1), "p%d\nf4\nn%s\n" % (os.getpid(), own) + ("p99\nf5\nn%s\n" % disks[1] if self.disk else ""), ""

    def launchctl(self, args):
        verb, target = args[0], args[-1]
        assert target == "gui/%d/%s" % (os.getuid(), AGENT), args
        if verb == "print":
            return (113, "", "Could not find service") if self.agent is None else (0, "\tstate = running\n\tpid = 2366\n", "")
        self.did.append(args[:-1])
        assert verb == "kickstart", args
        if self.agent is None:
            return 113, "", "Could not find service"
        if "-k" in args:
            self.stopped_a_live_one |= self.alive()     # what TERM to the foreground colima does, seen on the test machine
            self.start()
        elif self.agent != "running":
            self.start()
        return 0, "", ""


class GuestTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        (self.home / "Library/LaunchAgents").mkdir(parents=True)
        (self.home / "Library/LaunchAgents" / (AGENT + ".plist")).touch()
        (self.home / "resident-health-v1").symlink_to(SITE / "resident/health")
        for patch in (mock.patch.dict(os.environ, HOME=str(self.home)), mock.patch.dict(WATCH["COLD"], patiently=self.patiently), mock.patch.object(os, "kill", side_effect=AssertionError("a signal")),
                      mock.patch.object(subprocess, "run", side_effect=lambda argv, **options: self.now.run(argv, **options))):
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def patiently(seconds, words, probe):
        WATCH["need"](probe(), words)

    def mac(self, **k):
        self.now = Mac(**k)
        return self.now

    def site(self):
        return types.SimpleNamespace(home=self.home, guest=lambda: WATCH["Site"].guest(self.site()))

    def ask(self):
        try:
            return WATCH["Site"].guest(self.site())
        except WATCH["No"] as error:
            return "?" + str(error)

    def wake(self):
        try:
            WATCH["Site"].wake(self.site())
            return ""
        except WATCH["No"] as error:
            return str(error)

    # 一样一样地拨，剩下的都像是停了
    SIGNS = {
        "一切都在": lambda mac: mac.start(),
        "Docker 应答": lambda mac: setattr(mac, "engine", True),
        "Docker 不应答，别的都在": lambda mac: (mac.start(), setattr(mac, "engine", False)),
        "只有进程在": lambda mac: setattr(mac, "process", True),
        "只有磁盘开着": lambda mac: setattr(mac, "disk", True),
        "只有 colima list 说在跑": lambda mac: setattr(mac, "status", "Running"),
        "colima list 说 Broken": lambda mac: setattr(mac, "status", "Broken"),
        "colima 不回答": lambda mac: mac.odd.update(colima=subprocess.TimeoutExpired("colima", 15)),
        "colima 退出码 1": lambda mac: mac.odd.update(colima=(1, "", "x")),
        "colima 列了却退出码 1": lambda mac: mac.odd.update(colima=(1, json.dumps(dict(name="default", status="Stopped")), "")),
        "colima 什么都不列": lambda mac: mac.odd.update(colima=(0, "", "")),
        "colima 的话读不懂": lambda mac: mac.odd.update(colima=(0, "default Stopped\n", "")),
        "ps 是空的": lambda mac: mac.odd.update(ps=(0, "", "")),
        "ps 不回答": lambda mac: mac.odd.update(ps=OSError("no")),
        "lsof 是空的": lambda mac: mac.odd.update(lsof=(1, "", "")),
        "lsof 有抱怨": lambda mac: mac.odd.update(lsof=(1, "p1\nn%s\n" % (SITE / "resident/health/mac_guest.py"), "status error")),
        "launchctl 说不清": lambda mac: mac.odd.update(launchctl=(5, "", "Input/output error")),
        "launchctl 退出码 5 却有字": lambda mac: mac.odd.update(launchctl=(5, "state = running", "")),
        "launchctl 退出码 113 却是别的话": lambda mac: mac.odd.update(launchctl=(113, "", "Domain does not support specified action")),
        "有人正在起": lambda mac: mac.more.append("16 00:20 /opt/homebrew/bin/colima start default --activate=false"),
        "有人正在停": lambda mac: mac.more.append("16 02:10 colima stop"),
        "刚有人 limactl start": lambda mac: mac.more.append("16 00:09 /opt/homebrew/bin/limactl start colima"),
    }

    def test_one_sign_of_life_or_doubt_is_enough_to_leave_it_alone(self):
        for name, change in self.SIGNS.items():
            with self.subTest(name):
                mac = self.mac()
                change(mac)
                said = self.ask()
                self.assertNotIn(said, ("dead", "away"))
                if name.split()[0] in ("lsof", "ps", "colima") and "?" in said:
                    self.assertIn(name.split()[0], said, "说清是哪一样读不出")
                self.assertTrue(self.wake())
                self.assertEqual(mac.did, [], "没停就不许碰启动项")
                self.assertFalse(mac.stopped_a_live_one)

    def test_dead_is_started_with_k(self):
        """虚拟机崩了，启动项仍显示 running：不带 -k 返回 0，却什么都没发生。"""
        mac = self.mac()
        self.assertEqual(self.ask(), "dead")
        self.assertEqual(self.wake(), "")
        self.assertEqual(mac.did, [["kickstart", "-k"]])
        self.assertEqual((self.ask(), mac.stopped_a_live_one), ("up", False))

    def test_a_foreground_colima_that_ended_alone_is_not_a_dead_guest(self):
        """只有前台的 colima 没了，虚拟机还在：启动项显示没在跑，不能拿它判断死活。"""
        mac = self.mac(alive=True, agent="not running")
        mac.engine = False
        self.assertEqual(self.ask(), "?Docker 不应答，但虚拟机还在")
        self.assertTrue(self.wake())
        self.assertEqual(mac.did, [])

    def test_stopped_by_a_person(self):
        """手册里停虚拟机就是 bootout，那时启动项没加载。"""
        mac = self.mac(agent=None)
        self.assertEqual(self.ask(), "away")
        self.assertTrue(self.wake())
        self.assertEqual(mac.did, [])

    def test_old_and_foreign_processes_do_not_count(self):
        """十几天前的前台 colima、测试机的 hostagent、命令里提到它的 shell 都不算；测试机正在起也不算。"""
        mac = self.mac()
        mac.others = ["Running"]
        mac.more = ["16 00:05 /opt/homebrew/bin/colima start infra-accept --cpu 4", "17 00:04 limactl shell --instance colima-infra-accept sudo systemctl restart docker.service", "18 03:01 colima start default"]
        self.assertEqual(self.ask(), "dead")

    def test_the_agent_file(self):
        mac = self.mac()
        for change in (lambda folder: (folder / "local.other.colima-default.plist").touch(), lambda folder: [path.unlink() for path in folder.iterdir()]):
            change(self.home / "Library/LaunchAgents")
            self.assertIn("启动项应该正好一份", self.ask())
            self.assertTrue(self.wake())
        self.assertEqual(mac.did, [])

    def test_nothing_else_here_uses_k_or_sends_a_signal(self):
        found = [(path.name, line.strip()) for path in SITE.rglob("*.py") for line in path.read_text(encoding="utf-8").splitlines() if '"-k"' in line and "kickstart" in line]
        self.assertEqual([name for name, _ in found], ["reboot_watch.py"])
        text = (SITE / "resident/health/mac_guest.py").read_text(encoding="utf-8")
        for word in ("os.kill", "signal", "kickstart", "bootout", "bootstrap", "pkill", "killall"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
