import contextlib
import io
import re
import unittest
from pathlib import Path
from unittest import mock

from integration import commands, preflight
from integration.engine import Seen
from integration.render import build, load_settings
from tests.fakes import CommandCase, FakeEngine

ROOT = Path(__file__).resolve().parent.parent


class CommandTest(CommandCase):
    def test_everything_only_previews_without_yes(self):
        for command in ("init", "up", "upgrade", "rollback", "stop", "check", "status", "compare"):
            with self.subTest(command):
                self.call(command)
                self.assertFalse(self.home.exists(), "预览写了文件")
                self.assertEqual(self.engine.changes, [])

    def test_install_then_status_says_what_is_not_connected(self):
        code, text = self.call("up", "--yes")
        self.assertEqual(code, 0, text)
        code, text = self.call("status")
        self.assertEqual(code, 0, text)
        self.assertIn("智能运维未接通", text)
        self.assertIn("告警没有接收方", text)

    def test_scheduler_without_proxy_is_explained(self):
        self.call("up", "scheduler", "monitoring", "--yes")
        self.assertIn("没有装 proxy", self.call("status")[1])

    def test_password_is_never_printed(self):
        text = self.call("up", "--yes")[1]
        self.assertIn("cat /auth/password", text)
        self.assertIn(f"docker --host '{self.engine.url}' exec -i agent-infra-alertmanager-1 sh -c 'umask 077; tr -d \"\\r\\n\" > /alertmanager", text)
        self.assertIn(str(self.home / "local.env"), text)
        self.assertNotRegex(text, r"\b[0-9a-f]{64}\b")

    def test_compare_says_what_it_looked_at(self):
        """结论要能对上是哪台 Docker、哪个项目、哪些容器。"""
        self.call("up", "--yes")
        text = self.call("compare")[1]
        for word in ("Docker 编号 ENGINE-A", "unix:///fake.sock", "项目 agent-infra", "现场 single-host",
                     *(item["Id"][:12] for item in self.engine.items.values())):
            self.assertIn(word, text)

    def test_another_engine_is_refused(self):
        self.call("up", "--yes")
        self.engine.info = lambda: dict(FakeEngine().info(), ID="ENGINE-B")
        changes = list(self.engine.changes)
        for command in ("up", "stop", "upgrade", "rollback", "init"):
            code, text = self.call(command, "--yes")
            self.assertEqual(code, 2, command)
            self.assertIn("另一个 ENGINE-B", text)
        self.assertEqual(self.engine.changes, changes)

    def test_up_again_continues_with_the_same_modules(self):
        self.engine.unhealthy.add("example/grafana@sha256:1")
        self.assertEqual(self.call("up", "monitoring", "--yes")[0], 1)
        self.assertIn("没做完", self.call("status")[1])
        self.engine.unhealthy.clear()
        for item in self.engine.items.values():
            item["State"]["Health"] = {"Status": "healthy"}
        self.assertEqual(self.call("up", "--yes")[0], 0)
        self.assertEqual(set(self.engine.items), {"alertmanager", "grafana", "prometheus"})

    def test_unknown_module(self):
        self.assertEqual(self.call("up", "database")[0], 2)

    def test_documented_commands_exist(self):
        """文档里写的每条命令和选项，命令行都认。"""
        parser = commands.parser()
        supports_site_dir = any("--site-dir" in sub.format_help() for sub in parser._subparsers._group_actions[0].choices.values())
        for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
            for line in re.findall(r"cli/agent-infra ([^\n`#|　。，]+)", path.read_text(encoding="utf-8")):
                words = [word if not word.startswith("<") else "x" for word in line.split()]
                if not supports_site_dir and "--site-dir" in words:
                    idx = words.index("--site-dir")
                    del words[idx:idx + 2]
                with self.subTest(file=path.name, line=line), contextlib.redirect_stderr(io.StringIO()):
                    try:
                        parser.parse_args(words)
                    except SystemExit as stopped:
                        self.assertEqual(stopped.code, 0, line)


class PreflightTest(unittest.TestCase):
    """识别得出的问题都要拦住；查不到的写“未知”，也拦住。"""

    def rows(self, url="unix:///example/.colima/default/docker.sock", used=(), busy=(), colima=None, **values):
        answers = {"version": "colima version 0.10.3\n", "ssh": "File 1024-blocks Used Available Capacity Mounted\n"
                                                                "/dev/vda1 100000000 1 90000000 1% /\n", **(colima or {})}
        engine = FakeEngine()
        engine.url = url
        engine.items = dict(used)
        settings = dict(load_settings(ROOT / "nowhere"), **values)
        model = build(ROOT / "nowhere", engine, settings, commands.MODULES, {})
        seen = Seen(engine)
        seen.others = 3
        with mock.patch.object(preflight, "colima", lambda command, *more: answers[command]), \
                mock.patch.object(preflight, "port_free", lambda port: port not in busy), \
                mock.patch.object(preflight, "reachable", lambda host: True), \
                mock.patch("platform.system", lambda: "Darwin"), mock.patch("platform.machine", lambda: "arm64"):
            rows = preflight.check(mock.Mock(path=ROOT), engine, model, seen, False)
        return {name: verdict for verdict, name, _ in rows}, commands.bad(rows)

    def test_a_good_machine(self):
        self.assertEqual(self.rows()[1], [])

    def test_what_is_recognised_is_refused(self):
        self.assertEqual(self.rows(url="unix:///var/run/docker.sock")[0]["Colima"], preflight.BAD)
        self.assertEqual(self.rows(url="tcp://192.0.2.1:2375")[0]["Colima"], preflight.BAD)
        for name, setting in (("Docker", "DOCKER_ENGINE"), ("Compose", "COMPOSE"), ("Colima", "COLIMA")):
            verdicts, blocks = self.rows(**{setting: "1.0"})
            self.assertEqual(verdicts[name], preflight.BAD)
            self.assertIn(f"local.env 里写 {setting}=", " ".join(blocks))

    def test_what_cannot_be_read_is_unknown_and_refused(self):
        for answer in ({"ssh": ""}, {"ssh": "df: something else\n"}):
            verdicts, blocks = self.rows(colima=answer)
            self.assertEqual(verdicts["虚拟机磁盘"], preflight.UNKNOWN)
            self.assertEqual(len(blocks), 1)
        self.assertEqual(self.rows(colima={"version": ""})[0]["Colima"], preflight.UNKNOWN)

    def test_ports(self):
        self.assertEqual(self.rows(busy=[18760])[0]["端口 18760"], preflight.BAD)
        engine = FakeEngine()
        compose = engine.compose_config([], {"FILE_PROXY_DEFAULT_CONF": "x"}, ["proxy"])
        proxy = engine.make("proxy", compose["services"]["proxy"], compose, "x")
        proxy["State"]["Running"] = True
        self.assertEqual(self.rows(used={"proxy": proxy}, busy=[18760])[1], [], "是我们自己的 proxy 开着的")
        proxy["HostConfig"]["PortBindings"]["8080/tcp"][0]["HostPort"] = "9999"
        self.assertEqual(self.rows(used={"proxy": proxy}, busy=[18760])[0]["端口 18760"], preflight.BAD, "换了新端口也要查")

    def test_a_shared_engine_must_be_named(self):
        engine = FakeEngine()
        model = build(ROOT / "nowhere", engine, load_settings(ROOT / "nowhere"), ["proxy"], {})
        seen = Seen(engine)
        seen.others = 17
        with mock.patch.object(preflight, "colima", lambda *args: ""), mock.patch.object(preflight, "reachable", lambda host: True):
            rows = preflight.check(mock.Mock(path=ROOT), engine, model, seen, True)
        self.assertIn("--docker-host", " ".join(commands.bad(rows)))

    def test_versions(self):
        self.assertTrue(preflight.at_least("3.10.1", "3.9"))
        self.assertFalse(preflight.at_least("3.8.20", "3.9"))


if __name__ == "__main__":
    unittest.main()
