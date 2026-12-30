import copy
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from integration import release
from integration.engine import Engine, Seen
from integration.render import MODULES, Refuse, build, load_settings
from tests.fakes import ARM64_PLATFORM, SERVICES, FakeEngine, Fuse, PowerCut

ROOT = Path(__file__).resolve().parent.parent
LOCAL = "/etc/condor/condor_config.local"
MONITORING = {name for name, row in SERVICES.items() if row[0] == "monitoring"}


class Machine:
    """一台假机器：部署目录加假 Docker。"""

    def __init__(self, folder):
        self.home = release.Home(folder)
        self.engine = FakeEngine()
        with mock.patch("integration.render.platform", ARM64_PLATFORM):
            self.values = load_settings(self.home.path)
        self.version = "2.0.0"
        self.said = []

    def model(self, modules=MODULES, **values):
        return build(self.home.path, self.engine, dict(self.values, **values), modules, self.engine.containers())

    def look(self):
        """每条命令开始时，照操作记录认正在换的是哪个容器。"""
        self.engine.replacing = release.replacing(self.home.operation())

    def plan(self, kind, modules=MODULES, method="cp", **options):
        self.look()
        return release.plan(kind, self.home, self.engine, Seen(self.engine), self.model(modules), self.version, True,
                            modules, method=method, **options)

    def run(self, kind, modules=MODULES, **options):
        planned = self.plan(kind, modules, **options)
        if planned.blocks:
            raise Refuse("；".join(planned.blocks))
        with self.home.lock():
            release.execute(kind, self.home, self.engine, planned, self.values, say=self.said.append)
        return planned

    def rollback(self):
        self.look()
        planned = release.rollback_plan(self.home, self.engine)
        if planned.blocks:
            raise Refuse("；".join(planned.blocks))
        with self.home.lock():
            release.execute_rollback(self.home, self.engine, planned, "linux/arm64", say=self.said.append)
        return [name for name, _ in planned.steps]

    def stop(self, *modules):
        self.look()
        steps, blocks = release.stop_plan(self.home, self.engine, modules)
        if blocks:
            raise Refuse("；".join(blocks))
        with self.home.lock():
            release.execute_stop(self.home, self.engine, steps, self.said.append)

    def new_version(self):
        """新版改了告警规则和 PostgreSQL 的定义，别的不变。"""
        self.version = "2.0.1"
        self.values["GUEST_FREE_MIN_BYTES"] = "999"
        self.engine.extra_networks = {"postgres": ["audit"]}

    @property
    def current(self):
        found = self.home.current()
        return found.name if found else None


class MachineCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.count = 0

    def machine(self):
        self.count += 1
        return Machine(self.folder / str(self.count) / "home")

    def cut_everywhere(self, prepare, action):
        """在 action 的每一步各断电一次，返回断电后的每一台机器。"""
        for number in range(1, 200):
            machine = prepare()
            fuse = machine.engine.fuse = Fuse(number)
            write = machine.home._write

            def cutting(path, text, mode=0o600, write=write, fuse=fuse):
                fuse.step()
                write(path, text, mode)
                fuse.step()

            machine.home._write = cutting
            try:
                action(machine)
            except PowerCut:
                machine.engine.fuse = Fuse()
                machine.home._write = write
                yield number, machine
            else:
                self.assertGreater(number, 5, "一次都没断到，测试没有意义")
                return
        self.fail("步数比预想的多")

    def taken_over(self):
        """容器是用另一个部署目录装的，相当于收编前的线上：内容相同，文件在别处。"""
        old = self.machine()
        old.run("up")
        machine = self.machine()
        machine.engine = old.engine
        machine.picture = machine.engine.picture()
        machine.contents = {name: [Path(mount["Source"]).read_bytes() for mount in item["Mounts"] if mount["Type"] == "bind"]
                            for name, item in machine.engine.items.items()}
        return machine


class ReleaseTest(MachineCase):
    # ---- 安装 ----

    def test_first_install(self):
        machine = self.machine()
        machine.run("up")
        names = [name for what, name in machine.engine.changes if what == "up"]
        self.assertEqual(set(names), set(SERVICES))
        self.assertLess(names.index("cm"), names.index("submit"))
        self.assertLess(names.index("postgres"), names.index("akmatori-api"))
        self.assertEqual(machine.engine.changes[0][0], "init")
        self.assertTrue(machine.current.startswith("v2.0.0-"))
        self.assertEqual(machine.home.operation()["state"], "done")

    def test_one_module_brings_nothing_else(self):
        machine = self.machine()
        machine.run("up", ["monitoring"])
        self.assertEqual(set(machine.engine.items), MONITORING)
        self.assertEqual(set(machine.engine.keys), {"init-monitoring"})
        machine.run("up", ["monitoring", "scheduler"])
        self.assertEqual(set(machine.engine.items), MONITORING | {"cm", "execute", "submit"})

    def test_plan_changes_nothing(self):
        machine = self.machine()
        machine.plan("up")
        self.assertFalse(machine.home.path.exists())
        self.assertEqual(machine.engine.changes, [])

    def test_interrupted_install_can_be_finished(self):
        for number, machine in self.cut_everywhere(self.machine, lambda machine: machine.run("up")):
            with self.subTest(step=number):
                keys = dict(machine.engine.keys)
                if machine.current:
                    self.assertEqual(set(machine.engine.items), set(SERVICES))
                machine.run("up")
                self.assertEqual(set(machine.engine.items), set(SERVICES))
                self.assertTrue(all(running for _, running in machine.engine.picture().values()))
                self.assertTrue(machine.current)
                self.assertFalse(release.unfinished(machine.home.operation()))
                for name, value in keys.items():
                    self.assertEqual(machine.engine.keys[name], value, "密钥被重新生成了")

    def test_interrupted_install_can_be_undone(self):
        for number, machine in self.cut_everywhere(self.machine, lambda machine: machine.run("up")):
            operation = machine.home.operation()
            if not operation or operation["state"] == "done":
                continue
            with self.subTest(step=number):
                machine.rollback()
                self.assertEqual(machine.engine.items, {})
                self.assertIsNone(machine.current)

    # ---- 升级 ----

    def upgraded(self):
        machine = self.machine()
        machine.run("up")
        machine.before = machine.current
        machine.picture = machine.engine.picture()
        machine.ids = {name: item["Id"] for name, item in machine.engine.items.items()}
        machine.new_version()
        return machine

    def test_upgrade_touches_only_what_changed(self):
        machine = self.upgraded()
        planned = machine.run("upgrade")
        self.assertEqual(sorted(planned.services), ["postgres", "prometheus"])
        for name in set(machine.engine.items) - {"postgres", "prometheus"}:
            self.assertEqual(machine.engine.items[name]["Id"], machine.ids[name])
        self.assertNotEqual(machine.current, machine.before)

    def test_interrupted_upgrade_can_be_finished(self):
        reference = self.upgraded()
        reference.run("upgrade")
        for number, machine in self.cut_everywhere(self.upgraded, lambda machine: machine.run("upgrade")):
            with self.subTest(step=number):
                if machine.current != machine.before:
                    self.assertTrue(all(running for _, running in machine.engine.picture().values()))
                machine.run("upgrade")
                self.assertEqual(set(machine.engine.items), set(SERVICES))
                self.assertNotEqual(machine.current, machine.before)
                self.assertFalse(release.unfinished(machine.home.operation()))
                self.assertEqual(machine.engine.items["grafana"]["Id"], machine.ids["grafana"])

    def test_interrupted_upgrade_can_be_undone(self):
        for number, machine in self.cut_everywhere(self.upgraded, lambda machine: machine.run("upgrade")):
            operation = machine.home.operation()
            if operation["to"] == machine.before:
                self.assertEqual(machine.engine.picture(), machine.picture, "还没记录就动了容器")
                continue
            with self.subTest(step=number):
                machine.rollback()
                self.assertEqual(machine.engine.picture(), machine.picture)
                self.assertEqual(machine.current, machine.before)
                untouched = copy.deepcopy(machine.engine.items)
                self.assertEqual(machine.rollback(), [])
                self.assertEqual(machine.engine.items, untouched, "重复退回又动了容器")

    def test_interrupted_rollback_can_be_finished(self):
        def ready():
            machine = self.upgraded()
            machine.run("upgrade")
            return machine

        for number, machine in self.cut_everywhere(ready, lambda machine: machine.rollback()):
            with self.subTest(step=number):
                if machine.home.operation()["state"] == "back":
                    self.assertIn("rollback", " ".join(machine.plan("upgrade").blocks))
                machine.rollback()
                self.assertEqual(machine.engine.picture(), machine.picture)
                self.assertEqual(machine.current, machine.before)

    def test_a_host_file_alone_is_a_release(self):
        """容器定义完全相同，只有给 Mac 上的程序用的文件变了，也能升级和退回。"""
        machine = self.machine()
        machine.run("up")
        before, items = machine.current, copy.deepcopy(machine.engine.items)
        machine.version = "2.0.1"
        machine.values["HOST_FILES_SCHEDULER"] = "gate_exchange.py"
        self.assertEqual(machine.run("upgrade").services, [])
        self.assertNotEqual(machine.current, before)
        manifest = machine.home.current().manifest
        (sealed,) = manifest["host_files"]
        self.assertEqual(Path(sealed).stat().st_mode & 0o777, 0o444)
        self.assertEqual(release.digest(Path(sealed).read_bytes()), manifest["files"][sealed])
        # 接纳线上改动时，冻结出来的旧发布仍带着它自己的那一份
        model, current = machine.model(HOST_FILES_SCHEDULER=""), machine.home.current()
        kept, _ = release.frozen(machine.home, machine.engine, model, current, current, [], {}, "cp")
        self.assertIn(sealed, kept.manifest["files"])
        machine.rollback()
        self.assertEqual(machine.current, before)
        self.assertEqual(machine.engine.items, items)

    def test_broken_release_is_undone(self):
        """D2：前面的容器已经换掉，后面的起来不健康。"""
        machine = self.upgraded()
        machine.engine.images["proxy"] = "example/proxy@sha256:2"
        machine.engine.unhealthy.add("example/proxy@sha256:2")
        with self.assertRaises(Refuse):
            machine.run("upgrade")
        self.assertEqual(machine.current, machine.before)
        self.assertNotEqual(machine.engine.picture()["postgres"], machine.picture["postgres"])
        machine.rollback()
        self.assertEqual(machine.engine.picture(), machine.picture)

    def test_rollback_downloads_an_image_that_was_cleaned_up(self):
        machine = self.upgraded()
        old = machine.engine.items["proxy"]["Config"]["Image"]
        machine.engine.images["proxy"] = "example/proxy@sha256:2"
        machine.run("upgrade")
        machine.engine.absent.add(old)
        machine.rollback()
        self.assertIn(("pull", old), machine.engine.changes)
        self.assertEqual(machine.engine.picture(), machine.picture)

    def test_bad_config_stops_before_any_container(self):
        """D1：写错的配置在预检就拦下。"""
        machine = self.upgraded()
        items = copy.deepcopy(machine.engine.items)
        operation = machine.home.operation()
        machine.engine.bad_config = True
        with self.assertRaises(Refuse):
            machine.run("upgrade")
        self.assertEqual(machine.engine.items, items)
        self.assertEqual(machine.home.operation(), operation)

    def test_another_target_is_refused_while_unfinished(self):
        machine = self.upgraded()
        machine.engine.images["proxy"] = "example/proxy@sha256:2"
        machine.engine.unhealthy.add("example/proxy@sha256:2")
        with self.assertRaises(Refuse):
            machine.run("upgrade")
        machine.version = "2.0.2"
        self.assertIn("没做完", " ".join(machine.plan("upgrade").blocks))

    def test_restart_keeps_the_way_back(self):
        """升级之后停一次再启动，仍然能退回升级之前。"""
        machine = self.upgraded()
        machine.run("upgrade")
        machine.stop()
        self.assertFalse(any(running for _, running in machine.engine.picture().values()))
        machine.run("up")
        machine.rollback()
        self.assertEqual(machine.engine.picture(), machine.picture)

    def test_up_does_not_change_version(self):
        machine = self.upgraded()
        self.assertIn("upgrade", " ".join(machine.plan("up").blocks))

    # ---- 拒绝 ----

    def test_running_jobs_block_the_scheduler_only(self):
        machine = self.upgraded()
        machine.engine.jobs = [(41, 2), (42, 1), (43, 6)]
        self.assertEqual(machine.plan("upgrade").blocks, [], "这次不动调度，不该拒绝")
        machine.engine.extra_networks["submit"] = ["audit"]
        reason = " ".join(machine.plan("upgrade").blocks)
        self.assertIn("41.0", reason)
        self.assertIn("43.0", reason)
        self.assertNotIn("42.0", reason, "排队的作业不受影响")
        _, blocks = release.stop_plan(machine.home, machine.engine, ["scheduler"])
        self.assertIn("41.0", " ".join(blocks))
        self.assertEqual(release.stop_plan(machine.home, machine.engine, ["monitoring"])[1], [])
        machine.engine.queue_broken = True
        self.assertIn("读不到", " ".join(release.stop_plan(machine.home, machine.engine, [])[1]))

    def test_settings_written_inside_are_not_lost_by_a_rebuild(self):
        def write(machine):
            machine.engine.inside["submit:" + LOCAL] = b"HOLD = x\n"

        def refuses(blocks):
            self.assertIn("只写在容器里的设置", " ".join(blocks))

        # 不重建调度就不受影响。下载期间才写进去的也拦得住
        machine = self.upgraded()
        write(machine)
        self.assertEqual(release.stop_plan(machine.home, machine.engine, ["monitoring"])[1], [])
        refuses(release.stop_plan(machine.home, machine.engine, ["scheduler"])[1])
        machine.engine.inside.clear()
        machine.engine.extra_networks["submit"] = ["audit"]
        machine.engine.images["proxy"] = "example/proxy@sha256:2"
        machine.engine.absent.add("example/proxy@sha256:2")
        machine.engine.on_pull = lambda: write(machine)
        with self.assertRaisesRegex(Refuse, "只写在容器里"):
            machine.run("upgrade")
        self.assertEqual(machine.engine.picture(), machine.picture)
        machine.engine.inside.clear()
        machine.run("upgrade")
        write(machine)
        refuses(release.rollback_plan(machine.home, machine.engine).blocks)

        machine = self.taken_over()
        write(machine)
        refuses(machine.plan("up", adopt="cp").blocks)
        self.assertEqual(machine.plan("up", ["monitoring"], adopt="cp").blocks, [])
        with mock.patch.object(machine.engine, "copy_out", side_effect=Refuse("timeout")):
            self.assertIn("读不到", " ".join(machine.plan("up", adopt="cp").blocks))

    def test_job_started_during_download_blocks_too(self):
        """看计划时没有作业，下载镜像的几分钟里开始了一个。"""
        machine = self.upgraded()
        machine.engine.extra_networks["submit"] = ["audit"]
        machine.engine.images["proxy"] = "example/proxy@sha256:2"
        machine.engine.absent.add("example/proxy@sha256:2")
        machine.engine.on_pull = lambda: machine.engine.jobs.append((44, 2))
        with self.assertRaisesRegex(Refuse, "44.0"):
            machine.run("upgrade")
        self.assertEqual(machine.engine.picture(), machine.picture)
        self.assertFalse(release.unfinished(machine.home.operation()))

    def test_stateful_image_change_is_refused(self):
        machine = self.upgraded()
        machine.engine.images["postgres"] = "example/postgres@sha256:2"
        self.assertIn("换镜像", " ".join(machine.plan("upgrade").blocks))

    def test_containers_from_elsewhere_are_refused(self):
        machine = self.taken_over()
        self.assertIn("--adopt", " ".join(machine.plan("up", ["monitoring"]).blocks))

    def test_untagged_or_candidate_is_refused_where_tags_are_required(self):
        machine = self.machine()
        machine.values["REQUIRE_TAG"] = "yes"
        self.assertEqual(machine.plan("up").blocks, [])
        machine.version = "2.0.0-rc.1"
        self.assertIn("正式版", " ".join(machine.plan("up").blocks))

    def test_only_one_command_at_a_time(self):
        machine = self.machine()
        with machine.home.lock():
            with self.assertRaises(Refuse):
                with release.Home(machine.home.path).lock():
                    pass

    def test_read_only_leftover_does_not_block_the_next_run(self):
        """断在“改成只读”和“改名”之间，下一次还要能写。"""
        home = self.machine().home
        home._write(home.path / "a.new", "半成品", 0o444)
        home._write(home.path / "a", "完整的", 0o444)
        self.assertEqual((home.path / "a").read_text(), "完整的")
        self.assertFalse((home.path / "a.new").exists())

    def test_lock_waits_for_the_docker_process_left_behind(self):
        """命令被杀掉以后，它启动的 docker 还在跑，这时不能再开始一个。"""
        home = self.machine().home
        engine = Engine("unix:///nonexistent.sock", "x")
        with home.lock() as held:
            engine.hold = (held,)
            left = subprocess.Popen(["/bin/sleep", "60"], pass_fds=engine.hold)
        try:
            with self.assertRaises(Refuse):
                with home.lock():
                    pass
        finally:
            left.kill()
            left.wait()
        with home.lock():
            pass

    # ---- 接管 ----

    def test_adopt_one_module_and_go_back(self):
        machine = self.taken_over()
        others = {name: item["Id"] for name, item in machine.engine.items.items() if name not in MONITORING}
        machine.run("up", ["monitoring"], adopt="cp")
        self.assertEqual({name: machine.engine.items[name]["Id"] for name in others}, others)
        source = machine.engine.items["prometheus"]["Mounts"][0]["Source"]
        self.assertTrue(source.startswith(str(machine.home.path)))
        # 内容没有变过，退回只是把管理权还回去，用的仍是冻结的副本
        after = copy.deepcopy(machine.engine.items)
        self.assertEqual(machine.rollback(), [])
        self.assertEqual(machine.engine.items, after)
        self.assertIsNone(machine.current)

    def test_interrupted_adoption(self):
        """断在任何一步：能接着做完，也能退回。退回以后不留管理权，没点名的一个都没碰。"""
        def adopt(machine):
            machine.run("up", ["monitoring"], adopt="cp")

        def contents(machine):
            return {name: [Path(mount["Source"]).read_bytes() for mount in item["Mounts"] if mount["Type"] == "bind"]
                    for name, item in machine.engine.items.items()}

        for finish in (True, False):
            for number, machine in self.cut_everywhere(self.taken_over, adopt):
                with self.subTest(step=number, finish=finish):
                    others = {name: item for name, item in machine.engine.items.items() if name not in MONITORING}
                    if finish:
                        adopt(machine)
                        self.assertEqual(set(machine.home.current().services), MONITORING)
                    elif machine.home.operation():
                        machine.rollback()
                        self.assertIsNone(machine.current)
                    self.assertEqual({name: machine.engine.items[name] for name in others}, others)
                    self.assertEqual(contents(machine), machine.contents)
                    self.assertTrue(all(running for _, running in machine.engine.picture().values()))

    def test_adopt_the_next_module_later(self):
        machine = self.taken_over()
        machine.run("up", ["monitoring"], adopt="cp")
        before = machine.engine.picture()
        machine.run("up", ["monitoring", "proxy"], adopt="cp")
        machine.rollback()
        after = machine.engine.picture()
        self.assertEqual({name: after[name] for name in after if name != "proxy"},
                         {name: before[name] for name in before if name != "proxy"})
        self.assertEqual(set(machine.home.current().services), MONITORING)

    def test_monitoring_keeps_watching_modules_it_does_not_manage(self):
        """只接管监控时，已经在跑的调度仍然要有告警规则。"""
        def rules(machine):
            return next(content for path, content in machine.model(["monitoring"]).files.items()
                        if path.endswith("rules.yml")).decode()

        self.assertIn("ComputeQueueUnavailable", rules(self.taken_over()))
        self.assertNotIn("ComputeQueueUnavailable", rules(self.machine()))

    def test_adopt_refuses_anything_unexplained(self):
        machine = self.taken_over()
        machine.engine.items["prometheus"]["NetworkSettings"]["Networks"]["by-hand"] = {"Aliases": []}
        self.assertIn("by-hand", " ".join(machine.plan("up", ["monitoring"], adopt="cp").blocks))
        machine = self.taken_over()
        machine.engine.inside["/etc/prometheus/rules.yml"] = b"old\n"
        self.assertIn("不能接管", " ".join(machine.plan("up", ["monitoring"], adopt="cp").blocks))

    # ---- 线上改动 ----

    def hot_fixed(self):
        """救急时在线上给 postgres 接了一条网络，新版里写的是同一条。"""
        machine = self.upgraded()
        machine.engine.items["postgres"]["NetworkSettings"]["Networks"]["agent-infra_audit"] = {"Aliases": []}
        return machine

    def test_same_live_change_can_be_accepted_one_by_one(self):
        machine = self.hot_fixed()
        reason = " ".join(machine.plan("upgrade").blocks)
        number = re.search(r"--accept ([0-9a-f]{8})", reason).group(1)
        self.assertIn("没有这些编号", " ".join(machine.plan("upgrade", accept=["00000000"]).blocks))
        machine.run("upgrade", accept=[number])
        machine.rollback()
        self.assertIn("+live-", machine.current)
        networks = machine.engine.items["postgres"]["NetworkSettings"]["Networks"]
        self.assertIn("agent-infra_audit", networks, "退回后丢了救急改动")

    def test_different_live_change_is_refused(self):
        machine = self.hot_fixed()
        networks = machine.engine.items["postgres"]["NetworkSettings"]["Networks"]
        networks["somewhere-else"] = {"Aliases": []}
        planned = machine.plan("upgrade")
        reason = [line for line in planned.blocks if "somewhere-else" in line][0]
        self.assertIn("不能接纳", reason)
        number = re.search(r"线上被改过 ([0-9a-f]{8})", reason).group(1)
        self.assertTrue(any("不能接纳" in line for line in machine.plan("upgrade", accept=[number]).blocks))

    def test_edited_file_is_noticed(self):
        machine = self.upgraded()
        source = Path(machine.engine.items["prometheus"]["Mounts"][0]["Source"])
        source.chmod(0o644)
        source.write_text("手工改过\n", encoding="utf-8")
        self.assertIn("rules.yml", " ".join(machine.plan("upgrade").blocks))

    # ---- 源码 ----

    def test_no_command_can_delete_data(self):
        for path in sorted((ROOT / "integration").glob("*.py")) + [ROOT / "cli" / "agent-infra"]:
            code = path.read_text(encoding="utf-8")
            for word in ('"down"', '"prune"', '"volume", "rm"', '"--volumes"', '"-v"', '"--remove-orphans"', '"rmi"'):
                self.assertNotIn(word, code, path.name)

    def test_records_are_readable_json(self):
        machine = self.upgraded()
        machine.run("upgrade")
        lines = (machine.home.path / "history.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual([json.loads(line)["kind"] for line in lines], ["up", "upgrade"])


if __name__ == "__main__":
    unittest.main()
