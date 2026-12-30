"""审查 1a2c04f 时复现过的反例。编号和审查报告一致。

第 5 条在 test_acceptance.py，第 7 条的初始化脚本在 test_initialize.py，第 9 条在 test_contracts.py。
"""
import copy
import json
import os
import stat
import unittest
from pathlib import Path
from unittest import mock

from integration import compare, release
from integration.engine import Engine
from integration.render import Refuse
from tests.fakes import SERVICES, CommandCase, tarball

SCHEDULER = {name for name, row in SERVICES.items() if row[0] == "scheduler"}
SOURCE = "example-source"


class WrongTarget(CommandCase):
    """1：停错项目，以及从监控命令启动调度。"""

    def test_editing_the_project_cannot_reach_another_installation(self):
        other = self.folder / "other"
        self.settings(other, PROJECT="second")
        self.done("up", "--yes")
        self.done("up", "--yes", home=other)
        self.settings(PROJECT="second")
        for command in ("stop", "up", "upgrade", "rollback", "init"):
            self.assertIn("项目", self.refused(command, "--yes"), command)
        self.assertEqual(self.running("second"), set(SERVICES))

    def test_site_is_part_of_the_identity(self):
        self.done("up", "--yes")
        record = json.loads((self.home / "engine.json").read_text(encoding="utf-8"))
        self.assertEqual({key: record[key] for key in ("id", "project", "site")},
                         {"id": "ENGINE-A", "project": "agent-infra", "site": "single-host"})
        record["site"] = "elsewhere"
        (self.home / "engine.json").write_text(json.dumps(record), encoding="utf-8")
        self.assertIn("现场", self.refused("stop", "--yes"))

    def test_a_missing_binding_is_not_a_fresh_start(self):
        self.done("up", "--yes")
        (self.home / "engine.json").unlink()
        self.settings(PROJECT="second")
        self.assertIn("不见了", self.refused("stop", "--yes"))

    def test_settings_are_read_again_after_the_lock(self):
        """等锁的时候 local.env 被换掉，要用换掉以后的值去核对。"""
        self.done("up", "--yes")
        lock = release.Home.lock

        def swapped(home, *args):
            self.settings(PROJECT="second")
            return lock(home, *args)

        with mock.patch.object(release.Home, "lock", swapped):
            self.assertIn("项目", self.refused("stop", "--yes"))

    def test_one_project_has_one_home(self):
        self.done("init", "--yes")
        for command in ("init", "up"):
            self.assertIn("另一个部署目录", self.refused(command, "--yes", home=self.folder / "other"), command)
        self.done("up", "--yes")
        self.assertIn("另一个部署目录", self.refused("up", "--adopt", "cp", "--yes", home=self.folder / "other"))

    def test_two_homes_at_once(self):
        """核对时还没有登记，动手前一刻被另一个目录抢先登记。"""
        with mock.patch.object(self.engine, "claim", lambda owner: self.engine.owners.update({"agent-infra": "/elsewhere"})):
            self.assertIn("另一个部署目录", self.refused("up", "--yes"))

    def test_not_knowing_the_owner_is_not_no_owner(self):
        for said, answer in (("Error response from daemon: get x: no such volume", None), ("Cannot connect to the Docker daemon", Refuse)):
            engine = Engine("unix:///none", "x")
            with mock.patch("subprocess.run", return_value=mock.Mock(returncode=1, stdout="", stderr=said)):
                if answer:
                    self.assertRaises(answer, engine.owner)
                else:
                    self.assertIsNone(engine.owner())

    def test_a_stopped_module_is_not_brought_up(self):
        self.done("up", "scheduler", "monitoring", "--yes")
        self.done("stop", "--yes")
        self.done("up", "monitoring", "--yes")
        self.assertEqual(self.running() & SCHEDULER, set())
        self.assertIn("prometheus", self.running())

    def test_upgrade_leaves_stopped_containers_stopped(self):
        self.done("up", "--yes")
        self.done("stop", "scheduler", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"proxy": ["audit"]}
        self.done("upgrade", "--yes")
        self.assertEqual(self.running(), set(SERVICES) - SCHEDULER)

    def test_other_modules_must_be_named_when_they_change_too(self):
        """装调度会让监控多出调度的规则。监控没被点名，就不能顺手重建它。"""
        self.done("up", "monitoring", "--yes")
        self.assertIn("monitoring", self.refused("up", "scheduler", "--yes"))
        self.done("up", "scheduler", "monitoring", "--yes")

    def test_a_container_swapped_after_the_check_is_left_alone(self):
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.images["proxy"] = "example/proxy@sha256:2"
        self.engine.absent.add("example/proxy@sha256:2")

        def swap():
            self.engine.items["proxy"]["Id"] = "someone-else"
            self.engine.items["proxy"]["Config"]["Labels"]["com.docker.compose.config-hash"] = "0" * 64

        self.engine.on_pull = swap
        code, text = self.call("upgrade", "--yes")
        self.assertEqual(code, 1)
        self.assertIn("proxy", text)
        self.assertIn("换掉", text)
        self.assertEqual(self.engine.items["proxy"]["Id"], "someone-else")


class EmptyVolume(CommandCase):
    """2：升级把持久数据换到空卷。"""

    def refuses(self, edit):
        self.engine.edit = edit
        self.version = "2.0.1"
        self.assertIn("数据", self.refused("upgrade", "--yes"))

    def test_any_change_to_a_data_mount_is_refused(self):
        def other_volume(compose):
            compose["volumes"]["new-data"] = {"name": "agent-infra_new-data"}
            compose["services"]["prometheus"]["volumes"][-1]["source"] = "new-data"

        def data(field, value):
            return lambda compose: compose["services"]["prometheus"]["volumes"][-1].update({field: value})

        def gone(compose):
            compose["services"]["prometheus"]["volumes"].pop()

        self.done("up", "--yes")
        for edit in (other_volume, data("target", "/elsewhere"), data("read_only", True),
                     data("volume", {"subpath": "inner"}), gone):
            self.refuses(edit)

    def test_state_is_recognised_by_what_is_mounted_now(self):
        """新版连卷带镜像一起换掉时，也要认得出它现在有数据。"""
        self.done("up", "--yes")

        def edit(compose):
            compose["services"]["postgres"].update(image="example/postgres@sha256:2", volumes=[])

        self.engine.edit = edit
        self.version = "2.0.1"
        self.assertIn("又要换镜像", self.refused("upgrade", "--yes"))

    def test_a_new_config_file_is_not_a_data_change(self):
        self.done("up", "--yes")

        def edit(compose):
            source = compose["services"]["proxy"]["volumes"][0]
            compose["services"]["grafana"]["volumes"].append(dict(source, target="/etc/extra.conf"))

        self.engine.edit = edit
        self.version = "2.0.1"
        self.done("upgrade", "--yes")


class RunningJobs(CommandCase):
    """3：读不到当成没有，以及检查之后又接了新作业。"""

    def test_only_an_explicit_empty_queue_is_empty(self):
        self.done("up", "--yes")
        self.done("stop", "scheduler")
        for reply in ("", "{}", "null", "not json", '[{"ClusterId": 7, "ProcId": 0, "JobStatus": "2"}]',
                      '[{"ClusterId": 7, "ProcId": 0, "JobStatus": 9}]', '[{"ClusterId": 7, "ProcId": 0}]', "[7]"):
            self.engine.queue_reply = reply
            self.assertIn("作业", self.refused("stop", "scheduler", "--yes"), reply)
        self.engine.queue_reply = None
        self.engine.items["submit"]["State"]["Running"] = False
        self.assertIn("作业", self.refused("stop", "scheduler", "--yes"))
        del self.engine.items["submit"]
        self.assertIn("作业", self.refused("stop", "scheduler", "--yes"))

    def test_rollback_refuses_while_a_job_runs(self):
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"submit": ["audit"]}
        self.done("upgrade", "--yes")
        self.engine.jobs = [(46, 2)]
        self.assertIn("46.0", self.refused("rollback", "--yes"))
        self.engine.jobs = [(46, 1)]
        self.done("rollback", "--yes")

    def test_monitoring_never_asks_about_jobs(self):
        self.done("up", "--yes")
        real = self.engine.exec

        def ask(container, *command, **options):
            self.assertNotEqual(command[0], "condor_q")
            return real(container, *command, **options)

        with mock.patch.object(self.engine, "exec", ask), mock.patch("integration.commands.notices", lambda *args: []):
            self.done("stop", "monitoring", "--yes")
            self.done("up", "monitoring", "--yes")
            self.version = "2.0.1"
            self.engine.extra_networks = {"grafana": ["audit"]}
            self.done("upgrade", "--yes")
            self.done("rollback", "--yes")


class AdoptAndGoBack(CommandCase):
    """4：接管以后退不回去，退回以后还留着管理权。"""

    def setUp(self):
        super().setUp()
        self.done("up", "--yes", home=self.folder / "old")
        self.engine.owners.clear()      # 相当于收编前的线上：容器在跑，但不归任何部署目录管
        self.before = copy.deepcopy(self.engine.items)

    def adopt(self, *modules):
        return self.done("up", *modules, "--adopt", "cp", "--yes")

    def test_original_file_may_change_afterwards(self):
        source = Path(self.engine.items["prometheus"]["Mounts"][0]["Source"])
        wanted = source.read_bytes()
        self.adopt("monitoring")
        source.chmod(0o600)
        source.write_text("接管之后又改了原来那份\n", encoding="utf-8")
        self.done("rollback", "--yes")
        mount = self.engine.items["prometheus"]["Mounts"][0]
        self.assertEqual(Path(mount["Source"]).read_bytes(), wanted)
        self.assertTrue(mount["Source"].startswith(str(self.home)))

    def test_ownership_is_given_back(self):
        self.adopt("monitoring")
        self.done("rollback", "--yes")
        self.assertFalse((self.home / "current").exists())
        self.assertIn("还没有装过", self.refused("stop", "--yes"))
        self.assertEqual(self.running(), set(SERVICES))
        self.assertIn("--adopt", self.refused("up", "monitoring", "--yes"))

    def test_only_the_last_module_is_given_back(self):
        self.adopt("monitoring")
        self.adopt("proxy")
        self.done("rollback", "--yes")
        self.done("stop", "--yes")
        self.assertEqual(set(SERVICES) - self.running(), {"prometheus", "alertmanager", "grafana"})

    def test_a_container_replaced_by_someone_else_is_not_rolled_back(self):
        self.adopt("monitoring")
        self.engine.items["prometheus"]["Id"] = "someone-else"
        self.engine.items["prometheus"]["Config"]["Labels"]["com.docker.compose.config-hash"] = "0" * 64
        self.assertIn("换掉", self.refused("rollback", "--yes"))

    def test_a_registered_different_file_comes_back_as_it_was(self):
        """线上那份和仓库不同，但登记过：退回时要用线上那份的副本，不是仓库的。"""
        item = self.engine.items["proxy"]
        mount, live = item["Mounts"][0], self.folder / "live.conf"
        ours = Path(mount["Source"]).read_bytes()
        live.write_text("线上那一份\n", encoding="utf-8")
        compose = json.loads(next((self.folder / "old/releases").glob("v*/compose.json")).read_text(encoding="utf-8"))
        compose["services"]["proxy"]["volumes"][0]["source"] = mount["Source"] = str(live)
        item["Config"]["Labels"]["com.docker.compose.config-hash"] = self.engine.compose_hashes(compose)["proxy"]
        known = [{"service": "proxy", "file": mount["Destination"], "repository": "sha256:" + release.digest(ours),
                  "live": "sha256:" + release.digest(live.read_bytes()), "reason": "多一行", "unit": "单元 11", "how": "重建"}]
        with mock.patch("integration.commands.known_differences", lambda site, source=None: known):
            self.adopt("proxy")
            self.assertEqual(Path(self.engine.items["proxy"]["Mounts"][0]["Source"]).read_bytes(), ours)
            live.unlink()
            self.done("rollback", "--yes")
        self.assertEqual(Path(self.engine.items["proxy"]["Mounts"][0]["Source"]).read_text(encoding="utf-8"), "线上那一份\n")

    def test_real_volumes_and_networks_are_checked_first(self):
        self.engine.items["prometheus"]["Mounts"][-1]["Name"] = "an-empty-new-volume"
        self.assertIn("数据卷", self.refused("up", "monitoring", "--adopt", "cp", "--yes"))


class FalseAgreement(CommandCase):
    """6：compare 假报一致，upgrade 漏掉 compare 查得出的差异。"""

    def setUp(self):
        super().setUp()
        self.done("up", "--yes")

    def noticed(self, service, text):
        """compare 指得出来，upgrade 也拦得住。"""
        code, said = self.call("compare", "--read-containers", "cp")
        self.assertNotEqual(code, 0, said)
        block = said[said.index("  " + service):]
        self.assertIn(text, block)
        self.version = "2.0.1"
        self.assertIn(service, self.refused("upgrade", "--yes"))

    def test_the_ending_tells_unread_from_different(self):
        """2026-12-29 试装：装得好好的也报“不通过”，返回值和真的不一致一样。"""
        code, said = self.call("compare")
        self.assertEqual(code, 3, said)
        self.assertIn("加 --read-containers exec", said.splitlines()[-1])
        code, said = self.call("compare", "--read-containers", "cp")
        self.assertEqual((code, said.splitlines()[-1]), (0, "通过"), said)
        self.engine.items["grafana"]["Image"] = "another image with the same name"
        code, said = self.call("compare", "--read-containers", "cp")
        self.assertEqual((code, said.splitlines()[-1]), (1, "不通过：grafana 和发布不一致"), said)

    def test_same_name_but_another_image(self):
        self.engine.items["grafana"]["Image"] = "another image with the same name"
        self.noticed("grafana", "镜像")

    def test_protocol_is_part_of_a_port(self):
        ports = self.engine.items["proxy"]["HostConfig"]["PortBindings"]
        ports["8080/udp"] = ports.pop("8080/tcp")
        self.noticed("proxy", "端口")

    def test_content_seen_inside(self):
        self.engine.inside["/etc/prometheus/rules.yml"] = b"old\n"
        self.noticed("prometheus", "容器里读到的内容不同")

    def test_settings_written_inside_without_any_mounted_file(self):
        self.engine.inside[compare.WRITTEN_INSIDE["scheduler"]] = b"LIMIT = 3\n"
        self.noticed("cm", "LIMIT")

    def test_unreadable_is_not_a_match(self):
        for reply in (b"not a tar", tarball(b"x", "another-file")):
            with mock.patch.object(self.engine, "copy_out", lambda *args, reply=reply: reply):
                self.noticed("prometheus", "读不到")

    def test_a_program_using_something_else(self):
        self.engine.not_loaded["prometheus"] = "scrape_configs 不同"
        self.noticed("prometheus", "scrape_configs 不同")

    def test_not_knowing_what_is_loaded_is_said_plainly(self):
        """NGINX 没有办法问，不拦升级，但 compare 不能说通过。"""
        self.engine.not_loaded["proxy"] = None
        code, text = self.call("compare", "proxy", "--read-containers", "cp")
        self.assertNotEqual(code, 0)
        self.assertIn("文件一致，是否已加载未核", text)
        self.version = "2.0.1"
        self.done("upgrade", "--yes")


class Leaks(CommandCase):
    """7：故障时把内容带出来。"""

    def fake_docker(self, script):
        folder = self.folder / "bin"
        folder.mkdir(exist_ok=True)
        (folder / "docker").write_text("#!/bin/sh\n" + script, encoding="utf-8")
        (folder / "docker").chmod(0o755)
        return mock.patch.dict(os.environ, {"PATH": f"{folder}:/usr/bin:/bin"})

    def test_docker_errors_are_not_repeated(self):
        for said, reason in (
            ("rules.yml: 12:5: could not parse 'private-run-7 > 192.0.2.77'", "rules.yml 第 12 行"),
            ("Error response from daemon: Ports are not available: 192.0.2.77:9091: port is already allocated", "端口被占用"),
            ("required variable GATE_DIR is missing a value: private-run-7", "GATE_DIR"),
            ("FAILED: parsing YAML file /etc/prometheus/prometheus.yml: yaml: line 3: private-run-7", "prometheus.yml 第 3 行"),
            ("unexpected private-run-7 in /etc/nginx/conf.d/default.conf:12", "default.conf 第 12 行"),
            ("yaml: line 4: private-run-7", "第 4 行"),
            ("something private-run-7", "原因没有照抄"),
        ):
            with self.fake_docker(f'echo "{said}" >&2; exit 1'), self.assertRaises(Refuse) as caught:
                Engine("unix:///none", "x").run("run", "image")
            self.assertIn(reason, str(caught.exception))
            self.assertNotIn("private-run-7", str(caught.exception))
            self.assertNotIn("192.0.2.77", str(caught.exception))

    def test_our_own_words_are_kept(self):
        with self.fake_docker('echo "agent-infra：口令文件缺了一半" >&2; exit 1'), self.assertRaises(Refuse) as caught:
            Engine("unix:///none", "x").run("run", "image")
        self.assertIn("口令文件缺了一半", str(caught.exception))

    def test_an_interrupted_write_leaves_nothing_readable(self):
        self.home.mkdir(mode=0o755)
        self.home.chmod(0o755)
        home = release.Home(self.home)
        with home.lock(), mock.patch("os.fsync", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            home._write(self.home / "local.env", "SECRET=1\n")
        modes = {path.name: stat.S_IMODE(path.stat().st_mode) for path in [self.home, *self.home.iterdir()]}
        self.assertEqual(modes.pop("home"), 0o700)
        self.assertIn("local.env.new", modes)
        self.assertEqual({mode & 0o077 for mode in modes.values()}, {0})


class AlertStatus(CommandCase):
    """8：接收方停了还说已配置。status 只看配置，不说送到过。"""

    def alerts(self):
        return next(line for line in self.call("status")[1].splitlines() if "告警" in line and "调度" not in line)

    def test_three_states(self):
        self.settings(MODEL_EGRESS="no")
        self.done("up", "--yes")
        self.assertIn("没有接收方", self.alerts())
        self.settings(AKMATORI_ALERT_SOURCE=SOURCE)
        self.done("up", "--yes")
        self.assertIn("已配置。有没有真的送到，这里看不出来", self.alerts())
        self.engine.items["akmatori-api"]["State"]["Running"] = False
        self.assertIn("接收服务停了", self.alerts())
        self.assertNotIn(SOURCE, self.call("status")[1])


if __name__ == "__main__":
    unittest.main()
