"""复审 60a207c 和 b218bd1 时复现过的反例。编号和复审报告一致。

第 4 条在 test_acceptance.py，第 5 条的口令配对在 test_initialize.py，第 6 条在 test_steward_notice.py。
"""
import copy
import json
import unittest
from pathlib import Path
from unittest import mock

from integration import release
from integration.engine import Engine
from integration.render import Refuse, digest
from tests.fakes import SERVICES, CommandCase, PowerCut
from tests.test_release import MachineCase
from tests.test_render import example_home

SCHEDULER = {name for name, row in SERVICES.items() if row[0] == "scheduler"}


class SchedulerCutTest(MachineCase):
    """1：动调度的每个命令，断在任何一步都要能接着做完，也要能退回。"""

    def installed(self):
        machine = self.machine()
        machine.run("up")
        machine.engine.jobs = [(51, 1), (52, 5)]    # 排队和挂起的作业不拦
        machine.before, machine.picture = machine.current, machine.engine.picture()
        return machine

    def newer(self, *services):
        machine = self.installed()
        machine.version = "2.0.1"
        machine.engine.extra_networks = {name: ["audit"] for name in services or ("execute", "submit")}
        return machine

    def order(self, machine):
        """各服务被动的先后：[(做了什么, 服务)]。"""
        return [(what, name.split("-")[0]) for what, name in machine.engine.changes if what in ("up", "stop", "remove")]

    def assert_submit_first_and_last(self, machine):
        order = [step for step in self.order(machine) if step[1] in SCHEDULER]
        self.assertEqual(order[0], ("stop", "submit"), order)
        self.assertEqual(order[-1], ("up", "submit"), order)
        self.assertNotIn(("up", "submit"), order[:-1])

    def test_submit_stops_first_and_starts_last(self):
        """只有执行端要重建，Submit 也先停、最后再启动。它一启动就会派作业。"""
        for services in (["execute"], ["execute", "submit"], ["cm"]):
            machine = self.newer(*services)
            machine.engine.changes.clear()
            machine.run("upgrade")
            self.assert_submit_first_and_last(machine)
            machine.engine.changes.clear()
            machine.rollback()
            self.assert_submit_first_and_last(machine)
            self.assertEqual(machine.engine.picture(), machine.picture)
        machine.engine.changes.clear()
        machine.stop()
        self.assertEqual(self.order(machine)[0], ("stop", "submit"))

    def test_interrupted_stop_can_be_finished(self):
        for number, machine in self.cut_everywhere(self.installed, lambda machine: machine.stop("scheduler")):
            with self.subTest(step=number):
                machine.stop("scheduler")
                self.assertEqual({name for name, (_, running) in machine.engine.picture().items() if running}, set(SERVICES) - SCHEDULER)
                machine.run("up")
                self.assertEqual(machine.engine.picture(), machine.picture)

    def test_interrupted_upgrade_can_be_finished(self):
        for number, machine in self.cut_everywhere(self.newer, lambda machine: machine.run("upgrade")):
            with self.subTest(step=number):
                machine.run("upgrade")
                self.assertTrue(all(running for _, running in machine.engine.picture().values()))
                self.assertNotEqual(machine.current, machine.before)

    def test_interrupted_upgrade_can_be_undone(self):
        for number, machine in self.cut_everywhere(self.newer, lambda machine: machine.run("upgrade")):
            if machine.home.operation()["to"] != machine.before:
                with self.subTest(step=number):
                    machine.rollback()
                    self.assertEqual(machine.engine.picture(), machine.picture)

    def test_interrupted_rollback_can_be_finished(self):
        def ready():
            machine = self.newer()
            machine.run("upgrade")
            return machine

        for number, machine in self.cut_everywhere(ready, lambda machine: machine.rollback()):
            with self.subTest(step=number):
                machine.rollback()
                self.assertEqual(machine.engine.picture(), machine.picture)

    def test_a_submit_that_never_comes_up_can_be_undone(self):
        """新版的 Submit 起不来，队列读不到，也要能退回。"""
        machine = self.newer()
        machine.engine.sick = lambda service, definition: service == "submit" and "audit" in definition["networks"]
        for _ in range(2):
            with self.assertRaises(Refuse):
                machine.run("upgrade")
        machine.rollback()
        self.assertEqual(machine.engine.picture(), machine.picture)

    def test_a_submit_stopped_by_someone_else_is_not_ours(self):
        """停过、又被人启动过、再被别人停掉：这期间可能派过作业。"""
        machine = self.installed()
        machine.stop("scheduler")
        machine.run("up")
        machine.engine.items["submit"]["State"]["Running"] = False
        with self.assertRaisesRegex(Refuse, "读不到"):
            machine.stop("scheduler")


    def swapped(self, machine):
        """别人把 Submit 换成了另一个，正在跑。"""
        other = copy.deepcopy(machine.engine.items["submit"])
        other.update(Id="someone-elses", State={"Running": True, "StartedAt": "2091-01-01T00:00:00Z", "Health": {"Status": "unhealthy"}})
        machine.engine.items["submit"] = other

    def test_only_the_submit_that_was_checked_is_stopped(self):
        """查完队列以后 Submit 被换成了别的：按查过的编号停，不碰新来的。"""
        for last, action in ((1, lambda machine: machine.stop("scheduler")), (2, lambda machine: machine.run("upgrade"))):
            machine, real, seen = self.newer("execute"), release.jobs.blocks, []

            def checked(*args, **options):
                found = real(*args, **options)
                seen.append(found)
                if len(seen) == last:       # 动手前的最后一次核对
                    self.swapped(machine)
                return found

            with mock.patch.object(release.jobs, "blocks", checked), self.assertRaises(Refuse):
                action(machine)
            self.assertTrue(machine.engine.items["submit"]["State"]["Running"], "停了别人的")

    def test_a_submit_put_there_by_someone_else_is_not_given_up(self):
        """新版起不来的那段时间，别人换上了另一个。队列读不到，也不能证明它是我们的。"""
        machine = self.newer()
        real = machine.engine.up

        def up(file, service, start=True):
            real(file, service, start)
            if service == "submit" and start:
                self.swapped(machine)
                raise Refuse("起不来")

        with mock.patch.object(machine.engine, "up", up), self.assertRaisesRegex(Refuse, "起不来"):
            machine.run("upgrade")
        self.assertEqual(machine.engine.items["submit"]["Id"], "someone-elses")
        self.assertTrue(machine.engine.items["submit"]["State"]["Running"], "停了别人的")

    def test_interrupted_while_giving_up_a_submit(self):
        """新版起不来，要停掉它才能退回。断在停的前后，都要能接着退回。"""
        def broken():
            machine = self.newer()
            machine.engine.sick = lambda service, definition: service == "submit" and "audit" in definition["networks"]
            return machine

        def upgrade(machine):
            try:
                machine.run("upgrade")
            except Refuse:
                machine.gave_up = True

        stopped = 0
        for number, machine in self.cut_everywhere(broken, upgrade):
            stops = [name for what, name in machine.engine.changes if what == "stop" and name.startswith("submit")]
            with self.subTest(step=number):
                if len(set(stops)) < 2:     # 还没停到新版那一个：把升级再跑一次，它会停
                    upgrade(machine)
                    self.assertTrue(machine.gave_up)
                else:
                    stopped += 1
                machine.rollback()
                self.assertEqual(machine.engine.picture(), machine.picture)
        self.assertGreater(stopped, 0, "没有断到停新版之后")

    def test_a_submit_that_recovers_is_checked_again(self):
        """记下了要停它，还没停，它自己好了又接了作业：重新看队列，不能照停。"""
        machine = self.newer()
        machine.engine.sick = lambda service, definition: service == "submit" and "audit" in definition["networks"]
        real = machine.engine.stop

        def stop(container):
            if container == machine.engine.items["submit"]["Id"] and machine.home.operation().get("broken"):
                raise PowerCut
            real(container)

        with mock.patch.object(machine.engine, "stop", stop), self.assertRaises(PowerCut):
            machine.run("upgrade")
        machine.engine.items["submit"]["State"]["Health"]["Status"] = "healthy"
        machine.engine.jobs = [(61, 2)]
        with self.assertRaisesRegex(Refuse, "61.0"):
            machine.rollback()
        machine.engine.items["submit"]["State"]["Health"]["Status"] = "unhealthy"
        machine.rollback()
        self.assertEqual(machine.engine.picture(), machine.picture)

    def test_half_replaced_container(self):
        """Compose 先用“旧编号_正式名”建好新的，再停旧的、删旧的、改名。服务、旧编号、正式名都对得上，才算是我们留下的。"""
        def item(number, name, started, volume, service="submit"):
            return {"Id": number, "Name": name, "State": {"StartedAt": started}, "Config": {"Labels": {"com.docker.compose.service": service}},
                    "Mounts": [{"Type": "volume", "Name": volume}]}

        never, ran = "0001-01-01T00:00:00Z", "2090-01-01T00:00:00Z"
        old = item("0123456798ab" + "0" * 52, "/agent-infra-submit-1", ran, "state-a")
        fresh = item("f" * 64, "/0123456798ab_agent-infra-submit-1", never, "state-b")
        engine = Engine("unix:///none", "agent-infra")

        def look(*items):
            with mock.patch.object(engine, "run", lambda *args, **options: json.dumps(items) if args[0] == "inspect" else "x"):
                return {name: each["Id"] for name, each in engine.containers().items()}, engine.leftovers

        swap = engine.replacing = {"service": "submit", "id": old["Id"], "name": "agent-infra-submit-1"}
        self.assertEqual(look(old, fresh), ({"submit": old["Id"]}, [fresh["Id"]]))
        self.assertEqual(look(fresh, old), ({"submit": old["Id"]}, [fresh["Id"]]))
        self.assertEqual(look(fresh), ({}, [fresh["Id"]]))
        self.assertEqual(look(old), ({"submit": old["Id"]}, []))
        for replacing, other in ((None, fresh), (dict(swap, id="9" * 64), fresh), (dict(swap, service="cm"), fresh),
                                 (swap, dict(fresh, Name="/agent-infra-submit-2")), (swap, dict(fresh, Name=fresh["Name"] + "0")),
                                 (swap, item(fresh["Id"], fresh["Name"], ran, "state-b"))):
            engine.replacing = replacing
            with self.assertRaises(Refuse) as refused:
                look(old, other)
            for word in ("0123456798ab（数据卷 state-a）", "ffffffffffff（数据卷 state-b）"):
                self.assertIn(word, str(refused.exception))
        # 名字碰巧对得上的别的服务，不归这次操作清
        engine.replacing = swap
        self.assertEqual(look(old, item("e" * 64, fresh["Name"], never, "state-c", "cm")), ({"submit": old["Id"], "cm": "e" * 64}, []))
        with self.assertRaisesRegex(Refuse, "不止一个：ffffffffffff、eeeeeeeeeeee"):
            look(old, fresh, dict(fresh, Id="e" * 64))


class SchedulerTest(CommandCase):
    """1：哪些作业拦，哪些不拦；我们自己的现场一律不许动调度。"""

    def test_only_waiting_jobs_may_continue(self):
        self.done("up", "--yes")
        for state in (2, 3, 6, 7):
            self.engine.jobs = [(41, 1), (42, state)]
            text = self.refused("stop", "scheduler", "--yes")
            self.assertIn("42.0", text)
            self.assertNotIn("41.0", text)
        self.engine.jobs = [(41, 1), (43, 5)]
        self.done("stop", "scheduler", "--yes")

    def test_dispatch_is_never_paused(self):
        self.done("up", "--yes")
        real, asked = self.engine.exec, []

        def ask(container, *command, **options):
            asked.append(command[0])
            return real(container, *command, **options)

        with mock.patch.object(self.engine, "exec", ask):
            self.done("stop", "--yes")
            self.done("up", "--yes")
        self.assertIn("condor_q", asked)
        self.assertNotIn("condor_drain", asked)

    def test_our_site_never_touches_the_scheduler(self):
        """按现场名和名单判断。容器一个都不在，也一样拒绝。"""
        self.home.mkdir()
        example_home(self.home, "dual-host-example")
        for argv in (["up", "--yes"], ["up", "scheduler", "--yes"], ["up", "scheduler", "--adopt", "cp", "--yes"]):
            self.assertIn("核准的短作业各自的时限", self.refused(*argv), argv)
        self.done("up", "monitoring", "--yes")

    def test_our_site_cannot_stop_or_undo_it_either(self):
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"cm": ["audit"]}
        self.done("upgrade", "--yes")
        home = release.Home(self.home)
        home._write(self.home / "engine.json", json.dumps(dict(home.binding(), site="dual-host-example")))
        for gone in (set(), SCHEDULER):
            for name in gone:
                del self.engine.items[name]
            for blocks in (release.stop_plan(home, self.engine, [])[1], release.stop_plan(home, self.engine, ["scheduler"])[1],
                           release.rollback_plan(home, self.engine).blocks):
                self.assertIn("dual-host-example 这个现场这一版不许动调度", " ".join(blocks), gone)
            self.assertNotIn("不许动调度", " ".join(release.stop_plan(home, self.engine, ["monitoring"])[1]))


class DataTest(CommandCase):
    """2：容器不在时切到空卷；标签照抄、卷不一样的容器被当成自己的。"""

    def other_volume(self, compose):
        compose["volumes"]["new-data"] = {"name": "agent-infra_new-data"}
        compose["services"]["prometheus"]["volumes"][-1]["source"] = "new-data"

    def test_a_missing_container_does_not_open_the_way_to_an_empty_volume(self):
        for command in ("upgrade", "up"):
            with self.subTest(command):
                self.engine.items, self.engine.edit, self.version = {}, lambda compose: None, "2.0.0"
                home = self.folder / command
                self.engine.owners.clear()
                self.done("up", "--yes", home=home)
                del self.engine.items["prometheus"]
                self.engine.edit = self.other_volume
                self.version = "2.0.1" if command == "upgrade" else "2.0.0"
                self.assertIn("数据", self.refused(command, "--yes", home=home))

    def impostor(self, name, **change):
        """换成另一个容器：标签照抄，别的不一样。"""
        item = copy.deepcopy(self.engine.items[name])
        item.update(Id="impostor", **{key: value for key, value in change.items() if key != "volume"})
        if "volume" in change:
            item["Mounts"][-1]["Name"] = change["volume"]
        self.engine.items[name] = item

    def test_a_copied_label_proves_nothing(self):
        for change in ({"volume": "agent-infra_someone-elses"}, {"Image": "another image"}):
            with self.subTest(change):
                self.engine.items, self.engine.extra_networks, self.version = {}, {}, "2.0.0"
                self.engine.owners.clear()
                home = self.folder / next(iter(change))
                self.done("up", "--yes", home=home)
                self.version = "2.0.1"
                self.engine.extra_networks = {"prometheus": ["audit"]}
                self.done("upgrade", "--yes", home=home)
                self.impostor("prometheus", **change)
                self.assertIn("prometheus", self.refused("rollback", "--yes", home=home))

    def test_a_copied_label_does_not_pass_when_resuming(self):
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"prometheus": ["audit"]}
        self.engine.sick = lambda service, definition: "audit" in definition["networks"]
        self.assertEqual(self.call("upgrade", "--yes")[0], 1)
        self.impostor("prometheus", volume="agent-infra_someone-elses")
        for command in ("upgrade", "rollback"):
            self.assertIn("对不上", self.refused(command, "--yes"), command)


    def second(self, name, old=None):
        """同一个服务多出一个容器，名字像是换 old 换到一半留下的。"""
        item = copy.deepcopy(self.engine.items[name])
        item.update(Id="unexplained", Name=f"/{(old or item['Id'])[:12]}_agent-infra-{name}-1")
        item["State"].update(Running=False, StartedAt="0001-01-01T00:00:00Z")
        item["Mounts"][-1]["Name"] = "agent-infra_someone-elses"
        self.engine.spare[name] = item

    def test_two_containers_nobody_can_explain_stop_everything(self):
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"cm": ["audit"]}
        self.done("upgrade", "--yes")
        self.second("prometheus")
        for command in ("status", "compare", "up", "upgrade", "rollback", "stop"):
            text = self.refused(command, *([] if command in ("status", "compare") else ["--yes"]))
            for word in (self.engine.items["prometheus"]["Id"][:12], "unexplained", "agent-infra_prom-data", "agent-infra_someone-elses"):
                self.assertIn(word, text, command)
        self.assertIn("prometheus", self.engine.spare)

    def test_a_finished_operation_explains_nothing(self):
        """操作已经写完成或已退回。这时多出来的容器，名字对得上也不是换到一半的，不替人清。"""
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"prometheus": ["audit"]}
        for command in ("upgrade", "rollback"):
            before = self.engine.items["prometheus"]["Id"]
            self.done(command, "--yes")
            self.second("prometheus", before)
            for again in ("upgrade", "rollback", "status"):
                self.assertIn("prometheus 有两个容器", self.refused(again, *([] if again == "status" else ["--yes"])), (command, again))
            self.assertIn("prometheus", self.engine.spare)
            self.engine.spare = {}

    def test_only_the_service_being_replaced_is_tidied(self):
        """断在换 proxy 的半路。只清 proxy 留下的那个，别的服务多出来的不归这次操作管。"""
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"proxy": ["audit"]}
        real = self.engine.up

        def up(file, service, start=True):
            old = self.engine.items[service]["Id"]
            self.second(service, old)
            raise PowerCut

        with mock.patch.object(self.engine, "up", up), self.assertRaises(PowerCut):
            self.call("upgrade", "--yes")
        old = self.engine.items["proxy"]["Id"]
        self.second("prometheus", old)
        for command in ("upgrade", "rollback"):
            self.assertIn("prometheus 有两个容器", self.refused(command, "--yes"))
        del self.engine.spare["prometheus"]
        with mock.patch.object(self.engine, "up", real):
            self.done("rollback", "--yes")
        self.assertEqual(self.engine.spare, {})
        self.assertEqual(self.engine.items["proxy"]["Id"], old)

    def test_done_means_one_container_each(self):
        """换完以后还多一个：不能说做完了。"""
        self.done("up", "--yes")
        self.version = "2.0.1"
        self.engine.extra_networks = {"prometheus": ["audit"]}
        real = self.engine.up

        def up(file, service, start=True):
            real(file, service, start)
            self.second(service, self.engine.replacing["id"])

        with mock.patch.object(self.engine, "up", up):
            code, text = self.call("upgrade", "--yes")
        self.assertEqual(code, 1, text)
        self.assertIn("还有换到一半留下的容器", text)
        self.assertIn("清掉它", self.call("status")[1])
        self.done("upgrade", "--yes")
        self.assertEqual(self.engine.spare, {})


class EvidenceTest(CommandCase):
    """3：证据缺了却当成通过；宿主和容器里不一样时冻错一份。"""

    def test_unverified_monitoring_is_refused_everywhere(self):
        self.done("up", "--yes", home=self.folder / "old")
        self.engine.owners.clear()
        for name in ("prometheus", "alertmanager"):
            self.engine.silent = {name}
            self.assertIn(name, self.refused("up", "monitoring", "--adopt", "cp", "--yes"))
        self.engine.silent = set()
        self.done("up", "monitoring", "--adopt", "cp", "--yes")
        self.version = "2.0.1"
        for name in ("prometheus", "alertmanager"):
            self.engine.silent = {name}
            self.assertNotEqual(self.call("compare", "monitoring", "--read-containers", "cp")[0], 0)
            self.assertIn(name, self.refused("upgrade", "--yes"))
        self.engine.silent = set()
        self.engine.items["prometheus"]["State"]["Running"] = False
        self.assertIn("prometheus", self.refused("upgrade", "--yes"), "停着的也没核到")

    def test_a_stopped_prometheus_can_be_started_again(self):
        """Prometheus 停了，Grafana 查不到数，也就答不全。up 不能因此起不来它。"""
        self.done("up", "--yes")
        self.engine.items["prometheus"]["State"]["Running"] = False
        self.engine.silent = {"grafana"}
        self.done("up", "--yes")
        self.assertIn("prometheus", self.running())

    def test_a_silent_query_proxy_is_not_an_unanswered_prometheus(self):
        """后面没应答，up 照常去修，预览里说清楚。代理自己不回答，就不知道它放行了什么，先停下。"""
        more = mock.patch.dict(SERVICES, {"prometheus-query": ("monitoring", ["prometheus"], None)})
        more.start()
        self.addCleanup(more.stop)
        self.done("up", "--yes")
        self.engine.items["prometheus"]["State"]["Running"] = False
        self.engine.silent = {"prometheus-query"}
        self.assertIn("没法确认它放行哪些访问", self.refused("up", "--yes"))
        self.assertNotIn("prometheus", self.running())
        self.engine.silent, self.engine.behind = set(), {"prometheus-query"}
        self.assertIn("它后面的 Prometheus 没应答，该拒绝的访问都核过。这次不动它", self.call("up")[1])
        self.done("up", "--yes")
        self.assertIn("prometheus", self.running())
        self.version = "2.0.1"
        self.assertIn("prometheus-query 有没核到的项目", self.refused("upgrade", "--yes"))

    def test_two_sides_that_differ_are_not_adopted(self):
        """登记过的不同文件：Mac 上是 A，容器里是 B，两份单看都说得通，合起来说不清。"""
        self.done("up", "--yes", home=self.folder / "old")
        self.engine.owners.clear()
        item = self.engine.items["proxy"]
        mount, live = item["Mounts"][0], self.folder / "live.conf"
        ours = Path(mount["Source"]).read_bytes()
        live.write_text("线上那一份\n", encoding="utf-8")
        compose = json.loads(next((self.folder / "old/releases").glob("v*/compose.json")).read_text(encoding="utf-8"))
        compose["services"]["proxy"]["volumes"][0]["source"] = mount["Source"] = str(live)
        item["Config"]["Labels"]["com.docker.compose.config-hash"] = self.engine.compose_hashes(compose)["proxy"]
        known = [{"service": "proxy", "file": mount["Destination"], "repository": "sha256:" + digest(ours),
                  "live": "sha256:" + digest(live.read_bytes()), "reason": "多一行", "unit": "单元 11", "how": "重建"}]
        self.engine.inside[mount["Destination"]] = ours
        with mock.patch("integration.commands.known_differences", lambda site, source=None: known):
            self.assertIn("和 Mac 上的来源文件对不上", self.refused("up", "proxy", "--adopt", "cp", "--yes"))


class StatusTest(CommandCase):
    """5：换了告警来源，还拿旧来源的记录说送到过。"""

    def test_status_never_claims_delivery(self):
        self.settings(AKMATORI_ALERT_SOURCE="new-source")
        self.done("up", "--yes")
        real, asked = self.engine.exec, []

        def ask(container, *command, **options):
            asked.append(" ".join(command))
            return real(container, *command, **options)

        with mock.patch.object(self.engine, "exec", ask):
            text = self.call("status")[1]
        self.assertIn("有没有真的送到，这里看不出来", text)
        self.assertNotIn("events", " ".join(asked))


if __name__ == "__main__":
    unittest.main()
