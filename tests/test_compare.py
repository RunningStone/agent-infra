import copy
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from integration import commands, compare
from integration.compare import DIFFERENT, EXPLAINED, NONE, SAME, UNCHECKED
from integration.render import CONFIG, MODULES, Refuse, digest
from tests.test_release import Machine


WITH_FILES = ("prometheus", "alertmanager", "proxy", "cm", "execute", "submit")   # 调度没挂文件，也要查容器里的设置
LOCAL = "/etc/condor/condor_config.local"


class CompareTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.machine = Machine(Path(folder.name) / "home")
        self.machine.run("up", MODULES)
        self.engine = self.machine.engine
        self.items = self.engine.items
        self.expected = copy.deepcopy(self.machine.home.current().expected)

    def rows(self, method="cp", known=()):
        found = compare.compare(self.engine, self.expected, self.items, known, method)
        return {row.service: (row.verdicts, " ".join(row.notes)) for row in found}

    def only(self, service, column, verdict, text, **options):
        """只有这个服务的这一栏变了，而且说得出是哪一项。"""
        rows = self.rows(**options)
        for name, (verdicts, notes) in rows.items():
            wanted = [SAME, SAME, SAME if name in WITH_FILES else NONE]
            if name == service:
                wanted[column] = verdict
                self.assertIn(text, notes)
            self.assertEqual(verdicts, wanted, name)

    def test_untouched_is_the_same(self):
        rows = compare.compare(self.engine, self.expected, self.items, (), "cp")
        self.assertTrue(compare.passed(rows))
        self.assertEqual({row.service for row in rows if row.verdicts == [SAME] * 3}, set(WITH_FILES))

    def test_not_reading_containers_is_not_a_pass(self):
        found = compare.compare(self.engine, self.expected, self.items)
        verdicts = {row.service: row.verdicts[2] for row in found}
        self.assertEqual(verdicts["prometheus"], UNCHECKED)
        self.assertEqual(verdicts["grafana"], NONE)
        self.assertFalse(compare.passed(found))

    def test_image(self):
        self.items["grafana"]["Config"]["Image"] = "example/grafana@sha256:9"
        self.only("grafana", 1, DIFFERENT, "镜像")

    def test_missing_and_extra_network(self):
        networks = self.items["postgres"]["NetworkSettings"]["Networks"]
        networks["by-hand"] = networks.pop("agent-infra_edge")
        self.only("postgres", 1, DIFFERENT, "by-hand")
        self.assertIn("网络 edge", self.rows()["postgres"][1])

    def test_alias(self):
        self.items["cm"]["NetworkSettings"]["Networks"]["agent-infra_edge"]["Aliases"].append("other")
        self.only("cm", 1, DIFFERENT, "别名")

    def test_volume_name(self):
        self.items["postgres"]["Mounts"][0]["Name"] = "an-empty-new-volume"
        self.only("postgres", 1, DIFFERENT, "不是同一个数据卷")

    def test_volume_destination(self):
        self.items["postgres"]["Mounts"][0]["Destination"] = "/elsewhere"
        self.only("postgres", 1, DIFFERENT, "挂载 /data")

    def test_volume_write_mode(self):
        self.items["cm"]["Mounts"][0]["RW"] = False
        self.only("cm", 1, DIFFERENT, "读写模式")

    def test_limit_changed_by_docker_update(self):
        self.items["proxy"]["HostConfig"]["Memory"] = 2000
        self.only("proxy", 1, DIFFERENT, "内存上限")

    def test_label(self):
        self.items["cm"]["Config"]["Labels"]["com.docker.compose.config-hash"] = "0" * 64
        self.only("cm", 0, DIFFERENT, "指纹")

    def test_same_content_at_another_path_is_the_same(self):
        """配置文件允许换路径。这正是收编前的线上：内容一样，位置不同。"""
        mount = self.items["prometheus"]["Mounts"][0]
        elsewhere = Path(mount["Source"]).parent.parent / "old.yml"
        elsewhere.write_bytes(Path(mount["Source"]).read_bytes())
        definition = copy.deepcopy(self.expected["compose"]["services"]["prometheus"])
        definition["volumes"][0]["source"] = mount["Source"] = str(elsewhere)
        self.items["prometheus"]["Config"]["Labels"]["com.docker.compose.config-hash"] = \
            self.engine.compose_hashes({"services": {"x": definition}})["x"]
        self.assertEqual(self.rows()["prometheus"][0], [SAME] * 3)

    def test_host_file_and_container_file_are_told_apart(self):
        """Mac 上的文件已经换了，容器里读到的还是旧的，两栏要分别报。"""
        self.engine.inside["/etc/prometheus/rules.yml"] = b"old\n"
        self.only("prometheus", 2, DIFFERENT, "容器里读到的内容不同")

    def test_settings_written_only_inside_the_container(self):
        """线上真有：调度的设置直接写在容器里，不在任何挂载文件里。名称和值都登记，少一条也报。"""
        definition = dict(self.expected["compose"]["services"]["proxy"], profiles=["scheduler"])
        known = [{"service": "proxy", "inside": LOCAL, "settings": {"LIMIT": "3", "HOLD": None}, "reason": "热修复",
                  "loses": "例外", "unit": "单元 12", "how": "收进配置"}]

        def look(text=None, known=known):
            if text is not None:
                self.engine.inside[LOCAL] = text.encode()
            verdict, notes, _ = compare.inside(self.engine, "proxy", definition, self.items["proxy"],
                                               self.expected["files"], "cp", known)
            return verdict, " ".join(notes)

        self.assertEqual(look(known=()), (SAME, ""))
        self.assertEqual(look("# 只有说明\n\n", known=()), (SAME, ""))
        verdict, notes = look("limit = 3\nHOLD = (A > 1) && \\\n  private-run-7\n")
        self.assertEqual(verdict, EXPLAINED)
        self.assertIn("HOLD、LIMIT：热修复（单元 12 消除：收进配置）", notes)
        self.assertNotIn("private-run-7", notes)
        for text, problem in (("LIMIT = 4\nHOLD = x\n", "LIMIT：值和登记的不同"), ("LIMIT = 3\nFOURTH = 1\n", "FOURTH：没有登记"),
                              ("LIMIT = 3\ninclude : /elsewhere\n", "第 2 行看不懂：没有登记"),
                              ("LIMIT = 3\n", "HOLD：登记过，现在没有了"), ("HOLD = x\n", "LIMIT：登记过，现在没有了"),
                              ("", "LIMIT：登记过，现在没有了")):
            verdict, notes = look(text)
            self.assertEqual(verdict, DIFFERENT, text)
            self.assertIn(problem, notes)
        self.assertEqual(look("LIMIT = 3\n", known=())[0], DIFFERENT)
        with mock.patch.object(self.engine, "copy_out", side_effect=Refuse("timeout")):
            self.assertEqual(look()[0], UNCHECKED)

    def test_registered_file_difference(self):
        """登记过的不同文件算“有说明”。两边任何一份再变，登记就不算数。"""
        mount = self.items["proxy"]["Mounts"][0]
        ours = self.expected["files"][mount["Source"]]
        elsewhere = self.machine.home.path / "live.conf"
        elsewhere.write_text("线上那一份\n", encoding="utf-8")
        definition = copy.deepcopy(self.expected["compose"]["services"]["proxy"])
        definition["volumes"][0]["source"] = mount["Source"] = str(elsewhere)
        self.items["proxy"]["Config"]["Labels"]["com.docker.compose.config-hash"] = \
            self.engine.compose_hashes({"services": {"x": definition}})["x"]
        entry = {"service": "proxy", "file": mount["Destination"], "repository": "sha256:" + ours,
                 "live": "sha256:" + digest(elsewhere.read_bytes()), "reason": "多一行", "unit": "单元 12", "how": "重建"}
        self.assertEqual(self.rows()["proxy"][0], [DIFFERENT] * 3)
        verdicts, notes = self.rows(known=[entry])["proxy"]
        self.assertEqual(verdicts, [SAME, EXPLAINED, EXPLAINED])
        self.assertIn("多一行（单元 12 消除：重建）", notes)
        self.assertEqual(self.rows(known=[dict(entry, repository="sha256:" + "0" * 64)])["proxy"][0], [DIFFERENT] * 3)
        elsewhere.write_text("又改了\n", encoding="utf-8")
        self.assertEqual(self.rows(known=[entry])["proxy"][0], [DIFFERENT] * 3)

    def test_our_known_differences_are_complete_and_current(self):
        known = commands.known_differences("dual-host-example")
        for entry in known:
            for field in ("service", "reason", "unit", "how"):
                self.assertTrue(entry.get(field), entry)
        (entry,) = compare.of_service(known, "submit-production", "file")
        lines = (CONFIG / "dual-host-example" / "scheduler" / "submit.conf").read_text(encoding="utf-8").splitlines(True)
        self.assertEqual(entry["repository"], "sha256:" + digest("".join(lines).encode()))
        lines.remove("SHADOW_LAZY_QUEUE_UPDATE = False\n")
        self.assertEqual(entry["live"], "sha256:" + digest("".join(lines).encode()), "和线上不止差这一行")
        (entry,) = compare.of_service(known, "submit-production", "inside")
        live = ('MAX_JOBS_RUNNING = 3\nSYSTEM_PERIODIC_HOLD = (JobStatus == 2)\nSHADOW_LAZY_QUEUE_UPDATE = False\n'
                'PROTECTED_JOB_ATTRS = $(PROTECTED_JOB_ATTRS) AIShortGrant\n'
                'JOB_TRANSFORM_NAMES = $(JOB_TRANSFORM_NAMES) ResetAIShortGrant\n'
                'JOB_TRANSFORM_ResetAIShortGrant @=end\n  SET AIShortGrant ""\n@end\n')
        self.assertEqual(compare.unregistered(compare.settings(live), entry["settings"]), [])
        self.assertEqual(compare.unregistered(compare.settings(live.replace('Grant ""', 'Grant "1"')), entry["settings"]),
                         [("JOB_TRANSFORM_RESETAISHORTGRANT", "值和登记的不同")])

    def test_settings_that_span_lines(self):
        self.assertEqual(compare.settings("A @=end\n  SET X 1\n# 也算内容\n@end\nB = 2\n"), {"A": "SET X 1\n# 也算内容", "B": "2"})
        self.assertEqual(compare.settings("B = 2\nA @=end\n  SET X 1\nC = 3\n"), {"B": "2", "第 2 行看不懂": ""}, "没有收尾就不认")
        for text, extra in (("A @=end\nSET X 1\n@end\na @=end\nSET X 2\n@end\n", "第 4 行又写了一次 A"),      # 前一份也说出来，不只看最后一份
                            ("A = 1\nB = 2\nA = 1\n", "第 3 行又写了一次 A"),
                            ("A @=end\nB @=in\nSET X 1\n@in\n@end\n", "第 2 行看不懂"),
                            ("A @=end\nSET X 1\n@other\n@end\n", "第 3 行看不懂")):
            problems = dict(compare.unregistered(compare.settings(text), {"A": None, "B": None}))
            self.assertIn("没有登记", problems.get(extra, ""), text)

    def test_known_difference_must_really_explain_the_label(self):
        definition = copy.deepcopy(self.expected["compose"]["services"]["cm"])
        del definition["networks"]["edge"]
        label = self.engine.compose_hashes({"services": {"x": definition}})["x"]
        known = [{"service": "cm", "networks": ["edge"], "reason": "手工接的", "unit": "单元 12", "how": "重建"}]
        self.items["cm"]["Config"]["Labels"]["com.docker.compose.config-hash"] = label
        self.only("cm", 0, EXPLAINED, "手工接的", known=known)
        self.items["cm"]["Config"]["Labels"]["com.docker.compose.config-hash"] = "0" * 64
        self.only("cm", 0, DIFFERENT, "指纹", known=known)

    def test_missing_container(self):
        del self.items["cm"]
        rows = compare.compare(self.engine, self.expected, self.items, (), "cp")
        self.assertFalse(compare.passed(rows))
        self.assertIn("没有这个容器", {row.service: row.notes for row in rows}["cm"])

    def test_private_values_are_not_printed(self):
        network = self.items["cm"]["NetworkSettings"]["Networks"]["agent-infra_edge"]
        network["IPAMConfig"] = {"IPv4Address": "192.0.2.77"}
        self.engine.inside["/etc/prometheus/rules.yml"] = b"anything"
        self.items["prometheus"]["Mounts"][0]["Source"] = "/private/place/rules.yml"
        text = str(self.rows())
        self.assertIn("固定地址不同", text)
        self.assertNotIn("192.0.2.77", text)
        self.assertNotIn("/private/place", text)


if __name__ == "__main__":
    unittest.main()
