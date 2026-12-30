"""问正在运行的程序用的是哪份配置。程序的回答照 2026-12-29 线上只读看到的样子写。"""
import hashlib
import json
import unittest
import urllib.parse
from pathlib import Path

from integration.effective import BEHIND, loaded, unlike
from integration.engine import Engine
from integration.render import Refuse, fill, read_env
from tests.test_compose import has_compose

CONFIG = Path(__file__).resolve().parent.parent / "config" / "single-host"
CONTAINER = {"Id": "x"}
EXTRA = """
runtime: {gogc: 75, log_level: info}
"""


class Program(Engine):
    """一个会回答的程序。answers 是 {网址或命令里的一段: 回答}。"""

    def __init__(self, answers):
        super().__init__("unix:///nonexistent.sock", "x")
        self.answers = answers

    def exec(self, container, *command, timeout=30):
        found = []
        for word in command:
            if "format_query?" in word:     # 两边都交给它整理成同一种写法
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(word).query)["query"][0]
                found.append(self.answers.get("format_query", json.dumps({"status": "success", "data": " ".join(query.split())})))
            else:
                found += [text for part, text in self.answers.items() if word.endswith(part)]
        if not found:
            raise Refuse("没有回答")
        return "".join(found)

    def unread(self, case, service, files):
        """没问全就要拒绝，不能说成一致或者不同。"""
        with case.assertRaisesRegex(Refuse, service):
            loaded(self, service, CONTAINER, files)


def monitoring(name):
    return (CONFIG / "monitoring" / name).read_bytes()


@unittest.skipUnless(has_compose(), "这台机器没有 docker compose，读不了 YAML")
class PrometheusTest(unittest.TestCase):
    files = {"/etc/prometheus/prometheus.yml": monitoring("prometheus.yml"),
             "/etc/prometheus/rules.yml": monitoring("rules.yml") + fill(
                 monitoring("rules.scheduler.yml").decode(), read_env(CONFIG / "site.env"), "rules.scheduler.yml").encode()}

    def program(self, config=None, change=lambda groups: None, **answers):
        text = self.files["/etc/prometheus/rules.yml"].decode()
        engine = Program({})
        (document,) = engine.read_yaml(text)
        groups = [{"name": group["name"], "rules": [
            {"name": rule["alert"], "query": "  ".join(rule["expr"].split()), "duration": 90.0 if rule.get("for") == "90s" else
             {"m": 60.0, "s": 1.0}[rule["for"][-1]] * int(rule["for"][:-1]),
             "labels": rule.get("labels") or {}, "annotations": rule.get("annotations") or {}}
            for rule in group["rules"]]} for group in document["groups"]]
        change(groups)
        config = config or self.files["/etc/prometheus/prometheus.yml"].decode() + EXTRA
        engine.answers = {"status/config": json.dumps({"status": "success", "data": {"yaml": config}}),
                          "/rules": json.dumps({"status": "success", "data": {"groups": groups}}), **answers}
        return engine

    def ask(self, *args):
        return loaded(self.program(*args), "prometheus", CONTAINER, self.files)

    def test_same(self):
        self.assertEqual(self.ask(), "")

    def test_other_ways_to_write_the_same_value(self):
        text = self.files["/etc/prometheus/prometheus.yml"].decode() + EXTRA
        self.assertEqual(self.ask(text.replace("192MB", "192MiB").replace("scrape_interval: 30s", "scrape_interval: 0m30s")), "")

    def test_different_config(self):
        text = self.files["/etc/prometheus/prometheus.yml"].decode() + EXTRA
        for old, new in (("scrape_interval: 30s", "scrape_interval: 60s"), ("alertmanager:9093", "elsewhere:9093"),
                         ("gogc: 75", "gogc: 50"), ("runtime:", "remote_write: [{url: x}]\nruntime:"),
                         ("  - job_name: grafana", "  - job_name: another\n  - job_name: grafana")):
            self.assertIn("正在用的配置和文件不同", self.ask(text.replace(old, new)), new)

    def test_different_rules(self):
        def gone(groups):
            groups[0]["rules"].pop()

        def more(groups):
            groups[0]["rules"].append(dict(groups[0]["rules"][0], name="Another"))

        for change in (gone, more, lambda groups: groups[0]["rules"][0].update(query="up == 1"),
                       lambda groups: groups[0]["rules"][0].update(duration=1.0), lambda groups: groups.pop(),
                       lambda groups: groups[0]["rules"][0].update(labels={"severity": "none"})):
            self.assertIn("正在用的规则和文件不同", self.ask(None, change))

    def test_incomplete_answers_are_not_agreement(self):
        """规则表达式其实不同，而整理表达式的接口没有回答、少答、或者说自己失败了。"""
        def other(groups):
            groups[0]["rules"][0].update(query="up == 1")

        failed = '{"status": "error", "data": "x"}'
        for answers in ({"format_query": ""}, {"format_query": failed}, {"format_query": '{"status": "success"}'},
                        {"format_query": '{"status": "success", "data": null}'}, {"format_query": '{"status": "success", "data": ""}'},
                        {"status/config": ""}, {"/rules": failed}, {"/rules": '{"status": "success", "data": {}}'}):
            self.program(None, other, **answers).unread(self, "prometheus", self.files)
        self.program(None, lambda groups: groups[0]["rules"][0].pop("duration")).unread(self, "prometheus", self.files)

    def test_a_field_we_do_not_check_is_not_agreement(self):
        files = dict(self.files)
        files["/etc/prometheus/rules.yml"] = files["/etc/prometheus/rules.yml"].replace(b"      - alert:", b"      - keep_firing_for: 5m\n        alert:", 1)
        self.assertNotEqual(files, self.files)
        self.program().unread(self, "prometheus", files)


class OtherProgramsTest(unittest.TestCase):
    def test_alertmanager_reports_a_digest(self):
        content = monitoring("alertmanager.yml")
        value = float(int.from_bytes(hashlib.md5(content).digest()[:6], "little"))
        files = {"/etc/alertmanager/alertmanager.yml": content}
        self.assertEqual(loaded(Program({"/metrics": f"alertmanager_config_hash {value!r}\n"}), "alertmanager", CONTAINER, files), "")
        self.assertTrue(loaded(Program({"/metrics": "alertmanager_config_hash 1\n"}), "alertmanager", CONTAINER, files))
        Program({"/metrics": "go_goroutines 1\n"}).unread(self, "alertmanager", files)

    @unittest.skipUnless(has_compose(), "这台机器没有 docker compose，读不了 YAML")
    def test_grafana(self):
        dashboard = json.loads(monitoring("overview.json"))
        files = {"/etc/grafana/provisioning/datasources/compute.yaml": monitoring("datasource.yml"),
                 "/etc/grafana/provisioning/dashboards/compute.yaml": monitoring("provider.yml"),
                 "/opt/compute/overview.json": monitoring("overview.json")}
        (sources,) = Program({}).read_yaml(monitoring("datasource.yml").decode())

        def program(change=lambda live, settings: None, up='{"status": "success", "data": {"result": [1]}}'):
            live = {"dashboard": dict(dashboard, id=7, version=3), "meta": {"provisioned": True, "folderTitle": "Compute Infrastructure"}}
            settings = {"datasources": {row["name"]: {key: row.get(key) for key in ("type", "uid", "jsonData")}
                                        for row in sources["datasources"]}}
            change(live, settings)
            return Program({"frontend/settings": json.dumps(settings), "uid/" + dashboard["uid"]: json.dumps(live),
                            "query?query=up": up})

        self.assertEqual(loaded(program(), "grafana", CONTAINER, files), "")
        for change in (lambda live, settings: live["dashboard"].update(title="改过"),
                       lambda live, settings: live["meta"].update(provisioned=False),
                       lambda live, settings: settings["datasources"].popitem()):
            self.assertTrue(loaded(program(change), "grafana", CONTAINER, files))
        for up in ("{}", "", '{"status": "success", "data": {"result": []}}', '{"status": "error", "data": {"result": [1]}}'):
            program(up=up).unread(self, "grafana", files)

    def test_query_proxy_is_checked_by_what_it_does(self):
        text = monitoring("prometheus-query.conf")
        reply = "  HTTP/1.1 %s x\n"
        files = {"/etc/nginx/prometheus-query.conf": text}
        good = {"query?query=up": reply % 200, "status/config": reply % 404, ":9091/": reply % 404}
        self.assertEqual(loaded(Program(good), "prometheus-query", CONTAINER, files), "")
        self.assertTrue(loaded(Program(dict(good, **{"status/config": reply % 200})), "prometheus-query", CONTAINER, files))
        Program(dict(good, **{"status/config": "wget: can't connect"})).unread(self, "prometheus-query", files)
        # 2026-12-29 试装：Prometheus 的容器没了，up 本该把它装回来，却因为这里读到 502，说成线上被改过，拒绝了
        for code in (502, 503, 504):
            Program(dict(good, **{"query?query=up": reply % code})).unread(self, "prometheus-query", files)
            for path in ("status/config", ":9091/"):       # 该拒绝的却放行了，不能被前面那个 502 盖过去
                open_too = dict(good, **{"query?query=up": reply % code, path: reply % 200})
                self.assertTrue(loaded(Program(open_too), "prometheus-query", CONTAINER, files))
        with self.assertRaisesRegex(Refuse, BEHIND):
            loaded(Program(dict(good, **{"query?query=up": reply % 502})), "prometheus-query", CONTAINER, files)
        for path in ("status/config", ":9091/"):
            self.assertTrue(loaded(Program(dict(good, **{path: reply % 502})), "prometheus-query", CONTAINER, files))
        for path in ("status/config", ":9091/"):       # 该直接拒绝的却跳到别处，跳过去才是 404
            for first in (200, 502):
                moved = dict(good, **{"query?query=up": reply % first, path: reply % 302 + reply % 404})
                self.assertTrue(loaded(Program(moved), "prometheus-query", CONTAINER, files))
        # 前面没问到的，不能盖过后面放行了的；都没有不符，才算没核到，也不算“只是后面没应答”
        for first in ("wget: can't connect", None):
            answers = {"status/config": reply % 200, ":9091/": reply % 404}
            self.assertTrue(loaded(Program(dict(answers, **({"query?query=up": first} if first else {}))), "prometheus-query", CONTAINER, files))
        half = {"query?query=up": reply % 502, "status/config": "wget: can't connect"}
        self.assertTrue(loaded(Program(dict(half, **{":9091/": reply % 200})), "prometheus-query", CONTAINER, files))
        with self.assertRaises(Refuse) as caught:
            loaded(Program(dict(half, **{":9091/": reply % 404})), "prometheus-query", CONTAINER, files)
        self.assertNotIn(BEHIND, str(caught.exception))
        # 写了放行名单的现场：它自己不在名单里，应该被拒绝
        files = {"/etc/nginx/prometheus-query.conf": text.replace(b"proxy_set_header", b"allow 192.0.2.1;\n deny all;\n proxy_set_header")}
        self.assertTrue(loaded(Program(good), "prometheus-query", CONTAINER, files))
        self.assertEqual(loaded(Program(dict(good, **{"query?query=up": reply % 403})), "prometheus-query", CONTAINER, files), "")

    def test_condor_compares_the_daemon_with_the_files(self):
        class Condor(Program):
            def exec(self, container, *command, timeout=30):
                self.asked = command
                return self.answers["-schedd" in command]

        files = {"/root/config/99-compute.conf": b"# x\nMAX_JOBS_SUBMITTED = 200\nCONDOR_ADMIN =\n"}
        engine = Condor({True: "200\n", False: "200\n"})
        self.assertEqual(loaded(engine, "submit-production", CONTAINER, files), "")
        self.assertEqual(engine.asked, ("condor_config_val", "-schedd", "MAX_JOBS_SUBMITTED"))
        self.assertTrue(loaded(Condor({True: "100\n", False: "200\n"}), "submit", CONTAINER, files))
        Condor({True: "", False: ""}).unread(self, "submit", files)

    def test_not_answering_is_unknown_not_equal(self):
        for service, name in (("prometheus", "prometheus.yml"), ("alertmanager", "alertmanager.yml"), ("submit", "99-compute.conf"),
                              ("prometheus-query", "prometheus-query.conf"), ("proxy", "default.conf")):
            files = {"/etc/" + name: b"A = 1\nlisten 9091;"}
            if service == "proxy":
                self.assertIsNone(loaded(Program({}), service, CONTAINER, files), "没有办法问")
            else:
                Program({}).unread(self, service, files)
        for answer in ("", "not json", "{}", '{"data": 1}'):
            Program({"status/config": answer}).unread(self, "prometheus", {"/prometheus.yml": b"a: 1"})

    def test_unlike_names_the_place(self):
        self.assertIsNone(unlike({"a": [1, {"b": "90s"}]}, {"a": [1, {"b": "1m30s"}]}, defaults={}))
        self.assertEqual(unlike({"a": {"b": 1}}, {"a": {"b": 2}}), "a.b")
        self.assertEqual(unlike({"a": 1}, {"a": 1, "c": 2}, defaults={}), "c")
        self.assertIsNone(unlike({"a": 1}, {"a": 1, "c": 2}))


if __name__ == "__main__":
    unittest.main()
