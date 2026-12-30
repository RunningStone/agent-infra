import re
import tempfile
import unittest
from pathlib import Path

from integration import render
from integration.render import MODULES, Refuse

ROOT = Path(__file__).resolve().parent.parent
RULES = render.variable("monitoring", "rules.yml")
SCRAPE = render.variable("monitoring", "prometheus.yml")
ALERTS = render.variable("monitoring", "alertmanager.yml")


def example_home(folder, site):
    """用仓库里的示例文件拼一个部署目录。"""
    home = Path(folder)
    source = ROOT / "config" / site
    text = (source / "local.env.example").read_text(encoding="utf-8")
    (home / "local.env").write_text(text, encoding="utf-8")
    (home / "local.env").chmod(0o600)
    extra = source / "local.compose.yaml.example"
    if extra.exists():
        (home / "local.compose.yaml").write_text(extra.read_text(encoding="utf-8"), encoding="utf-8")
    return home


class RenderTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)

    def text(self, files, key):
        return files[key][1].decode()

    def test_missing_value_is_an_error(self):
        for value in ({}, {"PORT": ""}):
            with self.assertRaisesRegex(Refuse, "PORT"):
                render.fill("listen @@PORT@@;", value, "x.conf")

    def test_value_is_inserted_literally(self):
        strange = r"a\1$&${HOME}@b|/"
        self.assertEqual(render.fill("[@@X@@]", {"X": strange}, "x"), f"[{strange}]")

    def test_unknown_or_malformed_setting_is_an_error(self):
        path = self.home / "local.env"
        for text, reason in (("OPS_PROT=1\n", "OPS_PROT"), ("ops port\n", "第 1 行"), ("A=1\nA=2\n", "重复")):
            path.write_text(text, encoding="utf-8")
            path.chmod(0o600)
            with self.assertRaisesRegex(Refuse, reason):
                render.load_settings(self.home)
        path.write_text("OPS_PORT=1\n", encoding="utf-8")
        path.chmod(0o644)
        with self.assertRaisesRegex(Refuse, "chmod 600"):
            render.load_settings(self.home)

    def test_both_sites_render_completely_and_repeatably(self):
        for site in ("single-host", "dual-host-example"):
            home = example_home(self.home, site)
            values = render.load_settings(home)
            files = render.render_files(values, MODULES)
            self.assertEqual(files, render.render_files(values, MODULES))
            for name, content in files.values():
                self.assertNotRegex(content.decode(), r"@@[A-Z]", f"{site} {name}")

    def test_redirects_stay_on_the_port_people_opened(self):
        """2026-12-29 试装：up 打印的看板网址被转到容器里的 8080 端口，浏览器打不开。"""
        text = (ROOT / "config/single-host/proxy/default.conf").read_text(encoding="utf-8")
        for target in re.findall(r"return 30\d (\S+);", text):
            self.assertTrue(target.startswith("/"), target)
        self.assertRegex(text.partition("server {")[0], r"(?m)^absolute_redirect off;$")

    def test_rules_follow_the_installed_modules(self):
        values = render.load_settings(self.home)
        alone = render.render_files(values, ["monitoring"])
        self.assertNotIn("ci_", self.text(alone, RULES))
        self.assertNotIn("job_name: pool", self.text(alone, SCRAPE))
        both = render.render_files(values, ["monitoring", "scheduler"])
        self.assertIn("ComputeQueueUnavailable", self.text(both, RULES))
        self.assertIn("job_name: pool", self.text(both, SCRAPE))
        self.assertTrue(self.text(both, RULES).startswith(self.text(alone, RULES)))

    def test_guest_space_rules(self):
        for site, reserve, urgent in (("single-host", 10, 5), ("dual-host-example", 48, 20)):
            values = render.load_settings(example_home(self.home, site))
            self.assertEqual(int(values["GUEST_FREE_MIN_BYTES"]), reserve * 1024**3)
            self.assertEqual(int(values["GUEST_FREE_URGENT_BYTES"]), urgent * 1024**3)
            if site == "single-host":
                values.update(GUEST_FREE_MIN_BYTES="9000000000", GUEST_FREE_URGENT_BYTES="3000000000")
            rules = self.text(render.render_files(values, MODULES), RULES)
            self.assertNotIn("ComputeGuestReserve", rules)
            for name, expr, duration in (
                    ("ComputeGuestSpaceLow", "ci_guest_free_bytes < " + values["GUEST_FREE_MIN_BYTES"], "30m"),
                    ("ComputeGuestDiskNearlyFull", "ci_guest_free_bytes < " + values["GUEST_FREE_URGENT_BYTES"], "30s"),
                    ("ComputeJobSpoolTooLarge", "ci_spool_bytes > 268435456", "60s"),
                    ("ComputeSchedulerLogsTooLarge", "ci_logs_bytes > 100663296", "60s")):
                with self.subTest(site=site, alert=name):
                    rule = rules.split("- alert: " + name + "\n")[1].split("- alert:")[0]
                    self.assertEqual([line.strip() for line in rule.splitlines()[:3]],
                                     ["expr: " + expr, "for: " + duration, "labels: {severity: critical}"])

    def test_our_site_never_gets_generic_fragments(self):
        values = render.load_settings(example_home(self.home, "dual-host-example"))
        alone = render.render_files(values, ["monitoring"])
        every = render.render_files(values, MODULES)
        self.assertEqual(alone[RULES], every[RULES])
        self.assertEqual(alone[SCRAPE], every[SCRAPE])

    def test_receiver_appears_only_after_it_is_set(self):
        values = render.load_settings(self.home)
        self.assertNotIn("webhook", self.text(render.render_files(values, ["monitoring"]), ALERTS))
        values["AKMATORI_ALERT_SOURCE"] = "example-source"
        self.assertIn("webhook/alert/example-source", self.text(render.render_files(values, ["monitoring"]), ALERTS))

    def test_our_submit_updates_start_counts_at_once(self):
        key = render.variable("scheduler", "submit.conf")
        values = render.load_settings(example_home(self.home, "dual-host-example"))
        ours = self.text(render.render_files(values, ["scheduler"]), key).splitlines()
        self.assertIn("SHADOW_LAZY_QUEUE_UPDATE = False", ours)
        self.assertIn("SYSTEM_PERIODIC_HOLD = (JobStatus == 2) && (time() - JobCurrentStartDate > 120)", ours)
        values = render.load_settings(example_home(self.home, "single-host"))
        self.assertNotIn("SHADOW_LAZY_QUEUE_UPDATE", self.text(render.render_files(values, ["scheduler"]), key))

    def test_host_files_belong_to_the_site_and_the_module(self):
        ours = render.load_settings(example_home(self.home, "dual-host-example"))
        found = render.host_files(self.home, ours, ["scheduler"])
        self.assertEqual({Path(path).name: content for path, content in found.items()},
                         {"gate_exchange.py": (ROOT / "integration" / "gate_exchange.py").read_bytes()})
        (notice,) = render.host_files(self.home, ours, ["monitoring"])
        self.assertTrue(notice.endswith("/steward_notice.py"))
        self.assertEqual(render.host_files(self.home, ours, ["operations"]), {})
        generic = render.load_settings(example_home(self.home, "single-host"))
        self.assertEqual(render.host_files(self.home, generic, MODULES), {})


class LockTest(unittest.TestCase):
    def test_both_platforms_lock_the_same_images_by_digest(self):
        locks = {name: render.read_env(ROOT / "deploy" / f"images.{name}.env") for name in ("arm64", "amd64")}
        self.assertEqual(list(locks["arm64"]), list(locks["amd64"]))
        self.assertEqual((locks["arm64"]["VERIFIED"], locks["amd64"]["VERIFIED"]), ("yes", "no"))
        for name, lock in locks.items():
            for key, value in lock.items():
                if key.endswith("_IMAGE"):
                    self.assertRegex(value, r"^[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}$", f"{name} {key}")
        same = [key for key in locks["arm64"] if key.endswith("_IMAGE") and locks["arm64"][key] == locks["amd64"][key]]
        self.assertEqual(same, [], "两个平台不该是同一个摘要")

    def test_every_setting_is_used(self):
        used = "".join(path.read_text(encoding="utf-8")
                       for path in [*(ROOT / "deploy").rglob("*"), *(ROOT / "integration").rglob("*"),
                                    *(ROOT / "config" / "single-host").rglob("*"),
                                    *(ROOT / "config" / "dual-host-example").rglob("*")]
                       if path.is_file() and path.suffix in (".yaml", ".yml", ".py", ".conf", ".json"))
        for file in ("deploy/images.arm64.env", "deploy/tools.env", "config/single-host/site.env"):
            for key in render.read_env(ROOT / file):
                self.assertTrue(re.search(rf"\b{key}\b", used), f"{file} 的 {key} 没有用到")


if __name__ == "__main__":
    unittest.main()
