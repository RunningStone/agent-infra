"""用真正的 docker compose 检查模块文件。只调用 config，不需要 Docker 在运行。"""
import copy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from integration import render
from integration.engine import Engine
from integration.render import MODULES, build, load_settings
from tests.test_render import example_home


def has_compose():
    return bool(shutil.which("docker")) and subprocess.run(
        ["docker", "compose", "version"], capture_output=True).returncode == 0


@unittest.skipUnless(has_compose(), "这台机器没有 docker compose")
class ComposeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.models = {}
        for site in ("single-host", "dual-host-example"):
            home = Path(folder.name) / site
            home.mkdir()
            cls.models[site] = cls.model(example_home(home, site), MODULES)
        empty = Path(folder.name) / "empty"
        cls.alone = {module: cls.model(empty, [module]) for module in MODULES}
        cls.empty = empty

    @staticmethod
    def model(home, modules, **extra):
        values = dict(load_settings(home), **extra)
        # 地址故意写成不存在的，确认 config 不需要连 Docker
        return build(home, Engine("unix:///nonexistent.sock", values["PROJECT"]), values, modules, {})

    def resident(self, model):
        return {name: row for name, row in model.compose["services"].items() if not render.is_oneshot(name)}

    def test_one_module_has_only_its_own_services(self):
        self.assertEqual(self.alone["monitoring"].services,
                         ["alertmanager", "grafana", "prometheus", "prometheus-query"])
        self.assertEqual(self.alone["scheduler"].services, ["cm", "execute", "submit"])
        self.assertEqual(self.alone["proxy"].services, ["proxy"])
        self.assertEqual(len(self.alone["operations"].services), 5)

    def test_our_site_has_the_twelve_services(self):
        self.assertEqual(len(self.models["dual-host-example"].services), 12)
        self.assertNotIn("execute", self.models["dual-host-example"].services)

    def test_our_site_never_creates_networks_or_volumes(self):
        compose = self.models["dual-host-example"].compose
        self.assertTrue(compose["volumes"])
        for name, row in compose["volumes"].items():
            self.assertTrue(row.get("external"), f"volumes {name}")
        self.assertTrue(compose["networks"])
        for name, row in compose["networks"].items():
            if name == "entry":
                self.assertFalse(row.get("external"))
                self.assertFalse(row.get("internal"))
            else:
                self.assertTrue(row.get("external"), f"networks {name}")

    def test_every_service_is_limited_and_pinned(self):
        for site, model in self.models.items():
            for name, row in self.resident(model).items():
                with self.subTest(site=site, service=name):
                    self.assertIn("@sha256:", row["image"])
                    self.assertGreater(float(row["cpus"]), 0)
                    self.assertGreater(int(row["mem_limit"]), 0)
                    self.assertEqual(row["restart"], "unless-stopped")
                    self.assertFalse(row.get("privileged"))
                    self.assertNotIn("docker.sock", str(row.get("volumes")))

    def test_database_is_ready_only_after_a_real_login(self):
        def probe(site):
            return self.models[site].compose["services"]["postgres"]["healthcheck"]
        for part in ("/dbkey/password", "psql -h postgres", "-d akmatori", "select 1"):
            self.assertIn(part, probe("single-host")["test"][1])
        # 我们自己的现场要和线上在跑的一字不差，否则接管监控时会对不上
        self.assertEqual(probe("dual-host-example"), dict(probe("single-host"), test=["CMD-SHELL", "pg_isready -U akmatori -d akmatori"]))

    def test_only_the_local_page_is_published(self):
        for site, model in self.models.items():
            with self.subTest(site=site):
                published = {name: row["ports"] for name, row in model.compose["services"].items()
                             if row.get("ports")}
                self.assertEqual(list(published), ["proxy"])
                self.assertEqual({port["host_ip"] for port in published["proxy"]}, {"127.0.0.1"})
                networks = model.compose["networks"]
                self.assertEqual(
                    [name for name, row in networks.items() if not row.get("external") and not row.get("internal")],
                    ["entry"],
                )
                entry_users = [name for name, row in model.compose["services"].items()
                               if "entry" in (row.get("networks") or {})]
                self.assertEqual(entry_users, ["proxy"])
        ours = self.models["dual-host-example"].compose["services"]["proxy"]
        self.assertEqual(set(ours["networks"]), {"edge", "telemetry", "web", "entry"})
        self.assertEqual(
            {(port["host_ip"], str(port["published"]), port["target"], port.get("protocol", "tcp"), port.get("mode"))
             for port in ours["ports"]},
            {("127.0.0.1", "18760", 8080, "tcp", "host"), ("127.0.0.1", "18761", 8081, "tcp", "host")},
        )

    def test_our_proxy_keeps_auth_and_host_guard(self):
        text = (Path(__file__).resolve().parent.parent / "config/dual-host-example/proxy/default.conf").read_text(encoding="utf-8")
        blocks = text.split("\nserver {")[1:]
        self.assertEqual(len(blocks), 3)
        for port, block in (("18760", blocks[0]), ("18761", blocks[1])):
            self.assertIn('auth_basic "Local compute";', block)
            self.assertIn("auth_basic_user_file /auth/users;", block)
            self.assertIn(f'if ($http_host != "127.0.0.1:{port}") {{ return 403; }}', block)
        self.assertIn("if ($bad_akmatori_origin) { return 403; }", blocks[1])
        self.assertIn("proxy_set_header Authorization $akmatori_bearer;", blocks[1])
        self.assertIn("location = /auth/setup { return 403; }", blocks[1])
        self.assertIn("location ^~ /auth/setup/ { return 403; }", blocks[1])
        self.assertIn("location ^~ /auth/ {\n        auth_basic off;\n        limit_except GET HEAD POST { deny all; }", blocks[1])
        self.assertIn("location ^~ /api/ {\n        auth_basic off;\n        limit_except GET HEAD { deny all; }", blocks[1])
        self.assertIn("location ~ ^/(api|auth|webhook|ws|mcp|setup)(/|$) { return 403; }", blocks[1])

    def test_akmatori_api_supports_optional_secret_username(self):
        for site, model in self.models.items():
            with self.subTest(site=site):
                cmd = " ".join(model.compose["services"]["akmatori-api"]["command"])
                self.assertIn("if [ -s /secret/username ]; then export ADMIN_USERNAME=", cmd)
                self.assertIn("/secret/password", cmd)

    def test_model_access_opens_one_network_for_one_service(self):
        model = self.model(self.empty, MODULES, MODEL_EGRESS="yes")
        using = [name for name, row in model.compose["services"].items() if "model-egress" in (row.get("networks") or {})]
        self.assertEqual(using, ["akmatori-agent"])

    def test_alert_path_is_written_down(self):
        """手工接过、又没写进文件的网络，必须在定义里。"""
        for model in self.models.values():
            services = model.compose["services"]
            self.assertIn("alert-intake", services["alertmanager"]["networks"])
            self.assertEqual(services["akmatori-api"]["networks"]["alert-intake"]["aliases"],
                             ["akmatori-private-alert-ingress"])
            self.assertIn("prom-query", services["mcp-gateway"]["networks"])

    def test_nothing_depends_on_another_module(self):
        services = self.models["single-host"].compose["services"]
        for name, row in services.items():
            for need in row.get("depends_on") or {}:
                self.assertEqual(render.module_of(services[need]), render.module_of(row), f"{name} 依赖 {need}")

    def test_fingerprint_survives_saving(self):
        """存下来的 compose.json 再读一遍，指纹不变。"""
        for model in self.models.values():
            engine = Engine("unix:///nonexistent.sock", model.values["PROJECT"])
            again = engine.compose_hashes(copy.deepcopy(model.compose))
            self.assertEqual({name: again[name] for name in model.hashes}, model.hashes)


if __name__ == "__main__":
    unittest.main()
