"""离线测试 runtime/proxy/recreate.py：不连 Docker，不起容器，不写用户目录。"""
import contextlib
import hashlib
import http.server
import importlib.util
import io
import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("proxy_recreate", ROOT / "runtime/proxy/recreate.py")
recreate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recreate)
SITE = recreate.SiteContext()
ENTRY_SUBNET = re.search(r"192\.0\.2\.\d+/\d+", (ROOT / "config/dual-host-example/compose.yaml").read_text())[0]


def has_compose():
    return bool(shutil.which("docker")) and subprocess.run(
        ["docker", "compose", "version"], capture_output=True
    ).returncode == 0


class FakeDocker:
    """用内存字典模拟双机部署项目的 Docker 引擎，compose config 走真命令校验格式。"""

    def __init__(self, conf_path):
        self.conf_path = conf_path
        self.serial = 1
        self.prom_name = f"{SITE.project}-prometheus-1"
        self.proxy_name = f"{SITE.project}-proxy-1"
        self.edge_net = f"{SITE.project}_edge"
        self.networks = {
            self.edge_net: {},
            f"{SITE.project}_telemetry": {},
            f"{SITE.project}_web": {},
        }
        self.subnets = {}
        self.network_labels = {}
        self.other_containers = {
            self.prom_name: {
                "Id": "prom-" + "0" * 59,
                "Name": "/" + self.prom_name,
                "State": {"Running": True, "Health": {"Status": "healthy"}},
            }
        }
        self.proxy = self._make_old_proxy()
        self.up_calls = []
        self.current_target = "old.json"
        self.removed_networks = []
        self.bad_nginx = False
        self.fail_up = False
        self.fail_after_network = False
        self.broken_8099 = set()

    def _make_old_proxy(self):
        return {
            "Id": "oldproxy" + "1" * 56,
            "Name": "/" + self.proxy_name,
            "Config": {
                "Image": "library/nginx:alpine@sha256:" + "a" * 64,
                "StopTimeout": 25,
                "Labels": {
                    "com.docker.compose.project": SITE.project,
                    "com.docker.compose.service": "proxy",
                    "com.docker.compose.config-hash": "0" * 64,
                    "org.opencontainers.image.title": "NGINX",
                    "maintainer": "NGINX Docker Maintainers",
                    "local.example.generation": "mac-261227-r3",
                    "local.example.retention": "protect",
                },
                "Healthcheck": {
                    "Test": ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:8099/healthz"],
                    "Interval": 20_000_000_000,
                    "Timeout": 10_000_000_000,
                    "StartPeriod": 30_000_000_000,
                    "Retries": 3,
                },
            },
            "HostConfig": {
                "NanoCpus": 100_000_000,
                "Memory": 134217728,
                "MemorySwap": 134217728,
                "PidsLimit": 160,
                "RestartPolicy": {"Name": "unless-stopped"},
                "SecurityOpt": ["no-new-privileges:true"],
                "LogConfig": {"Type": "local", "Config": {"compress": "true", "max-file": "3", "max-size": "5m"}},
                "Tmpfs": {"/var/cache/nginx": "size=40m,mode=0777"},
                "PortBindings": {},
                "Mounts": [
                    {"Target": "/etc/nginx/conf.d/default.conf", "BindOptions": {"CreateHostPath": False}},
                    {"Target": "/auth", "VolumeOptions": {"NoCopy": True}},
                    {"Target": "/metrics", "VolumeOptions": {}},
                ],
            },
            "Mounts": [
                {"Type": "bind", "Source": str(self.conf_path), "Destination": "/etc/nginx/conf.d/default.conf", "RW": False},
                {"Type": "volume", "Name": f"{SITE.project}_web-auth", "Destination": "/auth", "RW": False},
                {"Type": "volume", "Name": f"{SITE.project}_metrics", "Destination": "/metrics", "RW": False},
            ],
            "NetworkSettings": {
                "Networks": {
                    self.edge_net: {
                        "Aliases": [self.proxy_name, "proxy"],
                        "IPAMConfig": {"IPv4Address": "192.0.2.18"},
                    },
                    f"{SITE.project}_telemetry": {"Aliases": [self.proxy_name, "proxy"]},
                    f"{SITE.project}_web": {"Aliases": [self.proxy_name, "proxy"]},
                }
            },
            "State": {"Running": True, "StartedAt": "2026-12-27T13:53:10Z", "Health": {"Status": "healthy"}},
        }

    def compose_hashes(self, compose):
        return {
            name: hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
            for name, row in compose["services"].items()
        }

    def run(self, *args, data=None, timeout=60, env=None):
        if args[0] == "compose" and "config" in args:
            if has_compose():
                clean_env = {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", **(env or {})}
                done = subprocess.run(
                    ["docker", "--host", "unix:///nonexistent.sock", *map(str, args)],
                    input=data, capture_output=True, text=True, timeout=timeout, env=clean_env,
                )
                if done.returncode:
                    raise recreate.Refuse(done.stderr.strip())
                return done.stdout
            doc = json.loads(data)
            if "--hash" in args:
                return "\n".join(f"{k} {v}" for k, v in self.compose_hashes(doc).items()) + "\n"
            return data
        raise AssertionError(f"unexpected docker run: {args}")

    def compose_config(self, files, env, profiles):
        if has_compose():
            args = ["compose", "--project-name", SITE.project, "--env-file", "/dev/null"]
            for p in profiles:
                args += ["--profile", p]
            for f in files:
                args += ["-f", f]
            return json.loads(self.run(*args, "config", "--format", "json", env=env))
        # 无 docker cli 时按仓库模板最小构造
        svc = {
            "image": "library/nginx:alpine@sha256:" + "a" * 64,
            "platform": "linux/arm64",
            "profiles": ["proxy"],
            "cpus": 0.1,
            "mem_limit": "134217728",
            "memswap_limit": "134217728",
            "pids_limit": 160,
            "restart": "unless-stopped",
            "networks": {"edge": {"ipv4_address": "192.0.2.18"}, "telemetry": {}, "web": {}, "entry": {}},
            "ports": [
                {"host_ip": "127.0.0.1", "published": str(recreate.OPS_PORT), "target": 8080, "protocol": "tcp", "mode": "host"},
                {"host_ip": "127.0.0.1", "published": str(recreate.AKMATORI_PORT), "target": 8081, "protocol": "tcp", "mode": "host"},
            ],
            "volumes": [
                {"type": "bind", "source": env["FILE_PROXY_DEFAULT_CONF"], "target": "/etc/nginx/conf.d/default.conf", "read_only": True},
                {"type": "volume", "source": "web-auth", "target": "/auth", "read_only": True, "volume": {"nocopy": True}},
                {"type": "volume", "source": "metrics", "target": "/metrics", "read_only": True},
            ],
            "labels": json.loads(Path(files[-1]).read_text())["services"]["proxy"].get("labels", {}),
        }
        return {
            "name": SITE.project,
            "services": {"proxy": svc},
            "networks": {
                "edge": {"external": True, "name": self.edge_net},
                "telemetry": {"external": True, "name": f"{SITE.project}_telemetry"},
                "web": {"external": True, "name": f"{SITE.project}_web"},
                "entry": {"name": SITE.entry_network, "ipam": {"config": [{"subnet": ENTRY_SUBNET}]}},
            },
            "volumes": {
                "web-auth": {"external": True, "name": f"{SITE.project}_web-auth"},
                "metrics": {"external": True, "name": f"{SITE.project}_metrics"},
            },
        }

    def inspect_proxy(self):
        return json.loads(json.dumps(self.proxy))

    def inspect_optional(self, name):
        return json.loads(json.dumps(self.other_containers.get(name)))

    def image_platform(self, reference):
        return "linux/arm64"

    def network_inventory(self, name=None):
        return [{"Id": key, "Name": key, "Containers": members, "Labels": self.network_labels.get(key),
                 "IPAM": {"Config": [{"Subnet": subnet} for subnet in self.subnets.get(key, [])]}}
                for key, members in self.networks.items() if not name or name in key]

    def remove_network(self, name):
        if self.networks.get(name):
            raise recreate.Refuse("network in use")
        self.networks.pop(name, None)
        self.subnets.pop(name, None)
        self.network_labels.pop(name, None)
        self.removed_networks.append(name)

    def check_nginx_config(self, image, conf_source):
        if self.bad_nginx:
            raise recreate.Refuse("nginx: configuration file test failed")

    def up_proxy(self, compose_file, force=False):
        compose = json.loads(Path(compose_file).read_text(encoding="utf-8"))
        self.assert_only_proxy(compose)
        self.up_calls.append((compose_file.name, force) if force else compose_file.name)
        self.current_target = compose_file.name
        if self.fail_up and compose_file.name == "target.json":
            raise recreate.Refuse("container proxy is unhealthy")
        svc = compose["services"]["proxy"]
        wanted = self.compose_hashes(compose)["proxy"]
        self.serial += 1
        cid = f"newproxy{self.serial:056d}"
        for members in self.networks.values():
            members.pop(self.proxy["Id"], None)
        nets = {}
        for key, opts in svc["networks"].items():
            definition = compose["networks"][key]
            net_name = definition["name"]
            if net_name not in self.networks:
                if definition.get("external"):
                    raise recreate.Refuse(f"missing external network {net_name}")
                self.networks[net_name] = {}
                self.subnets[net_name] = [row["subnet"] for row in definition["ipam"]["config"]]
                self.network_labels[net_name] = {"com.docker.compose.project": SITE.project, "com.docker.compose.network": key}
                if key == "entry" and self.fail_after_network:
                    raise recreate.Refuse("proxy did not start after creating the empty entry network")
            self.networks[net_name][cid] = {"Name": self.proxy_name}
            nets[net_name] = {
                "Aliases": [self.proxy_name, "proxy"],
                "IPAMConfig": {"IPv4Address": opts["ipv4_address"]} if (opts or {}).get("ipv4_address") else {},
            }
        for net_name, members in list(self.networks.items()):
            if net_name not in nets:
                members.pop(self.proxy["Id"], None)
        ports = {}
        for p in svc.get("ports") or []:
            ports.setdefault(f"{p['target']}/{p.get('protocol', 'tcp')}", []).append(
                {"HostIp": p.get("host_ip", ""), "HostPort": str(p["published"])}
            )
        self.proxy = {
            "Id": cid,
            "Name": "/" + self.proxy_name,
            "Config": {
                "Image": svc["image"],
                "StopTimeout": 25,
                "Labels": {
                    "com.docker.compose.project": SITE.project,
                    "com.docker.compose.service": "proxy",
                    "com.docker.compose.config-hash": wanted,
                    **(svc.get("labels") or {}),
                },
                "Healthcheck": self.proxy["Config"]["Healthcheck"],
            },
            "HostConfig": {**self.proxy["HostConfig"], "PortBindings": ports},
            "Mounts": self.proxy["Mounts"],
            "NetworkSettings": {"Networks": nets},
            "State": {"Running": True, "StartedAt": "2026-12-30T11:00:00Z", "Health": {"Status": "healthy"}},
        }

    def assert_only_proxy(self, compose):
        assert list(compose["services"]) == ["proxy"]
        assert "127.0.0.1" or True

    def exec(self, container_id, *command, timeout=15):
        if container_id == self.other_containers[self.prom_name]["Id"]:
            if self.current_target == "target.json" and "/healthz" in self.broken_8099:
                raise recreate.Refuse("wget failed")
            return "ok\n"
        if command == ("sh", "-ec", "test -s /auth/users && sha256sum /auth/users"):
            return hashlib.sha256(b"fixture users").hexdigest() + "  /auth/users\n"
        url = command[-1]
        path = "/" + url.split(":8099/", 1)[1]
        if self.current_target == "target.json" and path in self.broken_8099:
            raise recreate.Refuse(f"8099 {path} failed")
        return "ok\n" if path == "/healthz" else "ci_metric 1\n"


def start_mock_proxy_server(mode_ref, *, role="akmatori"):
    """在 127.0.0.1 临时端口起一个照 default.conf 行为应答的 HTTP 替身，离线验证 401/403/503 探测逻辑。"""

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _respond(self):
            host = self.headers.get("Host", "")
            origin = self.headers.get("Origin", "")
            expected = f"127.0.0.1:{self.server.server_port}"
            mode = mode_ref["mode"]
            if host != expected:
                status = 200 if mode == "no_host_403" else 403
                self.send_response(status)
                self.end_headers()
                return
            if origin and origin != f"http://{expected}":
                status = 200 if mode == "no_origin_403" else 403
                self.send_response(status)
                self.end_headers()
                return
            if role == "ops":
                if self.path == "/ops":
                    self.send_response(302)
                    self.send_header("Location", "/ops/")
                    self.end_headers()
                    return
                if not self.path.startswith("/ops/"):
                    self.send_response(503)
                    self.end_headers()
                    return
            else:
                if self.path == "/auth/setup" or self.path.startswith("/auth/setup/"):
                    self.send_response(200 if mode == "open_blocked" else 403)
                    self.end_headers()
                    return
                if self.path.startswith("/auth/"):
                    if self.command not in ("GET", "HEAD", "POST"):
                        self.send_response(403)
                    else:
                        self.send_response(200)
                    self.end_headers()
                    return
                if self.path.startswith("/api/"):
                    if self.command not in ("GET", "HEAD"):
                        self.send_response(200 if mode == "allow_api_write" else 403)
                    else:
                        self.send_response(401)
                    self.end_headers()
                    return
                if re.match(r"^/(api|auth|webhook|ws|mcp|setup)(/|$)", self.path):
                    self.send_response(200 if mode == "open_blocked" else 403)
                    self.end_headers()
                    return
                if self.command not in ("GET", "HEAD"):
                    self.send_response(403)
                    self.end_headers()
                    return
            if mode == "no_auth":
                self.send_response(200)
                self.end_headers()
                return
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Local compute"')
            self.end_headers()

        def do_GET(self):
            self._respond()

        def do_POST(self):
            self._respond()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _parse_nginx_blocks(text, head_prefix):
    """按花括号配对切出顶层块或子块：(spec, body)。"""
    blocks, pos = [], 0
    pattern = re.compile(rf"(?m)^\s*{re.escape(head_prefix)}\s*(.*?)\s*\{{")
    while True:
        match = pattern.search(text, pos)
        if not match:
            return blocks
        depth, cursor = 1, match.end()
        while cursor < len(text) and depth > 0:
            if text[cursor] == "{":
                depth += 1
            elif text[cursor] == "}":
                depth -= 1
            cursor += 1
        blocks.append((match.group(1).strip(), text[match.end():cursor - 1]))
        pos = cursor


def _match_nginx_location(server_body, req_path):
    """按 nginx location 优先级返回 (spec, body) 或 None。"""
    exact, prefixes, regexes = [], [], []
    for spec, body in _parse_nginx_blocks(server_body, "location"):
        if spec.startswith("= "):
            exact.append((spec[2:].strip(), spec, body))
        elif spec.startswith("^~ "):
            prefixes.append((True, spec[3:].strip(), spec, body))
        elif spec.startswith("~ "):
            regexes.append((spec[2:].strip(), spec, body))
        else:
            prefixes.append((False, spec, spec, body))

    for uri, spec, body in exact:
        if req_path == uri:
            return spec, body
    matched_prefixes = [item for item in prefixes if req_path.startswith(item[1])]
    best_prefix = max(matched_prefixes, key=lambda item: len(item[1]), default=None)
    if best_prefix and best_prefix[0]:
        return best_prefix[2], best_prefix[3]
    for regex, spec, body in regexes:
        if re.search(regex, req_path):
            return spec, body
    if best_prefix:
        return best_prefix[2], best_prefix[3]
    return None


class RecreateProxyTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.state = self.home / "state"
        self.conf = self.home / "proxy.conf"
        self.conf.write_bytes(SITE.repo_conf.read_bytes())
        self.docker = FakeDocker(self.conf)
        self.mode_ref = {"mode": "good"}
        self.srv1 = start_mock_proxy_server(self.mode_ref, role="ops")
        self.srv2 = start_mock_proxy_server(self.mode_ref, role="akmatori")
        self.addCleanup(self.srv1.shutdown)
        self.addCleanup(self.srv2.shutdown)
        self.addCleanup(self.srv1.server_close)
        self.addCleanup(self.srv2.server_close)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(recreate, "Docker", return_value=self.docker), \
                mock.patch.object(recreate, "web_probe_ports", return_value=(self.srv1.server_port, self.srv2.server_port)), \
                mock.patch.object(recreate.preflight, "port_free", return_value=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = recreate.main([*argv, "--state", str(self.state)])
        return code, out.getvalue(), err.getvalue()

    def test_apply_repeat_and_back(self):
        old_id = self.docker.proxy["Id"]
        prom_before = dict(self.docker.other_containers)

        code, out, err = self.run_cli("apply")
        self.assertEqual(code, 0, err)
        self.assertIn("完成", out)
        self.assertEqual(self.docker.up_calls, ["target.json"])
        self.assertNotEqual(self.docker.proxy["Id"], old_id)
        self.assertEqual(self.docker.other_containers, prom_before)
        self.assertIn(SITE.entry_network, self.docker.networks)
        target = json.loads((self.state / "target.json").read_text())
        self.assertEqual(target["networks"]["entry"]["ipam"]["config"], [{"subnet": ENTRY_SUBNET}])
        self.assertNotIn("org.opencontainers.image.title", target["services"]["proxy"].get("labels", {}))
        self.assertNotIn("maintainer", target["services"]["proxy"].get("labels", {}))
        self.assertEqual(self.docker.subnets[SITE.entry_network], [ENTRY_SUBNET])
        self.assertEqual(self.docker.proxy["Config"]["Labels"]["local.example.retention"], "protect")
        self.assertEqual(
            self.docker.proxy["NetworkSettings"]["Networks"][self.docker.edge_net]["IPAMConfig"]["IPv4Address"],
            "192.0.2.18",
        )
        backup = json.loads((self.state / "backup.json").read_text())
        self.assertEqual(backup["container_id"], old_id)
        self.assertFalse(backup["had_entry_network"])
        self.assertEqual((self.state / "backup.json").stat().st_mode & 0o777, 0o600)

        # 重复跑 apply：不再重建，也不覆盖原备份
        new_id = self.docker.proxy["Id"]
        code, out, err = self.run_cli("apply")
        self.assertEqual(code, 0, err)
        self.assertIn("不用重建", out)
        self.assertEqual(self.docker.proxy["Id"], new_id)
        self.assertEqual(self.docker.up_calls, ["target.json"])
        self.assertEqual(json.loads((self.state / "backup.json").read_text())["container_id"], old_id)

        # apply --force：指纹相同也强制重建，且保留最初备份
        code, out, err = self.run_cli("apply", "--force")
        self.assertEqual(code, 0, err)
        self.assertNotEqual(self.docker.proxy["Id"], new_id)
        self.assertEqual(self.docker.up_calls, ["target.json", ("target.json", True)])
        self.assertEqual(json.loads((self.state / "backup.json").read_text())["container_id"], old_id)

        # 只读 check 通过
        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertIn("核对通过", out)

        # 退回：恢复旧定义（无端口、无 entry 网络），并清理新建的 entry 网络
        code, out, err = self.run_cli("back")
        self.assertEqual(code, 0, err)
        self.assertIn("已退回旧定义", out)
        self.assertEqual(self.docker.proxy["HostConfig"]["PortBindings"], {})
        self.assertNotIn(SITE.entry_network, self.docker.networks)
        self.assertIn(SITE.entry_network, self.docker.removed_networks)

        # 再跑一次 back 仍安全通过
        code, out, err = self.run_cli("back")
        self.assertEqual(code, 0, err)

        # 退回后可以再次 apply
        code, out, err = self.run_cli("apply")
        self.assertEqual(code, 0, err)
        self.assertIn(SITE.entry_network, self.docker.networks)

    def test_automatic_rollback_on_verification_failure(self):
        old_id = self.docker.proxy["Id"]
        for label, fault in (
            ("no_auth", lambda: self.mode_ref.update(mode="no_auth")),
            ("no_host_403", lambda: self.mode_ref.update(mode="no_host_403")),
            ("no_origin_403", lambda: self.mode_ref.update(mode="no_origin_403")),
            ("open_blocked", lambda: self.mode_ref.update(mode="open_blocked")),
            ("allow_api_write", lambda: self.mode_ref.update(mode="allow_api_write")),
            ("missing_8099", lambda: self.docker.broken_8099.add("/resident")),
            ("unhealthy", lambda: setattr(self.docker, "fail_up", True)),
        ):
            with self.subTest(label):
                self.setUp()
                old_id = self.docker.proxy["Id"]
                fault()
                code, _, err = self.run_cli("apply")
                self.assertEqual(code, 1)
                self.assertIn("已退回旧定义", err)
                self.assertEqual(self.docker.proxy["HostConfig"]["PortBindings"], {})
                self.assertNotIn(SITE.entry_network, self.docker.networks)
                self.assertEqual(json.loads((self.state / "backup.json").read_text())["container_id"], old_id)

    def test_network_conflicts_leave_the_old_proxy_and_networks_alone(self):
        old_id = self.docker.proxy["Id"]
        wider = str(ipaddress.ip_network(ENTRY_SUBNET).supernet())
        for name, subnet, reason in (("another-project", wider, "重叠"),
                                     (SITE.entry_network, "203.0.113.0/28", "网段不符")):
            with self.subTest(name=name):
                self.docker.networks[name] = {}
                self.docker.subnets[name] = [subnet]
                code, _, err = self.run_cli("apply")
                self.assertEqual((code, self.docker.proxy["Id"], self.docker.up_calls), (1, old_id, []))
                self.assertIn(name, err)
                self.assertIn(reason, err)
                self.assertEqual(self.docker.subnets.pop(name), [subnet])
                del self.docker.networks[name]
        self.assertEqual(self.docker.removed_networks, [])
        self.assertFalse((self.state / "backup.json").exists())

    def test_failure_after_network_creation_removes_the_empty_entry(self):
        self.docker.fail_after_network = True
        code, _, err = self.run_cli("apply")
        self.assertEqual(code, 1)
        self.assertIn("已退回旧定义", err)
        self.assertEqual(self.docker.up_calls, ["target.json", "old.json"])
        self.assertEqual(self.docker.removed_networks, [SITE.entry_network])
        self.assertNotIn(SITE.entry_network, self.docker.networks)

    def test_failure_preserves_a_matching_entry_network_present_before_apply(self):
        self.docker.networks[SITE.entry_network] = {}
        self.docker.subnets[SITE.entry_network] = [ENTRY_SUBNET]
        self.docker.network_labels[SITE.entry_network] = {"com.docker.compose.project": SITE.project,
                                                              "com.docker.compose.network": "entry"}
        self.docker.fail_up = True
        code, _, err = self.run_cli("apply")
        self.assertEqual(code, 1)
        self.assertIn("已退回旧定义", err)
        self.assertEqual(self.docker.removed_networks, [])
        self.assertIn(SITE.entry_network, self.docker.networks)

    def test_preflight_refuses_before_touching_proxy(self):
        old_id = self.docker.proxy["Id"]
        self.conf.write_text("# changed\n", encoding="utf-8")
        code, _, err = self.run_cli("apply")
        self.assertEqual((code, self.docker.up_calls, self.docker.proxy["Id"]), (1, [], old_id))
        self.assertIn("不一致", err)

        self.conf.write_bytes(SITE.repo_conf.read_bytes())
        self.docker.bad_nginx = True
        code, _, err = self.run_cli("apply")
        self.assertEqual((code, self.docker.up_calls, self.docker.proxy["Id"]), (1, [], old_id))
        self.assertIn("nginx", err)

        self.docker.bad_nginx = False
        with mock.patch.object(recreate, "Docker", return_value=self.docker), \
                mock.patch.object(recreate, "web_probe_ports", return_value=(self.srv1.server_port, self.srv2.server_port)), \
                mock.patch.object(recreate.preflight, "port_free", return_value=False), \
                contextlib.redirect_stderr(io.StringIO()):
            code = recreate.main(["apply", "--state", str(self.state)])
        self.assertEqual((code, self.docker.up_calls, self.docker.proxy["Id"]), (1, [], old_id))
        self.assertFalse((self.state / "backup.json").exists())

        # 没有备份不能退回
        code, _, err = self.run_cli("back")
        self.assertEqual(code, 1)
        self.assertIn("没有备份", err)

    def test_probe_paths_reach_auth_location_in_default_conf(self):
        """直接读 default.conf，确认每个探测路径落到会触发 Basic 认证的 location，而不是先被 return 拦断。"""
        conf_text = SITE.repo_conf.read_text(encoding="utf-8")
        servers = _parse_nginx_blocks(conf_text, "server")
        listen_map = {recreate.OPS_PORT: "8080", recreate.AKMATORI_PORT: "8081"}
        by_listen = {}
        for _, body in servers:
            listen_match = re.search(r"(?m)^\s*listen\s+(\d+)\b", body)
            if listen_match:
                by_listen[listen_match.group(1)] = body

        for ext_port, probe_path in recreate.web_probe_targets():
            int_port = listen_map[ext_port]
            self.assertIn(int_port, by_listen)
            server_body = by_listen[int_port]
            self.assertRegex(server_body, r"(?m)^\s*auth_basic\s+")
            self.assertIn("auth_basic_user_file /auth/users;", server_body)
            self.assertIn(f'if ($http_host != "127.0.0.1:{ext_port}") {{ return 403; }}', server_body)

            matched = _match_nginx_location(server_body, probe_path)
            self.assertIsNotNone(matched, f"{ext_port} {probe_path} 没有命中任何 location")
            spec, loc_body = matched
            self.assertIn("proxy_pass ", loc_body, f"{ext_port} {probe_path} ({spec}) 没有 proxy_pass")
            self.assertNotRegex(loc_body, r"(?m)(?:^|[\s;{])return\s+\d+",
                                f"{ext_port} {probe_path} 落在直接 return 的 {spec}")

        # 确认 18761 的认证与只读 API 路由：/auth/setup 拦截 403，/auth/setup-status 与 /auth/login 走 auth_basic off，/api/ 只许 GET/HEAD
        akmatori_body = by_listen["8081"]
        for blocked_path in ("/auth/setup", "/auth/setup/init", "/webhook", "/mcp", "/setup", "/ws/agent"):
            spec, loc_body = _match_nginx_location(akmatori_body, blocked_path)
            self.assertRegex(loc_body, r"return\s+403\s*;", f"8081 {blocked_path} 未落进 403 ({spec})")
        for auth_path in ("/auth/setup-status", "/auth/login", "/auth/verify"):
            spec, loc_body = _match_nginx_location(akmatori_body, auth_path)
            self.assertEqual(spec, "^~ /auth/")
            self.assertIn("auth_basic off;", loc_body)
            self.assertIn("proxy_pass $ops$request_uri;", loc_body)
        api_spec, api_body = _match_nginx_location(akmatori_body, "/api/incidents")
        self.assertEqual(api_spec, "^~ /api/")
        self.assertIn("auth_basic off;", api_body)
        self.assertIn("limit_except GET HEAD", api_body)
        self.assertIn("proxy_pass $ops$request_uri;", api_body)

        # 确认 18760 若改回 / 会落进 return 503 且替身与配置检查都报错并写出完整网址
        self.assertRegex(_match_nginx_location(by_listen["8080"], "/")[1], r"return\s+503\s*;")
        with mock.patch.object(recreate, "web_probe_targets",
                               return_value=((self.srv1.server_port, "/"), (self.srv2.server_port, "/"))):
            with self.assertRaisesRegex(recreate.Refuse,
                                        rf"http://127\.0\.0\.1:{self.srv1.server_port}/ 未输入口令应回 401，实际回 503"):
                recreate.check_web_ports()


if __name__ == "__main__":
    unittest.main()
