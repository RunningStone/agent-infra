"""Akmatori 本地转发与安装脚本的离线单元测试（全本地替身，不碰线上与虚拟机）。"""
import base64
import hashlib
import http.client
import importlib.util
import io
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from tests.runtime_fixture import RUNTIME

ROOT = Path(__file__).resolve().parent.parent
RELAY_DIR = ROOT / "runtime/akmatori-relay"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


relay = load_module("akmatori_relay", RUNTIME / "akmatori-relay/relay.py")
installer = load_module("akmatori_install", RELAY_DIR / "install.py")


class FakeUpstreamHandler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(size))
        self.server.seen.append({
            "path": self.path,
            "host": self.headers.get("Host"),
            "body": body,
        })
        if self.headers.get("Host") != "127.0.0.1:8317":
            err = json.dumps({"error": f"Host {self.headers.get('Host')!r} is not allowed"}).encode()
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.end_headers()
            self.wfile.write(err)
            return
        ok = json.dumps({"id": "resp_ok", "status": "completed"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(ok)))
        self.end_headers()
        self.wfile.write(ok)


class FakeUpstream(ThreadingHTTPServer):
    def __init__(self):
        self.seen = []
        super().__init__(("127.0.0.1", 0), FakeUpstreamHandler)


class RelayBeforeFix(relay.Relay):
    """未修之前的行为：直接连接上游地址，不覆写 Host 头。"""

    def forward(self, data):
        upstream = http.client.HTTPConnection(*self.server.vibeproxy_address, timeout=30)
        try:
            upstream.request(
                "POST",
                relay.RESPONSES_PATH,
                json.dumps(data, ensure_ascii=True, allow_nan=False).encode(),
                {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            )
            response = upstream.getresponse()
            if not 200 <= response.status < 300:
                self.reply(response.status if 400 <= response.status < 600 else 502, "VibeProxy request failed")
                return
            self.send_response(response.status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(response.read())
        finally:
            upstream.close()


class RelayTest(unittest.TestCase):
    def start_pair(self, handler_cls=relay.Relay, agent_ip="127.0.0.1"):
        upstream = FakeUpstream()
        t_up = threading.Thread(target=upstream.serve_forever, daemon=True)
        t_up.start()
        self.addCleanup(upstream.shutdown)
        self.addCleanup(upstream.server_close)

        srv = relay.RelayServer(("127.0.0.1", 0), agent_ip, ("127.0.0.1", upstream.server_port), handler_cls)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)
        return srv, upstream

    def post(self, port, path, body, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            raw = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode()
            hdrs = {"Content-Type": "application/json", **(headers or {})}
            conn.request("POST", path, raw, hdrs)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def get(self, port, path):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def test_host_header_fix_before_fails_and_after_passes(self):
        payload = {"model": "example-model", "input": "ping", "store": True}

        old_srv, old_up = self.start_pair(handler_cls=RelayBeforeFix)
        status_old, body_old = self.post(old_srv.server_port, "/v1/responses", payload)
        self.assertEqual((status_old, body_old), (403, {"error": "VibeProxy request failed"}))
        self.assertEqual(old_up.seen[0]["host"], f"127.0.0.1:{old_up.server_port}")

        new_srv, new_up = self.start_pair(handler_cls=relay.Relay)
        status_new, body_new = self.post(new_srv.server_port, "/v1/responses", payload)
        self.assertEqual((status_new, body_new), (200, {"id": "resp_ok", "status": "completed"}))
        self.assertEqual(new_up.seen[0]["host"], "127.0.0.1:8317")
        self.assertIs(new_up.seen[0]["body"]["store"], False)

    def test_restrictions_are_all_enforced(self):
        srv, up = self.start_pair()
        self.assertEqual(self.get(srv.server_port, "/healthz"), (200, {"status": "relay ready"}))
        self.assertEqual(self.get(srv.server_port, "/other"), (404, {"error": "path denied"}))
        self.assertEqual(self.post(srv.server_port, "/v1/chat/completions", {"model": "example-model"})[0], 404)
        self.assertEqual(self.post(srv.server_port, "/v1/responses", {"model": "gpt-4o"})[0], 403)
        self.assertEqual(self.post(srv.server_port, "/v1/responses", {"model": "example-model", "background": True})[0], 403)
        self.assertEqual(self.post(srv.server_port, "/v1/responses",
                                   {"model": "example-model", "tools": [{"type": "web_search"}]})[0], 403)
        self.assertEqual(self.post(srv.server_port, "/v1/responses", b"{bad", {"Content-Type": "application/json"})[0], 400)
        self.assertEqual(self.post(srv.server_port, "/v1/responses", {"model": "example-model"},
                                   {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(len(up.seen), 0)

        ok_status, _ = self.post(srv.server_port, "/v1/responses",
                                 {"model": "example-model", "tools": [{"type": "function", "name": "q"}]})
        self.assertEqual(ok_status, 200)
        self.assertEqual(len(up.seen), 1)

        denied_srv, denied_up = self.start_pair(agent_ip="192.0.2.99")
        self.assertEqual(self.get(denied_srv.server_port, "/healthz"), (403, {"error": "client denied"}))
        self.assertEqual(self.post(denied_srv.server_port, "/v1/responses", {"model": "example-model"}),
                         (403, {"error": "client denied"}))
        self.assertEqual(len(denied_up.seen), 0)

    def test_cli_args_and_no_hardcoded_private_ips(self):
        args = relay.parse_args(["--listen", "192.0.2.10", "--agent", "192.0.2.11", "--upstream", "192.0.2.12"])
        self.assertEqual(relay.parse_endpoint(args.listen, relay.LISTEN_PORT), ("192.0.2.10", 18317))
        self.assertEqual(relay.parse_ip(args.agent), "192.0.2.11")
        self.assertEqual(relay.parse_endpoint(args.upstream, relay.UPSTREAM_PORT), ("192.0.2.12", 8317))


class FakeRunner:
    def __init__(self, live_relay_bytes, live_service_bytes):
        self.net_gateway = "192.0.2.1"
        self.agent_ip = "192.0.2.2"
        self.upstream_ip = "192.0.2.3"
        self.running_count = "0"
        self.active = "active"
        self.need_reload = "NeedDaemonReload=no"
        self.non_agent_status = 403
        self.agent_status = 200
        self.agent_body = '{"status":"relay ready"}'
        self.files = {
            installer.RELAY_REL: {"bytes": live_relay_bytes, "mode": "0644"},
            installer.SERVICE_REL: {"bytes": live_service_bytes, "mode": "0644"},
        }
        self.restarts = 0
        self.writes = []

    def docker(self, *args, timeout=30):
        if args[:2] == ("network", "inspect"):
            return json.dumps([{
                "IPAM": {"Config": [{"Gateway": self.net_gateway}]},
                "Containers": {"cid1": {"IPv4Address": f"{self.agent_ip}/24"}},
            }])
        if args[0] == "inspect":
            return json.dumps([{
                "Id": "cid1",
                "NetworkSettings": {"Networks": {installer.RELAY_NETWORK: {"IPAddress": self.agent_ip}}},
            }])
        if args[0] == "exec" and installer.POSTGRES_CONTAINER in args:
            self.assert_readonly = any("PGOPTIONS=-c default_transaction_read_only=on" == a for a in args)
            if not self.assert_readonly:
                raise AssertionError("missing read-only PGOPTIONS")
            return self.running_count + "\n"
        if args[0] == "exec" and installer.AGENT_CONTAINER in args:
            return json.dumps({"ok": True, "status": self.agent_status, "body": self.agent_body}) + "\n"
        raise AssertionError(f"unexpected docker call: {args}")

    def colima_python(self, code, payload=None, timeout=30):
        if code is installer.REMOTE_RESOLVE:
            return self.upstream_ip + "\n"
        if code is installer.REMOTE_READ:
            out = {}
            for key, rel in payload:
                raw = self.files[rel]["bytes"]
                out[key] = {
                    "path": "/home/agent/" + rel,
                    "mode": self.files[rel]["mode"],
                    "sha256": installer.digest(raw),
                    "b64": base64.b64encode(raw).decode("ascii"),
                }
            return json.dumps(out)
        if code is installer.REMOTE_WRITE:
            self.writes.append([item["rel"] for item in payload])
            out = {}
            for item in payload:
                raw = base64.b64decode(item["b64"].encode("ascii"))
                self.files[item["rel"]] = {"bytes": raw, "mode": item["mode"]}
                out[item["rel"]] = installer.digest(raw)
            return json.dumps(out)
        if code is installer.REMOTE_RESTART_AND_CHECK:
            if payload["restart"]:
                self.restarts += 1
            if self.active != "active":
                raise installer.Refuse("服务未激活")
            if self.need_reload != "NeedDaemonReload=no":
                raise installer.Refuse("systemd 单元未重载")
            return json.dumps({
                "active": self.active,
                "reload": self.need_reload,
                "non_agent_status": self.non_agent_status,
                "non_agent_body": '{"error":"client denied"}',
            })
        raise AssertionError(f"unexpected colima call: {code[:40]}")


class InstallerTest(unittest.TestCase):
    BASELINE_TEMPLATE = (
        'LISTEN_ADDRESS = ("192.0.2.1", 18317)\n'
        'AGENT_ADDRESS = "192.0.2.2"\n'
        'VIBEPROXY_ADDRESS = ("192.0.2.3", 8317)\n'
    ).encode("utf-8")
    OLD_SERVICE = b"[Unit]\nDescription=old\n[Service]\nExecStart=/usr/bin/python3 -B %h/.local/lib/akmatori-relay/relay.py\n"

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.state = Path(d.name) / "state"
        self.baseline_sha = installer.digest(self.BASELINE_TEMPLATE)

    def test_prepare_apply_check_back_and_rollback(self):
        runner = FakeRunner(self.BASELINE_TEMPLATE, self.OLD_SERVICE)
        with mock.patch.object(installer, "BASELINE_RELAY_SHA256", self.baseline_sha):
            self.assertEqual(installer.prepare(runner, self.state), 0)
            self.assertTrue((self.state / "prepared.json").is_file())
            self.assertEqual(runner.restarts, 0)
            self.assertEqual(runner.writes, [])

            self.assertEqual(installer.check(runner, before=True), 0)
            self.assertEqual(installer.apply(runner, self.state), 0)
            self.assertEqual(runner.restarts, 1)
            self.assertEqual(installer.check(runner), 0)

            svc_text = runner.files[installer.SERVICE_REL]["bytes"].decode("utf-8")
            self.assertIn("--listen 192.0.2.1 --agent 192.0.2.2 --upstream 192.0.2.3", svc_text)
            self.assertEqual(runner.files[installer.RELAY_REL]["bytes"], (RUNTIME / "akmatori-relay/relay.py").read_bytes())

            # Idempotent re-run does not restart again
            self.assertEqual(installer.apply(runner, self.state), 0)
            self.assertEqual(runner.restarts, 1)

            # Roll back restores exact original bytes and restarts once
            self.assertEqual(installer.back(runner, self.state), 0)
            self.assertEqual(runner.restarts, 2)
            self.assertEqual(runner.files[installer.RELAY_REL]["bytes"], self.BASELINE_TEMPLATE)
            self.assertEqual(runner.files[installer.SERVICE_REL]["bytes"], self.OLD_SERVICE)

    def test_refuses_address_mismatch_bad_baseline_or_running_investigation(self):
        for mutator in (
            lambda r: setattr(r, "net_gateway", "192.0.2.99"),
            lambda r: setattr(r, "agent_ip", "192.0.2.99"),
            lambda r: setattr(r, "upstream_ip", "192.0.2.99"),
            lambda r: setattr(r, "running_count", "1"),
        ):
            runner = FakeRunner(self.BASELINE_TEMPLATE, self.OLD_SERVICE)
            mutator(runner)
            with mock.patch.object(installer, "BASELINE_RELAY_SHA256", self.baseline_sha):
                with self.assertRaises(installer.Refuse):
                    installer.apply(runner, self.state)
                self.assertEqual(runner.writes, [])
                self.assertEqual(runner.restarts, 0)

        runner = FakeRunner(self.BASELINE_TEMPLATE, self.OLD_SERVICE)
        with self.assertRaisesRegex(installer.Refuse, "摘要不符"):
            installer.apply(runner, self.state)
        self.assertEqual(runner.writes, [])

    def test_apply_failure_rolls_back_automatically(self):
        runner = FakeRunner(self.BASELINE_TEMPLATE, self.OLD_SERVICE)
        runner.agent_status = 502
        with mock.patch.object(installer, "BASELINE_RELAY_SHA256", self.baseline_sha):
            # Restore uses agent_status=200 after rollback; verify failure during apply triggers restore
            def side_effect_docker(*args, **kwargs):
                if args[0] == "exec" and installer.AGENT_CONTAINER in args:
                    if runner.files[installer.RELAY_REL]["bytes"] == self.BASELINE_TEMPLATE:
                        return json.dumps({"ok": True, "status": 200, "body": '{"status":"relay ready"}'}) + "\n"
                    return json.dumps({"ok": True, "status": 502, "body": "bad"}) + "\n"
                return FakeRunner.docker(runner, *args, **kwargs)

            with mock.patch.object(runner, "docker", side_effect=side_effect_docker):
                self.assertEqual(installer.apply(runner, self.state), 1)
        self.assertEqual(runner.files[installer.RELAY_REL]["bytes"], self.BASELINE_TEMPLATE)
        self.assertEqual(runner.files[installer.SERVICE_REL]["bytes"], self.OLD_SERVICE)
        self.assertEqual(runner.restarts, 2)


WATCHDOG_SCRIPT = """
import json, os, signal, subprocess, sys, time
from pathlib import Path

home = Path(sys.argv[1])
alive_file = Path(sys.argv[2])
stop_file = Path(sys.argv[3])
stop_all = home / "stop_all.flag"
test_pid = int(sys.argv[4])
cmd = json.loads(sys.argv[5])
pass_fds = tuple(json.loads(sys.argv[6])) if len(sys.argv) > 6 else ()

def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False

child = subprocess.Popen(
    cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    start_new_session=True, pass_fds=pass_fds,
)
for fd in pass_fds:
    try:
        os.close(fd)
    except OSError:
        pass
deadline = time.monotonic() + 60.0
try:
    while True:
        if (stop_file.exists() or stop_all.exists() or not home.exists()
                or not pid_alive(test_pid) or time.monotonic() >= deadline
                or child.poll() is not None):
            break
        time.sleep(0.05)
finally:
    if child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except OSError:
            pass
        wait_until = time.monotonic() + 1.5
        while child.poll() is None and time.monotonic() < wait_until:
            time.sleep(0.02)
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        child.wait(timeout=1.0)
    except subprocess.SubprocessError:
        pass
    try:
        alive_file.unlink()
    except OSError:
        pass
"""


def _stop_home_watchdogs(home, stop_all=False, timeout=3.0):
    home = Path(home)
    if not home.exists():
        return
    for alive in sorted(home.glob("wd_*.alive")):
        alive.with_suffix(".stop").touch()
    if stop_all:
        (home / "stop_all.flag").touch()
    deadline = time.monotonic() + timeout
    while list(home.glob("wd_*.alive")) and time.monotonic() < deadline:
        time.sleep(0.02)


FAKE_CTL_SCRIPT = """#!/usr/bin/python3
import json, os, re, subprocess, sys, time
from pathlib import Path

home = Path.home()
cfg = json.loads((home / "ctl_config.json").read_text())
watchdog_file = home / "watchdog.py"

def stop_child():
    for alive in sorted(home.glob("wd_*.alive")):
        alive.with_suffix(".stop").touch()
    deadline = time.monotonic() + 3.0
    while list(home.glob("wd_*.alive")) and time.monotonic() < deadline:
        time.sleep(0.02)

def spawn_watched(cmd):
    tag = f"{os.getpid()}_{time.monotonic_ns()}"
    alive_file = home / f"wd_{tag}.alive"
    stop_file = home / f"wd_{tag}.stop"
    test_pid = int(os.environ.get("AKMATORI_RELAY_TEST_PID") or os.getppid())
    alive_file.touch()
    try:
        subprocess.Popen(
            [sys.executable, "-B", str(watchdog_file), str(home), str(alive_file),
             str(stop_file), str(test_pid), json.dumps(cmd)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception:
        alive_file.unlink(missing_ok=True)
        raise

args = sys.argv[1:]
if args[:1] == ["--user"]:
    args = args[1:]
if args == ["daemon-reload"]:
    sys.exit(0)
if args == ["is-active", "akmatori-relay.service"]:
    print("active")
    sys.exit(0)
if args == ["show", "akmatori-relay.service", "--property=NeedDaemonReload"]:
    print("NeedDaemonReload=no")
    sys.exit(0)
if args == ["restart", "akmatori-relay.service"]:
    stop_child()
    svc = (home / ".config/systemd/user/akmatori-relay.service").read_text()
    relay_path = home / ".local/lib/akmatori-relay/relay.py"
    is_target = "--listen" in svc
    mode = cfg["target_mode"] if is_target else cfg["baseline_mode"]
    delay = float(cfg.get("target_delay" if is_target else "baseline_delay", 0.0))
    port = int(cfg["port"])
    if mode == "never":
        sys.exit(0)
    if mode == "status500":
        code = f'''
import http.server, json, time
from pathlib import Path
time.sleep({delay!r})
count_file = Path({str(home / "health_hits.txt")!r})
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        with count_file.open("a") as f: f.write("hit" + chr(10))
        self.send_response(500)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"err")
http.server.ThreadingHTTPServer(("127.0.0.1", {port}), H).serve_forever()
'''
        spawn_watched([sys.executable, "-B", "-c", code])
        sys.exit(0)
    if mode == "real_relay":
        m = re.search(r"--listen\\s+(\\S+)\\s+--agent\\s+(\\S+)\\s+--upstream\\s+(\\S+)", svc)
        cmd = [sys.executable, "-B", str(relay_path),
               "--listen", f"{m.group(1)}:{port}", "--agent", m.group(2), "--upstream", m.group(3)]
    else:
        cmd = [sys.executable, "-B", "-c", f'''
import http.server, json, time
time.sleep({delay!r})
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = json.dumps({{"error": "client denied"}}).encode()
        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
http.server.ThreadingHTTPServer(("127.0.0.1", {port}), H).serve_forever()
''']
    if mode == "real_relay" and delay > 0:
        launch = [sys.executable, "-B", "-c", f"import os, time; time.sleep({delay!r}); os.execv({cmd[0]!r}, {cmd!r})"]
    else:
        launch = cmd
    spawn_watched(launch)
    sys.exit(0)
sys.exit(2)
"""


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class RealSubprocessRunner(installer.Runner):
    """在本地临时 HOME 里真实执行 REMOTE_* 子进程与真实端口通信，不碰线上与 Colima。"""

    def __init__(self, fake_home, port, ctl_path):
        super().__init__(docker_host="unix:///nonexistent")
        self.fake_home = fake_home
        self.port = port
        self.ctl_path = ctl_path
        self.agent_mode = "ok"  # "ok", "bad502", "delayed_ok"
        self.agent_delay = 0.0
        self.wrap_colima_fatal = False

    def docker(self, *args, timeout=30):
        if args[:2] == ("network", "inspect"):
            return json.dumps([{
                "IPAM": {"Config": [{"Gateway": "127.0.0.1"}]},
                "Containers": {"cid1": {"IPv4Address": "192.0.2.2/24"}},
            }])
        if args[0] == "inspect":
            return json.dumps([{
                "Id": "cid1",
                "NetworkSettings": {"Networks": {installer.RELAY_NETWORK: {"IPAddress": "192.0.2.2"}}},
            }])
        if args[0] == "exec" and installer.POSTGRES_CONTAINER in args:
            return "0\n"
        if args[0] == "exec" and installer.AGENT_CONTAINER in args:
            if self.agent_mode == "bad502":
                return json.dumps({"ok": True, "status": 502, "body": "bad"}) + "\n"
            if self.agent_mode == "delayed_ok":
                if self.agent_delay > 0:
                    # 模拟前两次连接失败，之后真实连本地端口或返回成功
                    self.agent_delay -= 0.25
                    return json.dumps({"ok": False, "error": "fetch failed: ECONNREFUSED"}) + "\n"
            return json.dumps({"ok": True, "status": 200, "body": '{"status":"relay ready"}'}) + "\n"
        raise AssertionError(f"unexpected docker call: {args}")

    def colima_python(self, code, payload=None, timeout=30):
        if code is installer.REMOTE_RESOLVE:
            return "127.0.0.1\n"
        prelude = "import json, sys\ninput_data = sys.stdin.read()\n"
        data = json.dumps(payload) if payload is not None else ""
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(self.fake_home),
            "AKMATORI_RELAY_SYSTEMCTL": str(self.ctl_path),
            "AKMATORI_RELAY_TEST_PID": str(os.getpid()),
        }
        if self.wrap_colima_fatal:
            # 模拟 colima ssh 失败时 stderr 末行附加 level=fatal msg="exit status 1"
            done = subprocess.run(
                [sys.executable, "-IBS", "-c", prelude + code],
                input=data, capture_output=True, text=True, timeout=timeout, env=env,
            )
            if done.returncode:
                stderr = (done.stderr or "") + 'time="2026-12-31T14:13:50Z" level=fatal msg="exit status 1"\n'
                parts = [f"colima 失败（退出码 {done.returncode}）", f"stderr: {stderr.strip()}"]
                raise installer.Refuse("\n".join(parts))
            return done.stdout
        done = subprocess.run(
            [sys.executable, "-IBS", "-c", prelude + code],
            input=data, capture_output=True, text=True, timeout=timeout, env=env,
        )
        if done.returncode:
            parts = [f"colima 失败（退出码 {done.returncode}）"]
            if (done.stderr or "").strip():
                parts.append(f"stderr: {done.stderr.strip()}")
            raise installer.Refuse("\n".join(parts))
        return done.stdout


class RealSubprocessInstallerTest(unittest.TestCase):
    def run(self, result=None):
        try:
            return super().run(result)
        finally:
            self.cleanup_child()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.state = self.root / "state"
        self.home.mkdir()
        self.addCleanup(self.cleanup_child)
        (self.home / "watchdog.py").write_text(WATCHDOG_SCRIPT, encoding="utf-8")
        self.port = free_tcp_port()

        self.ctl = self.root / "fake_ctl.py"
        self.ctl.write_text(FAKE_CTL_SCRIPT, encoding="utf-8")
        self.ctl.chmod(0o755)

        self.baseline_bytes = (
            f'LISTEN_ADDRESS = ("127.0.0.1", {self.port})\n'
            'AGENT_ADDRESS = "192.0.2.2"\n'
            'VIBEPROXY_ADDRESS = ("127.0.0.1", 8317)\n'
        ).encode("utf-8")
        self.baseline_sha = installer.digest(self.baseline_bytes)
        self.old_service = b"[Unit]\nDescription=old\n[Service]\nExecStart=/usr/bin/python3 -B %h/.local/lib/akmatori-relay/relay.py\n"

        (self.home / ".local/lib/akmatori-relay").mkdir(parents=True)
        (self.home / ".config/systemd/user").mkdir(parents=True)
        (self.home / ".local/lib/akmatori-relay/relay.py").write_bytes(self.baseline_bytes)
        (self.home / ".config/systemd/user/akmatori-relay.service").write_bytes(self.old_service)

    def cleanup_child(self):
        home = getattr(self, "home", None)
        if home is not None:
            _stop_home_watchdogs(home, stop_all=True)

    def write_ctl_config(self, **cfg):
        (self.home / "ctl_config.json").write_text(json.dumps({"port": self.port, **cfg}), encoding="utf-8")

    def run_apply(self, runner, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(installer, "BASELINE_RELAY_SHA256", self.baseline_sha), \
                mock.patch.object(installer, "LISTEN_PORT", self.port), \
                redirect_stdout(out), redirect_stderr(err):
            code = installer.apply(runner, self.state, **kwargs)
        return code, out.getvalue(), err.getvalue()

    def test_delayed_listen_0_5s_and_3s_succeed_with_real_relay(self):
        for delay in (0.5, 3.0):
            with self.subTest(delay=delay):
                # 每次重设基线与状态目录
                _stop_home_watchdogs(self.home, stop_all=False)
                state_dir = self.root / f"state_{str(delay).replace('.', '_')}"
                (self.home / ".local/lib/akmatori-relay/relay.py").write_bytes(self.baseline_bytes)
                (self.home / ".config/systemd/user/akmatori-relay.service").write_bytes(self.old_service)
                self.write_ctl_config(target_mode="real_relay", target_delay=delay,
                                      baseline_mode="old_http", baseline_delay=0.0)
                runner = RealSubprocessRunner(self.home, self.port, self.ctl)
                runner.agent_mode = "delayed_ok"
                runner.agent_delay = 0.4
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with mock.patch.object(installer, "BASELINE_RELAY_SHA256", self.baseline_sha), \
                        mock.patch.object(installer, "LISTEN_PORT", self.port), \
                        redirect_stdout(out_buf), redirect_stderr(err_buf):
                    code = installer.apply(runner, state_dir)
                    self.assertEqual(code, 0, err_buf.getvalue())
                    self.assertEqual(installer.check(runner), 0)
                self.assertIn("安装完成", out_buf.getvalue())

    def test_never_listens_prints_real_error_and_rolls_back_cleanly(self):
        self.write_ctl_config(target_mode="never", target_delay=0.0,
                              baseline_mode="old_http", baseline_delay=0.5)
        runner = RealSubprocessRunner(self.home, self.port, self.ctl)
        runner.wrap_colima_fatal = True
        code, _, err = self.run_apply(runner, wait_seconds=1.2, agent_wait_seconds=1.2, poll_interval=0.1)
        self.assertEqual(code, 1)
        self.assertIn("退出码 1", err)
        self.assertIn("监听超时", err)
        self.assertIn("ConnectionRefusedError", err)
        self.assertIn("已退回装前版本", err)
        self.assertNotIn("自动退回失败", err)
        self.assertEqual((self.home / ".local/lib/akmatori-relay/relay.py").read_bytes(), self.baseline_bytes)
        self.assertEqual((self.home / ".config/systemd/user/akmatori-relay.service").read_bytes(), self.old_service)

    def test_listening_returns_500_does_not_retry_and_rolls_back(self):
        self.write_ctl_config(target_mode="status500", target_delay=0.0,
                              baseline_mode="old_http", baseline_delay=0.2)
        runner = RealSubprocessRunner(self.home, self.port, self.ctl)
        code, _, err = self.run_apply(runner, wait_seconds=2.0, agent_wait_seconds=1.0, poll_interval=0.1)
        self.assertEqual(code, 1)
        self.assertIn("应回 403，实际回 500", err)
        self.assertIn("已退回装前版本", err)
        hits = (self.home / "health_hits.txt").read_text().splitlines()
        self.assertEqual(len(hits), 1)
        self.assertEqual((self.home / ".local/lib/akmatori-relay/relay.py").read_bytes(), self.baseline_bytes)

    def test_apply_failure_then_rollback_then_reapply_with_existing_backup(self):
        # 1) 首次 apply 因 agent 返回 502 失败，触发带等待的退回，留下 backup.json
        self.write_ctl_config(target_mode="real_relay", target_delay=0.3,
                              baseline_mode="old_http", baseline_delay=0.5)
        runner = RealSubprocessRunner(self.home, self.port, self.ctl)
        runner.agent_mode = "bad502"
        code, _, err = self.run_apply(runner, wait_seconds=3.0, agent_wait_seconds=1.0, poll_interval=0.1)
        self.assertEqual(code, 1)
        self.assertIn("已退回装前版本", err)
        self.assertTrue((self.state / "backup.json").is_file())
        backup_before = (self.state / "backup.json").read_bytes()

        # 2) 恢复正常后直接再跑 apply，必须复用原有 backup.json 并安装成功
        runner.agent_mode = "ok"
        code2, out2, err2 = self.run_apply(runner, wait_seconds=3.0, agent_wait_seconds=1.0, poll_interval=0.1)
        self.assertEqual(code2, 0, err2)
        self.assertIn("复用已有备份", out2)
        self.assertIn("安装完成", out2)
        self.assertEqual((self.state / "backup.json").read_bytes(), backup_before)
        self.assertEqual((self.home / ".local/lib/akmatori-relay/relay.py").read_bytes(),
                         (RUNTIME / "akmatori-relay/relay.py").read_bytes())

    def test_runner_prints_exit_code_and_full_stderr_beyond_fatal_line(self):
        runner = installer.Runner()
        fake_done = subprocess.CompletedProcess(
            ["colima", "ssh"], 1, stdout="out-line\n",
            stderr='Traceback (most recent call last):\nValueError: real python boom\nlevel=fatal msg="exit status 1"\n',
        )
        with mock.patch.object(installer.subprocess, "run", return_value=fake_done):
            with self.assertRaises(installer.Refuse) as ctx:
                runner._run(["colima", "ssh"])
        msg = str(ctx.exception)
        self.assertIn("退出码 1", msg)
        self.assertIn("ValueError: real python boom", msg)
        self.assertIn("out-line", msg)

    def test_grandchild_and_mid_test_failure_cleanup(self):
        # 故意起一个会再生出孙进程的子进程组，通过看护停止文件清理并验证子与孙均退出（不查 ps）
        r_fd, w_fd = os.pipe()
        self.addCleanup(lambda: os.close(r_fd))
        ready_file = self.home / "grandchild.ready"
        alive_file = self.home / "wd_grand.alive"
        stop_file = self.home / "wd_grand.stop"
        alive_file.touch()
        grand_code = f"import pathlib, time; pathlib.Path({json.dumps(str(ready_file))}).touch(); time.sleep(60)"
        cmd = [
            sys.executable, "-B", "-c",
            f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-B', '-c', {grand_code!r}], close_fds=False); time.sleep(60)",
        ]
        wd = subprocess.Popen(
            [sys.executable, "-B", str(self.home / "watchdog.py"), str(self.home),
             str(alive_file), str(stop_file), str(os.getpid()), json.dumps(cmd), json.dumps([w_fd])],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True, pass_fds=(w_fd,),
        )
        self.addCleanup(lambda: wd.wait(timeout=3))
        os.close(w_fd)
        deadline = time.monotonic() + 3.0
        while not ready_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(ready_file.exists())

        stop_file.touch()
        _stop_home_watchdogs(self.home, stop_all=False)
        wd.wait(timeout=2)
        ready, _, _ = select.select([r_fd], [], [], 2.0)
        self.assertEqual(ready, [r_fd])
        self.assertEqual(os.read(r_fd, 1), b"")


if __name__ == "__main__":
    unittest.main()
