"""离线测试 runtime/operations/recreate_api.py：不连 Docker，不起容器，不写用户目录。"""
import contextlib
import hashlib
import importlib.util
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("akmatori_api_recreate", ROOT / "runtime/operations/recreate_api.py")
recreate_api = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recreate_api)


def has_compose():
    return bool(shutil.which("docker")) and subprocess.run(
        ["docker", "compose", "version"], capture_output=True
    ).returncode == 0


class FakeApiDocker:
    def __init__(self):
        self.serial = 1
        self.alertmanager_name = f"{recreate_api.PROJECT}-alertmanager-1"
        self.api_name = f"{recreate_api.PROJECT}-akmatori-api-1"
        self.other_containers = {
            self.alertmanager_name: {
                "Id": "alertmgr-" + "0" * 55,
                "Name": "/" + self.alertmanager_name,
                "State": {"Running": True, "Health": {"Status": "healthy"}},
            }
        }
        self.api = self._make_old_api()
        self.up_calls = []
        self.current_target = "old.json"
        self.fail_up = False
        self.bad_secret = False
        self.bad_setup = False
        self.bad_alert_ingress = False

    def _make_old_api(self):
        return {
            "Id": "oldakapi" + "1" * 56,
            "Name": "/" + self.api_name,
            "Config": {
                "Image": "ghcr.io/akmatori/api:0.6.0@sha256:" + "b" * 64,
                "Entrypoint": ["/bin/sh", "-ec"],
                "Cmd": [
                    'test -w /akmatori || exit 1; test -s /secret/password && test -s /dbkey/password || exit 1; '
                    'export ADMIN_PASSWORD="$(cat /secret/password)"; exec /usr/local/bin/api-entrypoint.sh ./akmatori'
                ],
                "Env": [
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "GOMAXPROCS=1",
                    "GOMEMLIMIT=256MiB",
                    "POSTGRES_DB=akmatori",
                    "POSTGRES_HOST=postgres",
                    "POSTGRES_USER=akmatori",
                    "POSTGRES_PASSWORD_FILE=/dbkey/password",
                ],
                "StopTimeout": 25,
                "Labels": {
                    "com.docker.compose.project": recreate_api.PROJECT,
                    "com.docker.compose.service": "akmatori-api",
                    "com.docker.compose.config-hash": "0" * 64,
                    "org.opencontainers.image.version": "0.6.0",
                    "maintainer": "upstream",
                    "local.example.generation": "mac-261227-r3",
                    "local.example.retention": "protect",
                },
                "Healthcheck": {
                    "Test": ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:3000/health"],
                    "Interval": 20_000_000_000,
                    "Timeout": 10_000_000_000,
                    "StartPeriod": 30_000_000_000,
                    "Retries": 3,
                },
            },
            "HostConfig": {
                "NanoCpus": 350_000_000,
                "Memory": 335544320,
                "MemorySwap": 335544320,
                "PidsLimit": 160,
                "RestartPolicy": {"Name": "unless-stopped"},
                "SecurityOpt": ["no-new-privileges:true"],
                "LogConfig": {"Type": "local", "Config": {"compress": "true", "max-file": "3", "max-size": "5m"}},
                "PortBindings": {},
                "Mounts": [
                    {"Target": "/akmatori", "VolumeOptions": {}},
                    {"Target": "/dbkey", "VolumeOptions": {"NoCopy": True}},
                    {"Target": "/secret", "VolumeOptions": {"NoCopy": True}},
                ],
            },
            "Mounts": [
                {"Type": "volume", "Name": f"{recreate_api.PROJECT}_ak-data", "Destination": "/akmatori", "RW": True},
                {"Type": "volume", "Name": f"{recreate_api.PROJECT}_dbkey", "Destination": "/dbkey", "RW": False},
                {"Type": "volume", "Name": f"{recreate_api.PROJECT}_admin", "Destination": "/secret", "RW": False},
            ],
            "NetworkSettings": {
                "Networks": {
                    f"{recreate_api.PROJECT}_agent": {"Aliases": [self.api_name, "akmatori-api"]},
                    f"{recreate_api.PROJECT}_database": {"Aliases": [self.api_name, "akmatori-api"]},
                    f"{recreate_api.PROJECT}_web": {"Aliases": [self.api_name, "akmatori-api"]},
                    recreate_api.ALERT_NETWORK: {
                        "Aliases": [self.api_name, "akmatori-api", recreate_api.ALERT_ALIAS]
                    },
                }
            },
            "State": {"Running": True, "StartedAt": "2026-12-27T13:53:10Z", "Health": {"Status": "healthy"}},
        }

    def _fallback_hashes(self, compose):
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
                    raise recreate_api.Refuse(done.stderr.strip())
                return done.stdout
            doc = json.loads(data)
            if "--hash" in args:
                return "\n".join(f"{k} {v}" for k, v in self._fallback_hashes(doc).items()) + "\n"
            return data
        raise AssertionError(f"unexpected docker run: {args}")

    def compose_hashes(self, compose):
        if has_compose():
            lines = self.run(
                "compose", "--project-name", recreate_api.PROJECT, "--env-file", "/dev/null",
                "--profile", "*", "-f", "-", "config", "--hash", "*", data=json.dumps(compose),
            ).splitlines()
            return dict(line.split() for line in lines if line.strip())
        return self._fallback_hashes(compose)

    def compose_config(self, files, env, profiles):
        if has_compose():
            args = ["compose", "--project-name", recreate_api.PROJECT, "--env-file", "/dev/null"]
            for p in profiles:
                args += ["--profile", p]
            for f in files:
                args += ["-f", f]
            return json.loads(self.run(*args, "config", "--format", "json", env=env))
        labels = json.loads(Path(files[-1]).read_text())["services"]["akmatori-api"].get("labels", {})
        return {
            "name": recreate_api.PROJECT,
            "services": {
                "akmatori-api": {
                    "image": "ghcr.io/akmatori/api:0.6.0@sha256:" + "b" * 64,
                    "platform": "linux/arm64",
                    "profiles": ["operations"],
                    "entrypoint": ["/bin/sh", "-ec"],
                    "command": [
                        'test -s /secret/password && test -s /dbkey/password || exit 1; '
                        'if [ -s /secret/username ]; then export ADMIN_USERNAME="$$(cat /secret/username)"; fi; '
                        'export ADMIN_PASSWORD="$$(cat /secret/password)"; exec /usr/local/bin/api-entrypoint.sh ./akmatori'
                    ],
                    "networks": {
                        "agent": {},
                        "database": {},
                        "web": {},
                        "alert-intake": {"aliases": [recreate_api.ALERT_ALIAS]},
                    },
                    "volumes": [
                        {"type": "volume", "source": "ak-data", "target": "/akmatori"},
                        {"type": "volume", "source": "dbkey", "target": "/dbkey", "read_only": True},
                        {"type": "volume", "source": "admin", "target": "/secret", "read_only": True},
                    ],
                    "labels": labels,
                }
            },
            "networks": {
                "agent": {"external": True, "name": f"{recreate_api.PROJECT}_agent"},
                "database": {"external": True, "name": f"{recreate_api.PROJECT}_database"},
                "web": {"external": True, "name": f"{recreate_api.PROJECT}_web"},
                "alert-intake": {"external": True, "name": recreate_api.ALERT_NETWORK},
            },
            "volumes": {
                "ak-data": {"external": True, "name": f"{recreate_api.PROJECT}_ak-data"},
                "dbkey": {"external": True, "name": f"{recreate_api.PROJECT}_dbkey"},
                "admin": {"external": True, "name": f"{recreate_api.PROJECT}_admin"},
            },
        }

    def inspect_api(self):
        return json.loads(json.dumps(self.api))

    def inspect_optional(self, name):
        return json.loads(json.dumps(self.other_containers.get(name)))

    def image_platform(self, reference):
        return "linux/arm64"

    def up_api(self, compose_file, force=False):
        compose = json.loads(Path(compose_file).read_text(encoding="utf-8"))
        assert list(compose["services"]) == ["akmatori-api"]
        self.up_calls.append((compose_file.name, force) if force else compose_file.name)
        self.current_target = compose_file.name
        if self.fail_up and compose_file.name == "target.json":
            raise recreate_api.Refuse("container akmatori-api is unhealthy")
        svc = compose["services"]["akmatori-api"]
        wanted = self.compose_hashes(compose)["akmatori-api"]
        self.serial += 1
        cid = f"newakapi{self.serial:056d}"
        nets = {}
        for key, opts in (svc.get("networks") or {}).items():
            net_name = compose["networks"][key]["name"]
            aliases = [self.api_name, "akmatori-api", *((opts or {}).get("aliases") or [])]
            nets[net_name] = {"Aliases": aliases}
        cmd = [item.replace("$$", "$") for item in (svc.get("command") or [])]
        self.api = {
            "Id": cid,
            "Name": "/" + self.api_name,
            "Config": {
                "Image": svc["image"],
                "Entrypoint": svc.get("entrypoint") or ["/bin/sh", "-ec"],
                "Cmd": cmd,
                "Env": self.api["Config"]["Env"],
                "StopTimeout": 25,
                "Labels": {
                    "com.docker.compose.project": recreate_api.PROJECT,
                    "com.docker.compose.service": "akmatori-api",
                    "com.docker.compose.config-hash": wanted,
                    **(svc.get("labels") or {}),
                },
                "Healthcheck": self.api["Config"]["Healthcheck"],
            },
            "HostConfig": {**self.api["HostConfig"], "PortBindings": {}},
            "Mounts": self.api["Mounts"],
            "NetworkSettings": {"Networks": nets},
            "State": {"Running": True, "StartedAt": "2026-12-30T18:00:00Z", "Health": {"Status": "healthy"}},
        }

    def exec(self, container_id, *command, timeout=15):
        if command[:2] == ("sh", "-ec"):
            if self.bad_secret and self.current_target == "target.json":
                raise recreate_api.Refuse("empty /secret/username")
            return ""
        url = command[-1]
        if container_id == self.other_containers[self.alertmanager_name]["Id"]:
            if self.bad_alert_ingress and self.current_target == "target.json":
                raise recreate_api.Refuse("alert ingress unreachable")
            return '{"status":"ok"}\n'
        if url.endswith("/health"):
            return '{"status":"ok"}\n'
        if url.endswith("/auth/setup-status"):
            if self.bad_setup and self.current_target == "target.json":
                return '{"setup_required":true,"setup_completed":false}\n'
            return '{"setup_required":false,"setup_completed":false}\n'
        raise AssertionError(f"unexpected exec: {command}")


class RecreateAkmatoriApiTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name) / "state"
        self.docker = FakeApiDocker()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(recreate_api, "Docker", return_value=self.docker), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = recreate_api.main([*argv, "--state", str(self.state)])
        return code, out.getvalue(), err.getvalue()

    def test_apply_repeat_force_check_and_back(self):
        old_id = self.docker.api["Id"]
        code, out, err = self.run_cli("apply")
        self.assertEqual(code, 0, err)
        self.assertIn("完成", out)
        self.assertIn("akmatori_budget_settle.py", out)
        self.assertNotEqual(self.docker.api["Id"], old_id)
        self.assertEqual(self.docker.up_calls, ["target.json"])
        self.assertIn("/secret/username", self.docker.api["Config"]["Cmd"][0])
        self.assertIn('$(cat /secret/username)', self.docker.api["Config"]["Cmd"][0])
        self.assertNotIn("$$(cat", self.docker.api["Config"]["Cmd"][0])

        target = json.loads((self.state / "target.json").read_text())
        self.assertNotIn("org.opencontainers.image.version", target["services"]["akmatori-api"].get("labels", {}))
        self.assertNotIn("maintainer", target["services"]["akmatori-api"].get("labels", {}))
        self.assertEqual(target["services"]["akmatori-api"]["labels"]["local.example.retention"], "protect")

        backup = json.loads((self.state / "backup.json").read_text())
        self.assertEqual(backup["container_id"], old_id)
        self.assertEqual((self.state / "backup.json").stat().st_mode & 0o777, 0o600)

        # 重复 apply：不再重建
        new_id = self.docker.api["Id"]
        code, out, err = self.run_cli("apply")
        self.assertEqual(code, 0, err)
        self.assertIn("不用重建", out)
        self.assertEqual(self.docker.api["Id"], new_id)

        # apply --force：强制重读凭据重建容器，备份仍保留最初容器
        code, out, err = self.run_cli("apply", "--force")
        self.assertEqual(code, 0, err)
        self.assertNotEqual(self.docker.api["Id"], new_id)
        self.assertEqual(json.loads((self.state / "backup.json").read_text())["container_id"], old_id)

        # check 通过
        code, out, err = self.run_cli("check")
        self.assertEqual(code, 0, err)
        self.assertIn("核对通过", out)

        # back 退回旧定义，$(cat /secret/password) 不被吃掉
        code, out, err = self.run_cli("back")
        self.assertEqual(code, 0, err)
        self.assertIn("已退回旧定义", out)
        self.assertNotIn("/secret/username", self.docker.api["Config"]["Cmd"][0])
        self.assertIn('export ADMIN_PASSWORD="$(cat /secret/password)"', self.docker.api["Config"]["Cmd"][0])

    def test_automatic_rollback_on_failure(self):
        for label, attr in (
            ("unhealthy", "fail_up"),
            ("bad_secret", "bad_secret"),
            ("bad_setup", "bad_setup"),
            ("bad_alert_ingress", "bad_alert_ingress"),
        ):
            with self.subTest(label):
                self.setUp()
                old_id = self.docker.api["Id"]
                setattr(self.docker, attr, True)
                code, _, err = self.run_cli("apply")
                self.assertEqual(code, 1)
                self.assertIn("已退回旧定义", err)
                self.assertNotIn("/secret/username", self.docker.api["Config"]["Cmd"][0])
                self.assertEqual(json.loads((self.state / "backup.json").read_text())["container_id"], old_id)


if __name__ == "__main__":
    unittest.main()
