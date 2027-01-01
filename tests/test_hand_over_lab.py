"""用假的 Docker 和打包命令验证交接台架的起停。"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parent / "acceptance/hand_over/lab.sh"
TOOL = r'''#!/bin/sh
set -eu
tool=$(basename "$0")
if [ "$tool" = docker ]; then
  [ "$1" = --host ] && [ "$2" = "$DOCKER" ] || exit 2
  shift 2
fi
printf '%s %s\n' "$tool" "$*" >> "$FIXTURE/log"
case "$tool $1" in
  "docker info") echo fixture-engine;;
  "docker ps")
    name=${4#name=^hand-over-trial-}
    name=${name%?}
    if grep -qx "$name" "$FIXTURE/containers"; then printf 'id-%s\n' "$name"; fi
    ;;
  "docker rm") [ "$#" -ge 4 ];;
  "docker image") echo sha256:fixture;;
  "docker cp"|"docker exec")
    case "$2" in -|-i) cat > /dev/null;; esac
    ;;
  "openssl rand") echo fixture;;
esac
'''


class HandOverLabTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.fixture = Path(folder.name)
        home, box, tools = (self.fixture / name for name in ("home", "box", "tools"))
        for path in (home, box, tools):
            path.mkdir()
        for name in ("docker", "tar", "git", "openssl"):
            script = tools / name
            script.write_text(TOOL, encoding="utf-8")
            script.chmod(0o755)
        (box / "engine.id").write_text("fixture-engine\n", encoding="utf-8")
        self.env = {"HOME": str(home), "BOX": str(box), "PATH": f"{tools}:{os.environ.get('PATH', os.defpath)}",
                    "DOCKER": f"unix://{home}/.colima/infra-accept/docker.sock", "FIXTURE": str(self.fixture)}

    def lab(self, *args):
        log = self.fixture / "log"
        log.write_text("", encoding="utf-8")
        result = subprocess.run(["/bin/sh", str(SCRIPT), *args], env=self.env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return log.read_text(encoding="utf-8").splitlines()

    def test_both_archives_sent_to_the_test_machine_exclude_mac_metadata(self):
        log = self.lab("start", "revision", "runner", "takt", "platform-image", "mysql-image", "sql")
        self.assertEqual([line for line in log if line.startswith("tar ")], [
            f"tar --no-xattrs --no-mac-metadata -C {SCRIPT.parent} -cf - stand_in.py trial_platform.py prepare.py steps.py",
            "tar --no-xattrs --no-mac-metadata -C sql -cf - add-mac-slot.sql remove-mac-slot.sql",
        ])
        self.assertIn("docker cp - hand-over-trial-mac:/lab", log)
        self.assertIn("docker cp - hand-over-trial-mac:/lab/slot", log)

    def test_stopping_skips_missing_platform_containers(self):
        for names in (("mac", "node-b"), ("mysql", "mac", "node-b"),
                      ("platform", "mac", "node-b"), ("platform", "mysql", "mac", "node-b")):
            with self.subTest(names=names):
                (self.fixture / "containers").write_text("\n".join(names) + "\n", encoding="utf-8")
                log = self.lab("stop")
                self.assertEqual([line for line in log if line.startswith("docker rm ")],
                                 [f"docker rm -f -v id-{name}" for name in names])
                self.assertEqual(log[-1], "docker network rm hand-over-trial")


if __name__ == "__main__":
    unittest.main()
