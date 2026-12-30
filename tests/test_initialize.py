"""在临时目录里跑首次初始化脚本。"""
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "init" / "initialize.sh"
FOLDERS = {
    "scheduler": ["pool", "metrics"],
    "monitoring": ["grafana-key"],
    "operations": ["dbkey", "pg-data", "admin", "ak"],
    "proxy": ["web-auth"],
}
SECRETS = {
    "scheduler": ["pool/POOL"], "monitoring": ["grafana-key/password"],
    "operations": ["dbkey/password", "admin/password"], "proxy": ["web-auth/password"],
}


class InitializeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in sum(FOLDERS.values(), []):
            (self.root / name).mkdir()

    def run_script(self, module):
        return subprocess.run(["/bin/sh", str(SCRIPT), module], capture_output=True, text=True,
                              env={"PATH": "/usr/bin:/bin", "INIT_ROOT": str(self.root)})

    def secrets(self):
        return {path.relative_to(self.root).as_posix(): path.read_text()
                for path in self.root.rglob("*") if path.name in ("password", "POOL")}

    def test_each_module_makes_only_its_own_secrets(self):
        for module, expected in SECRETS.items():
            before = set(self.secrets())
            done = self.run_script(module)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(set(self.secrets()) - before, set(expected))
        values = list(self.secrets().values())
        self.assertEqual(len(values), len(set(values)), "两处用了同一个口令")
        self.assertTrue(all(len(value) == 64 for value in values))

    def test_running_again_changes_nothing(self):
        for module in FOLDERS:
            self.run_script(module)
        before = self.secrets()
        for module in FOLDERS:
            self.assertEqual(self.run_script(module).returncode, 0)
        self.assertEqual(self.secrets(), before)

    def test_half_written_secret_is_replaced(self):
        """断电留下的半成品只会是 .new 文件，正式文件要么没有，要么完整。"""
        (self.root / "pool" / "POOL.new").write_text("half")
        self.assertEqual(self.run_script("scheduler").returncode, 0)
        self.assertEqual(len((self.root / "pool" / "POOL").read_text()), 64)

    def test_interrupted_operations_keeps_the_first_password(self):
        (self.root / "dbkey" / "password").write_text("a" * 64)
        self.assertEqual(self.run_script("operations").returncode, 0)
        self.assertEqual((self.root / "dbkey" / "password").read_text(), "a" * 64)

    def refused(self, module):
        before = {path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        done = self.run_script(module)
        self.assertEqual(done.returncode, 1)
        self.assertIn("agent-infra：", done.stderr)
        self.assertEqual({path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}, before)

    def test_existing_database_needs_both_passwords(self):
        (self.root / "pg-data" / "PG_VERSION").write_text("16\n")
        self.refused("operations")
        for name in ("dbkey", "admin"):
            (self.root / name / "password").write_text("a" * 64)
            self.refused("operations")
            (self.root / name / "password").unlink()

    def test_password_alone_is_refused_and_final_rename_recovers(self):
        self.assertEqual(self.run_script("proxy").returncode, 0)
        folder = self.root / "web-auth"
        password = (folder / "password").read_text()
        kept = (folder / "users").read_bytes()
        self.assertEqual(kept.decode(), "admin:{PLAIN}" + password + "\n")
        (folder / "users").unlink()
        self.refused("proxy")
        (folder / "users.new").write_bytes(kept)
        self.assertEqual(self.run_script("proxy").returncode, 0)
        self.assertEqual((folder / "users").read_bytes(), kept)

    def test_custom_web_auth_is_authoritative_even_with_stale_password(self):
        folder = self.root / "web-auth"
        for users in ("admin:{PLAIN}" + "b" * 64, "other:{PLAIN}custom", "other:{SHA}example"):
            (folder / "password").write_text("a" * 64)
            (folder / "users").touch()
            (folder / "users").chmod(0o600)
            (folder / "users").write_text(users + "\n")
            self.assertEqual(self.run_script("proxy").returncode, 0)
            self.assertEqual((folder / "users").read_text(), users + "\n")
            self.assertEqual((folder / "password").read_text(), "a" * 64)

    def test_custom_hashed_web_auth_users_survives_without_password_file(self):
        """运行时切换为哈希版 users（移除明文 password）后，重复初始化保留原账号与哈希，不报错不重置。"""
        folder = self.root / "web-auth"
        custom_users = "operator:$2y$05$" + "a" * 53 + "\n"
        (folder / "users").write_text(custom_users)
        (folder / "users").chmod(0o600)
        for _ in range(2):
            done = self.run_script("proxy")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual((folder / "users").read_text(), custom_users)
            self.assertFalse((folder / "password").exists())
            self.assertEqual((folder / "users").stat().st_mode & 0o777, 0o444)

        # 缺少凭据字段时必须拒绝
        (folder / "users").chmod(0o600)
        (folder / "users").write_text("operator:\n")
        self.refused("proxy")

    def test_custom_operations_username_and_password_survive(self):
        """admin 卷里的自定义 username 与自定义长度 password 在停机升级重跑初始化时原样保留，空 username 则拒绝。"""
        (self.root / "pg-data" / "PG_VERSION").write_text("16\n")
        (self.root / "dbkey" / "password").write_text("d" * 64)
        (self.root / "admin" / "password").write_text("custom-pw")
        (self.root / "admin" / "username").write_text("operator")
        for _ in range(2):
            done = self.run_script("operations")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual((self.root / "admin" / "password").read_text(), "custom-pw")
            self.assertEqual((self.root / "admin" / "username").read_text(), "operator")
            self.assertEqual((self.root / "admin" / "password").stat().st_mode & 0o777, 0o600)
            self.assertEqual((self.root / "admin" / "username").stat().st_mode & 0o777, 0o600)

        (self.root / "admin" / "username").write_text("")
        self.refused("operations")

    def test_nothing_secret_is_printed(self):
        for module in FOLDERS:
            done = self.run_script(module)
            for value in self.secrets().values():
                self.assertNotIn(value, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
