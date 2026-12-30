import hashlib
import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tests import scan_private as scan

# 假样本在运行时拼出来，免得这个文件自己被扫中。
SAMPLES = {
    "私钥或证书": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "令牌": "Authorization: " + "Bearer " + "abcDEF0123456798xyz",
    "口令": "pass" + "word: " + "correct-horse-battery",
    "IP 地址": "listen " + "10." + "250.0.3:80",
    "个人目录": "/Us" + "ers/someone/file",
    "邮箱": "someone" + "@" + "mail.invalid",
    "UUID": "0a1b2c3d-" + "0000-4000-8000-" + "0123456798ab",
    "长编号": "0123456798abcdef" * 4,
    "协作编号": "msg_" + "0123456798ab",
}


class ScanTest(unittest.TestCase):
    def test_only_verified_file_digests_are_identified_as_hashes(self):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            path = Path(folder) / "entry"
            path.write_bytes(b"content")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            (path.parent / "index").write_text(digest)
            self.assertEqual(scan.main(["--no-exceptions", folder]), 0)
            terms = path.parent / "terms"
            terms.write_text(digest)
            self.assertEqual(scan.main(["--extra-terms-file", str(terms), folder]), 1)
            terms.unlink()
            path.write_bytes(b"modified")
            self.assertEqual(scan.main(["--no-exceptions", folder]), 1)

    def kinds(self, text, account=None):
        return {kind for _, kind, _ in scan.scan_text(text, account)}

    def test_each_kind_is_caught(self):
        for kind, sample in SAMPLES.items():
            with self.subTest(kind):
                self.assertIn(kind, self.kinds(sample))
        self.assertEqual(set(SAMPLES), set(scan.PATTERNS))

    def test_account_name_is_caught_in_any_case(self):
        account = scan.account_pattern("somebody")
        self.assertIn("个人账号", self.kinds("SomebodyCompute/x", account))
        self.assertIsNone(scan.account_pattern("root"))

    def test_only_exact_github_noreply_domain_is_public(self):
        self.assertEqual(self.kinds("12345+demo@users.noreply.github.com"), set())
        for domain in ("host.local", "gmail.com", "github.com",
                       "other.users.noreply.github.com", "users.noreply.github.com.invalid"):
            with self.subTest(domain=domain):
                self.assertIn("邮箱", self.kinds("user@" + domain))

    def test_account_variants(self):
        for login in ("janedoe", "Jane.Doe", "jane_doe", "Jane Doe"):
            account = scan.account_pattern(login)
            for value in ("JaneDoe", "jane.doe", "Jane Doe", "jane-doe", "JaneDoeLaptop"):
                with self.subTest(login=login, value=value):
                    self.assertIn("个人账号", self.kinds(value, account))
            self.assertNotIn("个人账号", self.kinds("xjane does", account))

    def test_account_fallback_with_generic_or_missing_getuser(self):
        env = {"USER": "dummyhandle", "LOGNAME": "runner", "HOME": "/ho" + "me/jane.doe"}
        with patch.dict(os.environ, env, clear=True), patch.object(scan.getpass, "getuser") as getuser:
            getuser.return_value = "runner"
            self.assertIn("个人账号", self.kinds("Jane Doe", scan.account_pattern()))
            getuser.side_effect = KeyError
            self.assertIn("个人账号", self.kinds("DummyHandle", scan.account_pattern()))
            self.assertEqual(self.kinds("runner", scan.account_pattern()), set())

    def test_private_addresses_and_escaped_dots(self):
        for address in ("10." + "250.0.3", "172." + "16.1.2", "192." + "168.2.1", "100." + "64.0.1"):
            for separator in (".", r"\.", r"\\."):
                value = address.replace(".", separator)
                self.assertEqual(scan.scan_text(value + ":80"), [(1, "IP 地址", value)])
        for address in ("127.0.0.1", "192.0.2.55", "198.51.100.6", "203.0.113.9", "10.250.0.999"):
            for separator in (".", r"\."):
                self.assertEqual(self.kinds(address.replace(".", separator)), set())

    def test_ula_only(self):
        for address in ("fc00" + "::1", "FDab" + ":1234::a", "fd7a" + ":115c:a1e0::/48"):
            self.assertIn("IP 地址", self.kinds(address))
        for address in ("::1", "::", "2001:db8::1", "fe80::abcd", "fd12" + ":::1"):
            self.assertEqual(self.kinds(address), set())

    def test_home_paths(self):
        for prefix in ("~/", "$HOME/", "$" + "{HOME}/"):
            for folder in ("Documents", "Projects", "Developer", "Desktop"):
                self.assertIn("个人目录", self.kinds(prefix + folder + "/dummy/file"))
        for tail in ('"Documents/project"', "'Documents' / 'project'", '"Code/repo"'):
            self.assertIn("个人目录", self.kinds("Path.home() / " + tail))
        self.assertIn("个人目录", self.kinds("/ho" + "me/janedoe/repo"))
        for value in ("~/.cache/tool", "$HOME/.config/app", "/home/agent/work", "/home/submituser/bin"):
            self.assertEqual(self.kinds(value), set())

    def test_password_value_includes_special_characters(self):
        key = "pass" + "word"
        for value in ('"my!secret!pass123"', "'@$x#%&*()'", "a!@#$%^&*()123", '"a b,c;d:e"', "foo!1234"):
            assignment = f"{key} = {value}"
            self.assertEqual(scan.scan_text(assignment), [(1, "口令", assignment)])

    def test_basic_url_and_prefixed_credentials(self):
        basic = "Authorization: " + "Basic " + "YToyMw=="
        self.assertIn("令牌", self.kinds(basic))
        self.assertIn("令牌", self.kinds(basic.lower()))
        for scheme in ("https", "postgres", "db+tcp"):
            url = scheme + "://" + "dummy:p%40ss" + "@db.invalid/table"
            self.assertIn("口令", self.kinds(url))
        for prefix in ("github_pat_", "glpat-", "tskey-", "xoxe-", "ghp_", "xoxb-"):
            self.assertIn("令牌", self.kinds(prefix + "Fake_123456798abcdef"))

    def test_normal_config_is_quiet(self):
        for line in (
            "PROXY_IMAGE=library/nginx:alpine@sha256:" + "ab" * 32,
            "POSTGRES_PASSWORD_FILE: /dbkey/password",
            "SEC_PASSWORD_DIRECTORY = /etc/condor/passwords.d",
            "resolver 127.0.0.11 valid=10s;",
            "listen 192.0.2.10:9091",
            "ALLOW_DAEMON = demo@compute.internal, dummy@example.net",
            "credentials_file: /alerts/dummy.bearer",
            "http://127.0.0.1:@@PORT_NAME@@/status",
            "postgres://dummy@localhost/db",
            "pass" + "word: " + '"$' + '{PASSWORD_ENV}"',
            "pass" + "word = " + "$DUMMY_PASSWORD",
            "token = decode_claim(raw_bytes, site, begin, expires)",
            "old_token=previous.get('renewal_anchor')",
        ):
            with self.subTest(line):
                self.assertEqual(self.kinds(line), set())

    def test_output_never_contains_the_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "acceptance.log"
            path.write_text(SAMPLES["口令"], encoding="utf-8")
            found = scan.scan(scan.tree_files([folder]))
        self.assertEqual(len(found), 1)
        self.assertNotIn("correct-horse", repr(found))

    def test_missing_exceptions_file_defaults_to_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(scan.load_exceptions(Path(folder) / "missing.txt"), set())

    def test_repository_is_clean(self):
        files = scan.repo_files()
        if not (scan.ROOT / "runtime").exists():
            public_configs = ("config/single-host/", "config/dual-host-example/")
            files = ((n, t) for n, t in files if not n.startswith("config/") or n.startswith(public_configs))
        found = scan.scan(files, scan.load_exceptions(), scan.account_pattern())
        self.assertEqual(found, [])


class CommandTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.terms = self.folder / "terms.txt"
        self.target = self.folder / "input.txt"
        # 不继承开发机身份、词表或 Git 配置。临时 Git 仓库也只使用虚构身份。
        env = {"PATH": os.environ["PATH"], "HOME": folder.name, "USER": "runner",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        environ = patch.dict(os.environ, env, clear=True)
        environ.start()
        self.addCleanup(environ.stop)

    def run_scan(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                code = scan.main(list(map(str, args)))
            except SystemExit as error:
                code = error.code
        return code, stdout.getvalue(), stderr.getvalue()

    def test_external_terms_literal_regex_comments_and_precedence(self):
        self.terms.write_text("  # ignored\n\n Acme.Corp \nre: project-\\d+\ndummyhandle\n", encoding="utf-8")
        self.target.write_text("ignored AcmeXCorp\nACME.CORP\nProject-42 DummyHandle\n", encoding="utf-8")
        os.environ["SCAN_PRIVATE_EXTRA_TERMS_FILE"] = str(self.terms)
        code, out, err = self.run_scan(self.target)
        self.assertEqual(code, 1)
        self.assertEqual(out.count("外部敏感词"), 3)
        for line, value in [(2, "ACME.CORP"), (3, "Project-42"), (3, "DummyHandle")]:
            self.assertIn(f":{line}\t外部敏感词\t{scan.fingerprint(value)}", out)
            self.assertNotIn(value, out + err)
        override = self.folder / "override.txt"
        override.write_text("Unrelated\n", encoding="utf-8")
        self.assertEqual(self.run_scan("--extra-terms-file", override, self.target)[0], 0)

    def test_bad_external_terms_fail_closed_without_disclosing_them(self):
        self.target.write_text("plain", encoding="utf-8")
        self.assertEqual(self.run_scan("--extra-terms-file", self.terms, self.target)[0], 2)
        for bad in ("re:AcmeCorp[", "re:"):
            self.terms.write_text("# comment\n" + bad, encoding="utf-8")
            code, out, err = self.run_scan("--extra-terms-file", self.terms, self.target)
            self.assertEqual(code, 2)
            self.assertIn("第 2 行", err)
            self.assertNotIn("AcmeCorp", out + err)

    def test_invalid_scope_cannot_pass_the_gate(self):
        for args in (("--no-exceptions", self.target), ("--no-metadata",), ("--history", self.folder)):
            with self.subTest(args=args):
                self.assertEqual(self.run_scan(*args)[0], 2)

    def test_strict_and_explicit_targets_never_load_exceptions(self):
        value = SAMPLES["口令"]
        self.target.write_text(value, encoding="utf-8")
        allowed = {(str(self.target), "口令", scan.fingerprint(value))}
        with patch.object(scan, "repo_files", return_value=[(str(self.target), value)]), \
                patch.object(scan, "load_exceptions", return_value=allowed) as load:
            code, out, err = self.run_scan()
            self.assertEqual((code, out), (0, ""))
            self.assertIn("忽略 1 处", err)
            load.reset_mock()
            for args in (("--no-exceptions",), (self.target,)):
                code, out, err = self.run_scan(*args)
                self.assertEqual(code, 1)
                self.assertIn(scan.fingerprint(value), out)
                self.assertNotIn("correct-horse", out + err)
            load.assert_not_called()

    def test_no_exceptions_with_external_artifact_directories(self):
        # 清空环境后仍用测试启动时可写的临时目录，产物与模拟 HOME 分开。
        self.assertTrue({"TMPDIR", "TEMP", "TMP"}.isdisjoint(os.environ))
        with tempfile.TemporaryDirectory(dir=self.folder.parent) as external:
            smoke_out = Path(external) / "smoke-out"
            render_out = Path(external) / "render-out"
            (smoke_out / "logs").mkdir(parents=True)
            (render_out / "node-b").mkdir(parents=True)
            (smoke_out / "logs" / "stdout.txt").write_text("cleanup=passed\n", encoding="utf-8")
            (render_out / "node-b" / "ep.conf").write_text("listen 192.0.2.20:9091\n", encoding="utf-8")
            code, out, err = self.run_scan("--no-exceptions", smoke_out, render_out)
            self.assertEqual((code, out), (0, ""))
            self.assertIn("命中 0 处", err)

            (render_out / "node-b" / "ep.conf").write_text(SAMPLES["IP 地址"] + "\n", encoding="utf-8")
            code, out, err = self.run_scan("--no-exceptions", smoke_out, render_out)
            self.assertEqual(code, 1)
            self.assertIn("ep.conf:1\tIP 地址", out)
            self.assertNotIn("250.0.3", out + err)

    def test_sensitive_binary_suffixes_only_when_body_skipped(self):
        suffixes = (".sqlite", ".sqlite3", ".DB", ".key", ".pem", ".p12", ".pfx", ".bundle", ".tar.gz")
        for suffix in suffixes + (".png",):
            (self.folder / ("fixture" + suffix)).write_bytes(b"\0dummy")
        (self.folder / "text.pem").write_text(SAMPLES["私钥或证书"], encoding="utf-8")
        code, out, _ = self.run_scan(self.folder)
        self.assertEqual(code, 1)
        self.assertEqual(out.count("敏感二进制文件"), len(suffixes))
        self.assertEqual(out.count(scan.fingerprint(b"\0dummy")), len(suffixes))
        self.assertIn("text.pem:1\t私钥或证书", out)
        self.assertNotIn(".png", out)

    def test_binary_exception_does_not_match_new_contents(self):
        path = self.folder / "fixture.db"
        path.write_bytes(b"\0old")
        name, _, kind, digest = scan.scan(scan.tree_files([path]))[0]
        allowed = {(name, kind, digest)}
        self.assertEqual(scan.scan(scan.tree_files([path]), allowed), [])
        path.write_bytes(b"\0new")
        self.assertEqual(scan.scan(scan.tree_files([path]), allowed),
                         [(name, 0, kind, scan.fingerprint(b"\0new"))])

    def test_history_batches_blobs_and_scans_commit_and_tag_metadata(self):
        repo = self.folder / "repo"
        repo.mkdir()

        def git(*args):
            subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

        os.environ.update(GIT_AUTHOR_NAME="Jane Doe", GIT_AUTHOR_EMAIL="author" + "@host.local",
                          GIT_COMMITTER_NAME="Dummy Editor", GIT_COMMITTER_EMAIL="editor" + "@host.local")
        git("init", "-q")
        old = repo / "old file.txt"
        old.write_text("plain\nAcmeCorp", encoding="utf-8")
        binary = repo / "backup.db"
        binary.write_bytes(b"\0dummy\n")
        git("add", ".")
        git("commit", "-m", "Synthetic subject", "-m", "Project-42")
        os.environ.update(GIT_COMMITTER_NAME="Dummy Tagger", GIT_COMMITTER_EMAIL="tagger" + "@host.local")
        git("tag", "-a", "v1", "-m", "Project-99")
        # 旧提交只剩标签可达，当前树没有敏感内容。
        old.write_text("plain", encoding="utf-8")
        binary.unlink()
        os.environ.update(GIT_AUTHOR_NAME="Demo", GIT_AUTHOR_EMAIL="demo@example.org",
                          GIT_COMMITTER_NAME="Demo", GIT_COMMITTER_EMAIL="demo@example.org")
        git("commit", "--amend", "-a", "--reset-author", "-m", "plain")
        self.terms.write_text("Jane Doe\nDummy Editor\nDummy Tagger\nAcmeCorp\nre:Project-\\d+\n", encoding="utf-8")
        args = ("--history", "--no-exceptions", "--extra-terms-file", self.terms)
        with patch.object(scan, "ROOT", repo), patch.object(scan, "load_exceptions") as load:
            with patch.object(subprocess, "Popen", wraps=subprocess.Popen) as popen:
                code, out, err = self.run_scan(*args)
            git_calls = [call.args[0] for call in popen.call_args_list]
            self.assertEqual([cmd[3:] for cmd in git_calls if "cat-file" in cmd], [["cat-file", "--batch"]])
            self.assertEqual(code, 1)
            self.assertIn("old file.txt:2\t外部敏感词", out)
            self.assertIn("backup.db:0\t敏感二进制文件", out)
            self.assertEqual(out.count("邮箱"), 3)
            self.assertNotIn("长编号", out)
            for kind, values in (("commit", ("Jane Doe", "Dummy Editor", "Project-42")),
                                 ("tag", ("Dummy Tagger", "Project-99"))):
                for value in values:
                    digest = scan.fingerprint(value)
                    self.assertRegex(out, rf"{kind}:[0-9a-f]+:\d+\t外部敏感词\t{digest}")
                    self.assertNotIn(value, out + err)
            self.assertNotIn("host.local", out + err)
            code, blobs, _ = self.run_scan(*args, "--no-metadata")
            self.assertEqual(code, 1)
            self.assertEqual(len(blobs.splitlines()), 2)
            self.assertIn("old file.txt:2", blobs)
            self.assertIn("backup.db:0", blobs)
            load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
