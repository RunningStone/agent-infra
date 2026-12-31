import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from integration import cutover_plan, resident, sites
from integration.render import PLACEHOLDER, ROOT, read_env

REAL = json.loads((ROOT / resident.FOLDER / "manifest.json").read_text(encoding="utf-8"))


class RepositoryTest(unittest.TestCase):
    """仓库里真的清单：不需要私有文件就能查的几条。"""

    def test_site_preserves_signed_numbers_and_existing_private_key_names(self):
        raw = 'start = int("@@BATCH_EPOCH@@")\nsha = "@@SHORT_POLICY_CONFIG_SHA@@"'
        values = {"BATCH_EPOCH": "100", "SHORT_POLICY_CONFIG_SHA_KEY": "PRIOR_POLICY_SHA"}
        self.assertEqual(sites.runtime_source(raw, values), 'start = 100\nsha = "@@PRIOR_POLICY_SHA@@"')
        self.assertEqual(sites.runtime_source(raw, {"BATCH_EPOCH": "100"}),
                         'start = 100\nsha = "@@SHORT_POLICY_CONFIG_SHA@@"')
        self.assertEqual(sites.runtime_source('int("@@MAC_OPERATOR_UID@@")', {"MAC_OPERATOR_UID": "1001"}), "1001")

    def test_rejects_malformed_literal_and_identifiers(self):
        for override in ({"BATCH_EPOCH": "01"}, {"BATCH_EPOCH": "1+2"}, {"RUNTIME_SOLVER_KEY": "not-a-symbol"},
                         {"SHORT_POLICY_CONFIG_SHA_KEY": "MISSING@@"}):
            with self.subTest(override=override), self.assertRaises(resident.Refuse):
                sites.runtime_source('int("@@BATCH_EPOCH@@")', {"BATCH_EPOCH": "0", **override})
        for uid in ("", "0", "-1", "01", "1+2", "4294967295"):
            with self.subTest(uid=uid), self.assertRaises(resident.Refuse):
                sites.runtime_source('int("@@MAC_OPERATOR_UID@@")', {"MAC_OPERATOR_UID": uid})

    def test_every_name_used_is_explained_in_the_example(self):
        plan = self.plan()
        known = set(plan.values) | set(REAL["pins"])
        used = {name for source in plan.sources.values()
                for name in PLACEHOLDER.findall(source.read_text())}
        self.assertFalse(used - known)

    def plan(self, **overrides):
        with tempfile.TemporaryDirectory() as folder:
            private = Path(folder) / "private.env"
            names = read_env(ROOT / resident.FOLDER / "private.env.example")
            values = {name: f"{'/v/' if name.endswith(('_HOME', '_OUTPUTS')) else 'v-'}{name.lower()}" for name in names}
            values.update(overrides)
            private.write_text("".join(f"{name}={value}\n" for name, value in values.items()), encoding="utf-8")
            os.chmod(private, 0o600)
            return resident.Plan(private, {})

    def test_proxy_state_is_outside_all_mac_manifest_targets(self):
        for module_name, rel_script in (
            ("proxy_recreate", "runtime/proxy/recreate.py"),
            ("akmatori_api_recreate", "runtime/operations/recreate_api.py"),
            ("akmatori_install", "runtime/akmatori-relay/install.py"),
        ):
            script = ROOT / rel_script
            spec = importlib.util.spec_from_file_location(module_name, script)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            relative_state = (mod.SiteContext().default_state if module_name == "proxy_recreate" else mod.DEFAULT_STATE).relative_to(Path.home())
            support = Path("Library/Application Support")
            overrides = {"COMPUTE": relative_state.relative_to(support).parts[0]} if relative_state.is_relative_to(support) else {}
            plan = self.plan(**overrides)
            home_key = "NODE_A_HOME" if "NODE_A_HOME" in plan.values else "MAC_HOME"
            state = Path(plan.values[home_key]) / relative_state
            for name, place in plan.entries.items():
                if place["host"] in ("mac", "node-a"):
                    with self.subTest(script=rel_script, place=name):
                        self.assertFalse(state.is_relative_to(Path(plan.target[name])), state)

    def test_akmatori_relay_does_not_change_install_or_check_counts(self):
        plan = self.plan()
        entry = plan.entries["akmatori-relay"]
        self.assertEqual((entry["host"], entry["inside"], entry["install"], entry["check"]),
                         ("mac", "colima", False, False))
        self.assertEqual((len(plan.places), len(plan.rows), len(plan.looked)), (33, 389, 1))
        self.assertNotIn("akmatori-relay", {r["place"] for r in plan.rows})
        self.assertNotIn("akmatori-relay", {r["place"] for r in plan.looked})

    def test_the_real_list_and_the_real_steps_fit_together(self):
        """用假的私有值把真清单整套生成一遍，再过一遍安装程序对步骤的检查。"""
        plan = self.plan()
        steps = json.loads(cutover_plan.STEPS.read_text(encoding="utf-8"))
        cutover_plan.schedule(steps, plan.places, plan.rows + plan.removed, {**plan.values, "GO": "msg_example"})
        self.assertTrue(plan.looked)
        self.assertFalse({row["place"] for row in plan.looked} & set(plan.places))

    def test_development_seat_unit_is_compared_with_the_release(self):
        plan = self.plan()
        row, = [r for r in plan.rows if r["place"] == "dev-site-units" and r["path"] == "lf-dev-seat.service"]
        self.assertEqual((row["host"], row["target"], row["mode"]),
                         ("nodeb", f"{plan.values['NODEB_HOME']}/.config/systemd/user/lf-dev-seat.service", "0644"))
        self.assertEqual(row["sha256"], resident.digest(plan.content("dev-site-units/lf-dev-seat.service")))

    def test_renewal_and_supervisor_use_distinct_sources(self):
        plan = self.plan()
        for name in ("long_notices.py", "peers.py"):
            for place, directory in (("renewal", "renewal"), ("supervisor", "shared")):
                key = f"{place}/{name}"
                source = ROOT / "runtime/resident" / directory / name
                self.assertEqual(plan.sources[key], source)
                self.assertEqual(plan.content(key), plan.fill(source.read_text(), key).encode())
            self.assertNotEqual(plan.content(f"renewal/{name}"), plan.content(f"supervisor/{name}"))

    def test_platform_runtime_asset_digests_match_the_installed_switch(self):
        plan = self.plan()
        slot = ROOT / "config/dual-host-example/dev-slot"
        routing = json.loads((slot / "platform/routing.json").read_text())
        switch = slot / "switch"
        manifest = {name: sha for sha, name in (line.split(maxsplit=1) for line in (switch / "MANIFEST.sha256").read_text().splitlines())}
        for name in ("hook.py", "takt/SKILL.md"):
            with self.subTest(asset=name):
                installed = f"agent/{name}"
                self.assertEqual(routing["runtimeAssets"]["sha256"][name], manifest[installed])
                self.assertEqual(manifest[installed], resident.digest(plan.content("dev-slot-switch/" + installed)))

    def test_baseline_holds_only_digests_of_known_places(self):
        for key, value in REAL["baseline"].items():
            self.assertRegex(value, r"\Asha256:[0-9a-f]{64}\Z")
            self.assertIn(key.split("/", 1)[0], REAL["places"])

    def test_resident_metrics_bytes_do_not_change_with_renewal_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder).resolve()
            private = base / "private.env"
            names = read_env(ROOT / resident.FOLDER / "private.env.example")
            private.write_text("".join(f"{name}={'/v/' if name.endswith(('_HOME', '_OUTPUTS')) else 'v-'}{name.lower()}\n"
                                       for name in names), encoding="utf-8")
            os.chmod(private, 0o600)
            renewal_base = "/v/Library/Application Support/v-compute/overlays/controller-overlay/production-20261228/retry-02"
            out16, out17 = base / "out-r16", base / "out-r17"
            with mock.patch.object(resident, "version", return_value=("0" * 40, None)):
                for out, folder_name in ((out16, "a2-controller-r16"), (out17, "a2-controller-r17")):
                    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                        code = resident.main(["render", "--private", str(private), "--out", str(out),
                                              "--place", f"renewal={renewal_base}/{folder_name}/release"])
                    self.assertEqual(code, 0)
            self.assertEqual((out16 / "health/resident_metrics.py").read_bytes(),
                             (out17 / "health/resident_metrics.py").read_bytes())
            plist = "reboot-agent/local.v-account.agent-infra.identity-window.plist"
            self.assertNotEqual((out16 / plist).read_bytes(), (out17 / plist).read_bytes())


class ResidentTest(unittest.TestCase):
    """小仓库加一台假的 Mac，两条命令真跑。"""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.repo, self.home = self.base / "repo", self.base / "home"
        patch = mock.patch.object(resident, "ROOT", self.repo)
        patch.start()
        self.addCleanup(patch.stop)
        self.private = self.base / "private.env"
        self.private.write_text(f"MAC_HOME={self.home}\nNODEB_HOME=/home/agent\nNODEB_SSH=agent@example\nWHO=someone\n", encoding="utf-8")
        os.chmod(self.private, 0o600)
        self.manifest = {
            "places": {"code": "~/code", "old": {"from": f"{resident.FOLDER}/old", "to": "~/old", "host": "mac"},
                       "picked": {"files": {"a/tool.py": "integration/tool.py"}, "to": "~/picked", "host": "mac",
                                  "mode": "0600", "dir_mode": "0700"}},
            "shared": {"both.py": ["code/both.py", "old/both.py"]},
            "pins": {"PIN_BOTH": "code/both.py"},
            "modes": {"code": "0400", "code/run.py": "0500"},
            "ignore": ["code/run-*"],
            "baseline": {}}
        self.put("code/run.py", "who = '@@WHO@@'\nboth = '@@PIN_BOTH@@'\nhome = '@@PLACE_OLD@@'\n")
        self.put("shared/both.py", "same = 1\n")
        self.put("old/one.txt", "old\n")
        self.put("../../../integration/tool.py", "tool\n")
        self.save()
        for name, text in (("code/run.py", self.filled(self.home / "old")), ("code/both.py", "same = 1\n"),
                           ("old/both.py", "same = 1\n"), ("old/one.txt", "old\n")):
            path = self.home / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            path.chmod(0o500 if name.endswith("run.py") else 0o400 if name.startswith("code") else 0o644)
            self.manifest["baseline"][name] = resident.digest(text.encode())
        self.save()

    def filled(self, old):
        return f"who = 'someone'\nboth = '{resident.digest(b'same = 1' + bytes([10]))[7:]}'\nhome = '{old}'\n"

    def put(self, name, text):
        path = Path(os.path.normpath(self.repo / resident.FOLDER / name))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def git(self, *words):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *words],
                       check=True, capture_output=True)

    def save(self, commit=True):
        self.put("manifest.json", json.dumps(self.manifest))
        if not (self.repo / ".git").exists():
            self.git("init", "-q")
        if commit:
            self.git("add", "-A")
            self.git("commit", "-q", "--allow-empty", "-m", "x")

    def call(self, *words):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as said:
            code = resident.main([words[0], "--private", str(self.private), *words[1:]])
        self.said = out.getvalue() + said.getvalue()
        return code

    def check(self, against, *words):
        return self.call("check", "--against", against, "--host", "mac", *words)

    def test_seat_unit_check_reads_both_release_bytes_and_loaded_systemd_settings(self):
        name = "lf-dev-seat.service"
        path = self.home / ".config/systemd/user" / name
        self.manifest["seat_unit_place"] = "dev-site-units"
        self.manifest["places"]["dev-site-units"] = {"to": str(path.parent), "host": "nodeb", "mode": "0644"}
        text = "[Service]\nType=exec\n"
        self.put("dev-site-units/" + name, text)
        self.save()
        self.change(".config/systemd/user/" + name, text)
        path.chmod(0o644)
        loaded = dict(LoadState="loaded", FragmentPath=str(path), NeedDaemonReload="no", CPUAffinity="", CPUAffinityFromNUMA="no")

        def ask(host, program, values, **given):
            self.assertEqual(host, "nodeb")
            return program(**given) if program is resident.survey else loaded

        command = ["check", "--against", "release", "--host", "nodeb", "--seat-unit"]
        with mock.patch.object(resident, "ask", side_effect=ask), mock.patch.object(resident, "version", return_value=("c" * 40, "v2.2.8")):
            self.assertEqual(self.call(*command), 0, self.said)
            self.assertIn(f"{name} 与 v2.2.8 一致，NeedDaemonReload=no，systemd 未设置 CPUAffinity", self.said)
            for prop, wrong in (("NeedDaemonReload", "yes"), ("CPUAffinity", "7-8"), ("CPUAffinityFromNUMA", "yes")):
                with mock.patch.dict(loaded, {prop: wrong}):
                    self.assertEqual(self.call(*command), 1, self.said)
                    self.assertIn(f"{prop}={wrong}", self.said)
            with mock.patch.dict(loaded, {}, clear=True):
                self.assertEqual(self.call(*command), 2, self.said)
                self.assertIn("systemd 没有返回", self.said)
            path.write_text(text + "# wrong release\n")
            self.assertEqual(self.call(*command), 1, self.said)
            self.assertIn(f"{name}：内容不同", self.said)

    def change(self, name, text):
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.chmod(0o600)
        path.write_text(text, encoding="utf-8")

    def test_new_files_are_expected_before_and_required_after(self):
        self.assertEqual(self.check("baseline"), 0, self.said)
        self.assertIn(f"将新增：mac {self.home}/picked/a/tool.py", self.said)
        self.assertEqual(self.check("release"), 1)
        self.assertIn(f"缺少：mac {self.home}/picked/a/tool.py", self.said)
        self.change("picked/a/tool.py", "tool\n")
        (self.home / "picked/a/tool.py").chmod(0o600)
        self.assertEqual(self.check("release"), 0, self.said)
        self.assertEqual(self.check("baseline"), 1)
        self.assertIn("线上已经有同名的", self.said)

    def test_every_kind_of_difference_is_named(self):
        self.change("code/run-1/log", "x")
        self.assertEqual(self.check("baseline"), 0, self.said)
        self.change("code/stray.py", "x")
        self.change("old/one.txt", "changed\n")
        (self.home / "old/both.py").unlink()
        self.assertEqual(self.check("baseline"), 1)
        for line in (f"多出：mac {self.home}/code/stray.py", f"不同：mac {self.home}/old/one.txt", f"缺少：mac {self.home}/old/both.py"):
            self.assertIn(line, self.said)
        (self.home / "code/both.py").chmod(0o600)
        self.assertEqual(self.check("release"), 1)
        self.assertIn(f"{self.home}/code/both.py：内容相同，权限线上 0600，应为 0400", self.said)

    def test_a_link_is_not_the_file_and_an_unreadable_file_is_not_a_result(self):
        path = self.home / "old/one.txt"
        path.rename(self.home / "real.txt")
        path.symlink_to(self.home / "real.txt")
        self.assertEqual(self.check("baseline"), 1)
        path.unlink()
        self.change("old/one.txt", "old\n")
        path.chmod(0)
        self.assertEqual(self.check("baseline"), 2)
        self.assertEqual(self.call("check", "--against", "baseline", "--host", "nodeb"), 0)   # 那边没有要核的

    def test_render_writes_exactly_what_live_has(self):
        out = self.base / "out"
        self.assertEqual(self.call("render", "--out", str(out)), 0, self.said)
        listing = json.loads((out / "INSTALL.json").read_text(encoding="utf-8"))
        self.assertEqual((listing["schema"], listing["tag"], listing["removed"]), ("agent-infra.resident/1", None, []))
        rows = {f"{row['place']}/{row['path']}": row for row in listing["files"]}
        self.assertEqual(sorted(rows), ["code/both.py", "code/run.py", "old/both.py", "old/one.txt", "picked/a/tool.py"])
        for name, row in rows.items():
            self.assertEqual(row["sha256"], resident.digest((out / name).read_bytes()))
            self.assertEqual(row["baseline"], self.manifest["baseline"].get(name))
        self.assertEqual((rows["code/run.py"]["mode"], rows["code/both.py"]["mode"], rows["old/one.txt"]["mode"]), ("0500", "0400", "0644"))
        self.assertEqual((rows["picked/a/tool.py"]["mode"], rows["picked/a/tool.py"]["dir_mode"], rows["old/one.txt"]["dir_mode"]),
                         ("0600", "0700", None))
        self.assertEqual((out / "code/run.py").read_bytes(), (self.home / "code/run.py").read_bytes())
        self.assertEqual(self.call("render", "--out", str(out)), 2)

    def test_changing_a_pinned_file_changes_the_pin_everywhere(self):
        self.put("shared/both.py", "same = 2\n")
        self.save()
        self.assertEqual(self.call("render", "--out", str(self.base / "out")), 0, self.said)
        self.assertIn(resident.digest(b"same = 2\n")[7:], (self.base / "out/code/run.py").read_text(encoding="utf-8"))
        self.assertEqual(self.check("baseline"), 0, self.said)
        self.assertEqual(self.check("release"), 1)

    def test_moving_a_place(self):
        new, words = self.home / "new", ("--place", f"old={self.home}/new")
        self.assertEqual(self.check("baseline", *words), 0, self.said)
        self.assertEqual(self.call("render", "--out", str(self.base / "out"), *words), 0, self.said)
        self.assertEqual((self.base / "out/code/run.py").read_text(encoding="utf-8"), self.filled(new))
        for name, text in (("both.py", "same = 1\n"), ("one.txt", "old\n")):
            self.change(f"new/{name}", text)
            (new / name).chmod(0o644)
        self.assertEqual(self.check("baseline", *words), 1)
        self.assertIn("新目录装之前不该存在", self.said)
        self.change("code/run.py", self.filled(new))
        (self.home / "code/run.py").chmod(0o500)
        self.change("picked/a/tool.py", "tool\n")
        (self.home / "picked/a/tool.py").chmod(0o600)
        self.assertEqual(self.check("release", *words), 0, self.said)

    def test_a_file_dropped_from_the_repository_is_listed_as_removed(self):
        self.git("rm", "-q", f"{resident.FOLDER}/old/one.txt")
        self.save()
        self.assertEqual(self.check("baseline"), 0, self.said)
        self.call("render", "--out", str(self.base / "out"))
        removed = json.loads((self.base / "out/INSTALL.json").read_text(encoding="utf-8"))["removed"]
        self.assertEqual([(row["target"], "sha256" in row) for row in removed], [(f"{self.home}/old/one.txt", False)])
        self.check("release")
        self.assertIn(f"多出：mac {self.home}/old/one.txt：应该已经去掉", self.said)

    def test_refusals(self):
        out = ("render", "--out", str(self.base / "out"))
        self.put("old/two.txt", "x")
        self.assertEqual(self.call(*out), 2)
        self.assertIn("没提交", self.said)
        self.put("../../../.gitignore", "*token*\n")
        self.put("old/token.py", "x")
        self.save()
        self.assertEqual(self.call(*out), 2)
        self.assertIn(".gitignore", self.said)
        (self.repo / resident.FOLDER / "old/token.py").unlink()
        for text, word in (("@@MISSING@@", "MISSING"), ("@@who@@", "@@"), ("@@PIN_LOOP@@", "绕回")):
            self.manifest["pins"]["PIN_LOOP"] = "old/two.txt"
            self.put("old/two.txt", text)
            self.save()
            self.assertEqual(self.call(*out), 2, text)
            self.assertIn(word, self.said)
        self.put("old/two.txt", "x")
        self.manifest["places"]["again"] = {"files": {"one.txt": "integration/tool.py"}, "to": "~/old", "host": "mac"}
        self.save()
        self.assertEqual(self.call(*out), 2)
        self.assertIn("同一个位置", self.said)
        for place, word in (({"from": "integration/none", "to": "~/none", "host": "mac"}, "一个文件也没有"),
                            ({"from": "integration", "to": "~/none", "host": "elsewhere"}, "写得不对"),
                            ({"from": "integration", "to": "~/none", "host": "mac", "dirmode": "0700"}, "写得不对")):
            self.manifest["places"]["again"] = place
            self.save()
            self.assertEqual(self.call(*out), 2)
            self.assertIn(word, self.said)
        del self.manifest["places"]["again"]
        self.save()
        self.private.write_text(self.private.read_text(encoding="utf-8").replace("WHO=someone", "WHO="), encoding="utf-8")
        self.assertEqual(self.call(*out), 2)
        self.private.write_text(self.private.read_text(encoding="utf-8").replace("WHO=", "WHO=someone"), encoding="utf-8")
        self.assertEqual(self.call(*out, "--place", "nowhere=/x"), 2)
        self.assertEqual(self.call(*out, "--place", "old=relative"), 2)
        os.chmod(self.private, 0o644)
        self.assertEqual(self.call(*out), 2)
        self.assertFalse((self.base / "out").exists())

    def test_a_place_that_is_only_checked_is_not_in_the_install_list(self):
        self.manifest["places"]["old"]["install"] = False
        self.put("old/one.txt", "@@sha256:" + "ab" * 32 + "@@\n")
        self.save()
        self.assertEqual(self.call("render", "--out", str(self.base / "out")), 0, self.said)
        rows = json.loads((self.base / "out/INSTALL.json").read_text(encoding="utf-8"))["files"]
        self.assertNotIn("old", {row["place"] for row in rows})
        self.change("old/one.txt", "ab" * 32 + "\n")
        (self.home / "old/one.txt").chmod(0o644)
        self.check("release")
        self.assertNotIn("old/one.txt", self.said)

    def test_the_other_machine_is_read_by_the_same_program(self):
        """NODEB 那一边是把 survey 整段发过去执行，这里用本机的 sh 代替 ssh。"""
        real = subprocess.run

        def nearby(words, **options):
            if words[0] == "ssh":
                self.assertEqual(words[-2], "agent@example")
                words = ["/bin/sh", "-c", words[-1]]
            return real(words, **options)
        seen = [str(self.home / "old/one.txt"), str(self.home / "none")]
        with mock.patch.object(resident.subprocess, "run", nearby):
            there = resident.look("nodeb", seen, [str(self.home / "old")], {"NODEB_SSH": "agent@example"})
        self.assertEqual(there, resident.survey(seen, [str(self.home / "old")]))
        self.assertIsNone(there["files"][seen[1]])


if __name__ == "__main__":
    unittest.main()
