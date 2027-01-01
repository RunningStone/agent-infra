"""热修安装脚本：只在临时目录里换文件，服务、队列和 NODEB 都是替身。不碰线上，不发信号。"""
from tests.runtime_fixture import RUNTIME
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from integration import cutover, cutover_records, hotfix, hotfix_files as files
from integration.cutover_files import digest as receipt_digest

ROOT = Path(__file__).resolve().parents[1]
LIVE = hotfix.Live


def recovered_batch(home):
    now, name = int(time.time()) - 10, "b123456"
    root, batches = home / "admin", home / "batches"
    renewal = home / "a2-controller-r99/release"
    authority_path = renewal / "continuity/authority.json"
    activation = dict(batch=name, generation=hotfix.checks.GEN, go="recovery", activated_at=now,
                      common_not_after=now + 86400, renew_at=now + 85200)
    claim = dict(issued_at=now, expires_at=now + 86400)
    native = dict(batch=name, generation=activation["generation"], go="signing",
                  result={"sites": {host: {"claims": claim} for host in ("mac", "nodeb")}})
    pair = dict(batch=name, generation=activation["generation"], go=native["go"], not_after=activation["common_not_after"])
    activation_bytes = json.dumps(activation, indent=2).encode() + b"\n"
    authority = dict(go=activation["go"], anchor_batch=name,
                     anchor_activation_sha256=receipt_digest(activation_bytes).removeprefix("sha256:"))
    for path, raw in ((root / "transport/hot-epochs.json", json.dumps({"active": name}).encode()),
                      (batches / name / "activation.json", activation_bytes),
                      (batches / name / "native-ready.json", json.dumps(native).encode()),
                      (batches / name / "tls-pair.json", json.dumps(pair).encode()),
                      (authority_path, json.dumps(authority).encode()),
                      (home / "Library/LaunchAgents/local.me.agentinfra.production-identity-window.plist",
                       plistlib.dumps({"ProgramArguments": ["/usr/bin/python3", "-IBS", str(renewal / "continuity/window-rotation.py")]}))):
        path.parent.mkdir(parents=True, exist_ok=True)
        files.put(path, raw, "0400")
    plan = SimpleNamespace(roots={"mac": root}, batches=batches, values={"ACCOUNT": "me"}, admin=root,
                           original=home / "a2-controller-r14/release", destination=home / "a2-controller-r15/release")
    return plan, name, activation, authority_path, authority


class RecoveryBatch(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name).resolve()
        self.plan, self.name, self.activation, self.path, self.authority = recovered_batch(home)
        self.complete = self.plan.batches / self.name / "a2-hot-cut-complete.json"
        self.enter_home = patch.object(Path, "home", return_value=home)
        self.enter_home.start()
        self.addCleanup(self.enter_home.stop)

    def test_recovery_uses_the_loaded_release_and_records_its_proof(self):
        epoch = hotfix.checks.batch(self.plan)
        self.assertEqual((epoch["name"], epoch["end"], epoch["long"]), (self.name, self.activation["common_not_after"], True))
        self.plan.way = lambda verb: json.dumps(dict(batch=self.name, issued_at=epoch["at"], expires_at=epoch["end"],
                                                     life=86400, use="with-24h"))
        self.assertEqual(cutover.version_for_return(self.plan)["batch"], self.name)
        for original in (self.plan.original, self.path.parent.parent):
            with self.subTest(original=original):
                self.plan.original = original
                paths = [Path(row["path"]) for row in cutover_records.inventory(self.plan, "mac", self.name, [])]
                self.assertEqual(paths.count(self.path), 1)
                self.assertNotIn(self.complete, paths)

    def test_each_recovery_authority_field_must_match(self):
        for field in self.authority:
            with self.subTest(field=field):
                files.put(self.path, json.dumps(dict(self.authority, **{field: "wrong"})).encode(), "0400")
                with self.assertRaisesRegex(ValueError, r"authority\.json differs in " + field):
                    hotfix.checks.batch(self.plan)

    def test_hot_cut_uses_its_own_proof_even_if_the_authority_would_pass(self):
        proof = dict(batch=self.name, go=self.activation["go"])
        with patch.object(hotfix, "running_renewal", side_effect=AssertionError("hot cut read the LaunchAgent")):
            files.put(self.complete, json.dumps(proof).encode(), "0400")
            self.assertEqual(hotfix.checks.batch(self.plan)["name"], self.name)
            paths = [Path(row["path"]) for row in cutover_records.inventory(self.plan, "mac", self.name, [])]
            self.assertIn(self.complete, paths)
            self.assertNotIn(self.path, paths)
            files.put(self.complete, json.dumps(dict(proof, go="wrong")).encode(), "0400")
            with self.assertRaisesRegex(ValueError, "unsettled rotation"):
                hotfix.checks.batch(self.plan)


PLACE = '''#!/usr/bin/python3
import contextlib, sys
from pathlib import Path
here, home = Path(__file__).resolve().parent, Path.home()
def note(text):
    with (home/"calls").open("a") as f: f.write(text+"\\n")
@contextlib.contextmanager
def still():
    note("locked")
    if (home/"late").exists(): (home/"busy").touch()
    try: yield
    finally: note("unlocked")
def bound(): return "c"
def slots(cid):
    if (home/"busy").exists(): raise SystemExit("STOP: slot2 is not idle: a job is running, nothing was changed")
def open_seats(): return []
if __name__ == "__main__":
    note(sys.argv[1]+" %s, b.py "+(home/"live/b.py").read_text())
    unit = home/"units/lf-site.service"
    if sys.argv[1] == "unsite":
        unit.unlink(missing_ok=True)
    else:
        if (home/"broken").exists() and sys.argv[1] == "site": raise SystemExit("STOP: site service is not active")
        unit.touch()
    if sys.argv[1] == "site":
        if (home/"seat-reload-pending").exists() and sys.argv[2:] != ["--allow-seat-reload"]:
            raise SystemExit("STOP: lf-dev-seat.service needs a reload")
        (here/"lf_site_pin.py").write_text("ORDER = 'new'\\n")
'''
SWITCH = '''import hashlib, sys
from pathlib import Path
def wrong_files(folder):
    return [] if (folder/"MANIFEST.sha256").read_text() == "sha256:"+hashlib.sha256((folder/"broker.py").read_bytes()).hexdigest() else ["broker.py"]
if __name__ == "__main__":
    with (Path.home()/"calls").open("a") as f: f.write(" ".join(sys.argv[1:])+" %s\\n")
    (Path.home()/"units/devslot-watch.service").touch()
'''
GIVEN = '''import base64, json, sys
from pathlib import Path
home, words = Path.home(), sys.argv[1:]
calls, runs = home/"calls", home/".agent-infra-resident/resident-example-v1/nodeb-eval/runs"
old = json.loads((home/"old").read_text()) if (home/"old").exists() else {}            # {run: [16 GiB?, can it get its receipt?]}
lack = {run: row for run, row in old.items() if not (runs/run/"returned.json").exists()}
def say(*lines): print("\\n".join(lines))
if words[0] == "check":
    if (home/"signed").exists() or (home/"signed-late").exists() and calls.exists() and "locked" in calls.read_text():
        say("R-HEAVY-1  16384 MiB", "one"); sys.exit(10)
    left = [run for run, row in lack.items() if row[0]]
    say(*left, "%d in the way" % len(left)); sys.exit(10 if left and words[1:] != ["--before"] else 0)
if words[0] == "list":
    say(json.dumps([dict(run=run, heavy=row[0], missing="receipt") for run, row in lack.items()]))
if words[0] == "try":
    rows = json.loads(base64.b64decode(words[1]))["runs"]
    say(*[json.dumps(dict(run=run, heavy=old[run][0], can=old[run][1], why="no history")) for run in rows], "end")
    sys.exit(0 if all(old[run][1] for run in rows) else 10)
if words[0] == "write":
    with calls.open("a") as f: f.write("receipt "+words[1]+" "+words[4]+"\\n")
    if (home/"torn").exists(): sys.exit(20)
    refused = (home/"refused").read_text() if (home/"refused").exists() else ""         # try said yes, and now it does not get one
    if not json.loads(Path(words[2]).read_text())["runs"][words[1]] or not old[words[1]][1] or words[1] == refused:
        say(words[1]+" cannot"); sys.exit(10)
    (runs/words[1]).mkdir(exist_ok=True); (runs/words[1]/"returned.json").write_text(words[4])
'''
EVAL_PIN = b'''from pathlib import Path
def differing(site, root):
    return [site+" "+root.name] if (Path.home()/"late-eval").exists() else []
'''
CTL = '''#!/bin/sh
shift
if [ "$1 $2" = "--quiet --collect" ]; then
  test -e "$HOME/no-units" && exit 1
  unit=$4 log=${6#*append:}
  shift 7
  touch "$HOME/units/$unit"
  ( "$@" >>"$log" 2>&1; rm "$HOME/units/$unit" ) </dev/null >/dev/null 2>&1 &
  exit 0
fi
verb=$1
for unit; do :; done
case $verb in
  is-active) test -e "$HOME/units/$unit"; exit ;;
  list-units) cat "$HOME/left" 2>/dev/null; exit 0 ;;
  stop) rm "$HOME/units/$unit" ;;
  restart) touch "$HOME/units/$unit" ;;
  *) echo "unexpected $*" >> "$HOME/calls"; exit 9 ;;
esac
echo "$verb $unit" >> "$HOME/calls"
'''


class Folder(unittest.TestCase):
    """Three files change, one is new, one goes."""
    host, services = "mac", ()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        self.live, self.out = self.home / "live", self.home / "out"
        self.live.mkdir()
        self.rows = []
        for name, old, new, inplace in (("a.py", b"import b", b"import b, c", False), ("b.py", b"b", b"bb", False), ("rules.yml", b"long old rules", b"rules", True),
                                        ("c.py", None, b"c", False), ("gone.py", b"g", None, False)):
            self.add(self.live / name, old, new, inplace)
        self.write()

    def add(self, target, old, new, inplace=False):
        if old is not None:
            target.write_bytes(old)
            target.chmod(0o400 if not inplace else 0o644)
        mode = "0644" if inplace else "0400"
        self.rows.append(dict(name="supervisor/" + target.name, service=None, target=str(target), old=old and files.digest(old), old_mode=old and mode,
                              new=new and files.digest(new), mode=new and mode, inplace=inplace, file="%03d" % len(self.rows)))
        (self.out / self.host / "files").mkdir(parents=True, exist_ok=True)
        if new is not None:
            (self.out / self.host / "files" / self.rows[-1]["file"]).write_bytes(new)

    def write(self):
        (self.out / self.host / "table.json").write_text(json.dumps({"schema": "agent-infra.hotfix/1", "host": self.host, "from": "v1.0.0", "to": "v1.0.1",
                                                                      "commit": "c" * 40, "services": list(self.services), "rows": self.rows}))

    @property
    def half(self):
        return self.out / self.host

    def state(self):
        return {path.name: (path.read_bytes(), path.stat().st_mode & 0o777) for path in sorted(self.live.iterdir()) if path.is_file()}


class Files(Folder):
    def test_there_and_back(self):
        store, before = self.home / "backup", self.state()
        inode = (self.live / "rules.yml").stat().st_ino
        self.assertEqual(files.check(self.half), 5)
        files.backup(self.half, store)
        order = []
        with patch.object(files, "put", side_effect=lambda target, *a, real=files.put: (order.append(Path(target).name), real(target, *a))):
            files.place(self.half)
        self.assertEqual(order[0], "c.py")                                      # a.py imports it
        self.assertEqual({name: raw for name, (raw, _) in self.state().items()}, {"a.py": b"import b, c", "b.py": b"bb", "c.py": b"c", "rules.yml": b"rules"})
        files.check(self.half, installed=True)
        files.restore(self.half, store)
        self.assertEqual(self.state(), before)
        self.assertEqual((self.live / "rules.yml").stat().st_ino, inode)        # a running container still sees it
        files.restore(self.half, store)                                         # again, after it was done
        self.assertEqual(self.state(), before)

    def test_any_difference_stops_before_the_first_change(self):
        for name, change in (("a.py", lambda p: (p.chmod(0o600), p.write_bytes(b"other"), p.chmod(0o400))), ("b.py", lambda p: p.chmod(0o600)),
                             ("c.py", lambda p: p.write_bytes(b"c")), ("gone.py", lambda p: p.unlink())):
            with self.subTest(name=name):
                shutil.copytree(self.live, self.home / "kept", copy_function=shutil.copy2)
                change(self.live / name)
                with self.assertRaisesRegex(files.Refused, name):
                    files.check(self.half)
                for path in self.live.iterdir():
                    path.unlink()
                shutil.copytree(self.home / "kept", self.live, dirs_exist_ok=True, copy_function=shutil.copy2)
                shutil.rmtree(self.home / "kept")
        (self.half / "files" / self.rows[0]["file"]).write_bytes(b"not what was compared")
        with self.assertRaisesRegex(files.Refused, "新文件的摘要"):
            files.check(self.half)

    def test_cut_off_in_the_middle_goes_back(self):
        store, before = self.home / "backup", self.state()
        files.backup(self.half, store)
        real, count = files.put, []
        def cut(target, *more):
            count.append(target)
            if len(count) == 3:
                raise OSError("disk")
            real(target, *more)
        with patch.object(files, "put", cut), self.assertRaises(OSError):
            files.place(self.half)
        self.assertNotEqual(self.state(), before)
        files.restore(self.half, store)
        self.assertEqual(self.state(), before)

    def test_way_back_leaves_foreign_bytes_and_a_bad_backup_alone(self):
        store = self.home / "backup"
        files.backup(self.half, store)
        files.place(self.half)
        (self.live / "b.py").chmod(0o600)
        (self.live / "b.py").write_bytes(b"somebody else")
        now = self.state()
        with self.assertRaisesRegex(files.Refused, "什么都没动.*b.py"):
            files.restore(self.half, store)
        self.assertEqual(self.state(), now)
        (self.live / "b.py").write_bytes(b"bb")
        files.kept(store, 0).chmod(0o600)
        files.kept(store, 0).write_bytes(b"damaged")
        now = self.state()
        with self.assertRaisesRegex(files.Refused, "备份坏了"):
            files.restore(self.half, store)
        self.assertEqual(self.state(), now)
        with self.assertRaisesRegex(files.Refused, "已经有这一版的备份"):
            files.backup(self.half, store)

    def test_the_renewal_program_in_use_is_read_not_known(self):
        agents = self.home / "Library/LaunchAgents"
        agents.mkdir(parents=True)
        for folder, good in (("a2-controller-r17", True), ("a2-controller-r203", True), ("somewhere", False)):
            program = self.home / folder / "release/continuity/window-rotation.py"
            (agents / "local.me.agentinfra.production-identity-window.plist").write_bytes(plistlib.dumps({"ProgramArguments": ["/usr/bin/python3", "-IBS", str(program)]}))
            with patch.object(Path, "home", lambda: self.home):
                if good:
                    self.assertEqual(hotfix.running_renewal({"ACCOUNT": "me"}), self.home / folder / "release")
                else:
                    with self.assertRaises(files.Refused):
                        hotfix.running_renewal({"ACCOUNT": "me"})

    def test_two_tags_compared(self):
        def index(**digests):
            return {"files": [dict(place=place, path="x.py", host=host, target="/" + place, mode=mode, sha256=sha)
                              for place, (host, mode, sha) in digests.items()]}
        old = index(jobs=("mac", "0400", "1"), health=("mac", "0600", "1"), monitor07=("mac", "0644", "1"), proxy07=("mac", "0600", "1"))
        new = index(jobs=("mac", "0400", "1"), health=("mac", "0644", "1"), monitor07=("mac", "0644", "2"), proxy07=("mac", "0600", "2"), receipts=("mac", "0600", "3"))
        rows = hotfix.compare(old, new)
        self.assertEqual([(row["name"], row["old"], row["new"], row["service"], row["inplace"]) for row in rows["mac"]],
                         [("health/x.py", "1", "1", None, False), ("monitor07/x.py", "1", "2", "监控", True),
                          ("proxy07/x.py", "1", "2", "网页代理", True), ("receipts/x.py", None, "3", None, False)])
        for place, host in (("renewal", "mac"), ("launchd", "mac"), ("dev-slot-ep", "nodeb"), ("jobs-short", "nodeb")):
            with self.subTest(place=place), self.assertRaisesRegex(files.Refused, place):
                hotfix.compare(old, index(**{**{k: ("mac", "0400", "1") for k in ("jobs",)}, place: (host, "0400", "9")}))
        def nodeb(*names):
            return {"files": [dict(place="nodeb", path=name, host="nodeb", target="/" + name, mode="0400", sha256="1") for name in names]}
        rows = hotfix.compare({"files": []}, nodeb("eval-long/code/bookings.py", "jobs/code/receive.py"))["nodeb"]
        self.assertEqual([row["service"] for row in rows], ["site", None])
        rows = hotfix.compare({"files": []}, {"files": [dict(place=place, path=name, host=host, target="/" + place + name, mode="0400", sha256="1") for place, name, host in (
            ("nodeb", "nodeb-eval/code/site_runner.py", "nodeb"), ("dev-slot-ep", "code/starter.py", "nodeb"), ("dev-slot-switch", "agent/takt/SKILL.md", "nodeb"), ("eval", "lane.py", "mac"))]})
        self.assertEqual({row["name"]: row["service"] for host in rows.values() for row in host},
                         {"nodeb/nodeb-eval/code/site_runner.py": "site", "dev-slot-ep/code/starter.py": "作业启动", "dev-slot-switch/agent/takt/SKILL.md": "开发位开关", "eval/lane.py": "队列"})
        for name in ("eval-long/workflows/x/launch.py", "nodeb-eval/payload-code/payload.py", "nodeb/code/worker.py", "a2-ep-public/code/starter.py", "jobs/other.py"):
            with self.subTest(name=name), self.assertRaisesRegex(files.Refused, name):
                hotfix.compare({"files": []}, nodeb(name))
        with self.assertRaisesRegex(files.Refused, "supervisor.py"):
            hotfix.compare({"files": []}, {"files": [dict(place="supervisor", path="supervisor.py", host="mac", target="/s", mode="0400", sha256="1")]})

    def test_score_lane_three_slot_fix_is_a_mac_queue_replacement(self):
        target = "/supervisor-retry-02/a2-v2/peer_lane.py"
        peer = dict(host="mac", place="supervisor", path="peer_lane.py", target=target,
                    mode="0400", sha256=files.digest(b"score queue fields"))
        fixed = {**peer, "sha256": files.digest(b"score queue fields and three slots")}
        rows = hotfix.compare({"tag": "v2.2.13", "files": [peer]}, {"tag": "v2.3.3", "files": [fixed]})
        self.assertEqual(rows["nodeb"], [])
        row, = rows["mac"]
        self.assertEqual((row["target"], row["old"], row["new"], row["service"]),
                         (target, peer["sha256"], fixed["sha256"], hotfix.QUEUE))

    def test_on_demand_release_files_are_replaced_without_service_actions(self):
        changed = [("mac", "dev-slot-platform", "agents.json"), ("mac", "dev-slot-platform", "platform-cutover.py"),
                   ("mac", "dev-slot-platform", "routing.json"), ("nodeb", "jobs-nodeb", "setup.py")]

        def index(paths, sha):
            return {"files": [dict(host=host, place=place, path=path, target=f"/{place}/{path}", mode="0400", sha256=sha)
                              for host, place, path in paths]}

        rows = hotfix.compare(index(changed, "old"), index(changed, "new"))
        self.assertEqual({host: {row["name"] for row in host_rows} for host, host_rows in rows.items()},
                         {"mac": {"dev-slot-platform/agents.json", "dev-slot-platform/platform-cutover.py", "dev-slot-platform/routing.json"},
                          "nodeb": {"jobs-nodeb/setup.py"}})
        for row in rows["mac"] + rows["nodeb"]:
            self.assertEqual((row["old"], row["new"], row["service"], row["inplace"]), ("old", "new", None, False))
        for host, place, path in [("mac", "dev-slot-platform", "platform-image.compose.json"), ("mac", "dev-slot-platform", "workflow.json"),
                                  ("nodeb", "jobs-nodeb", "pins.json"),
                                  ("mac", "renewal", "long_notices.py"), ("mac", "renewal", "peers.py")]:
            with self.subTest(place=place, path=path), self.assertRaisesRegex(files.Refused, f"{place}/{path}"):
                hotfix.compare({"files": []}, index([(host, place, path)], "new"))

    def test_base_check_leaves_the_separately_released_scoring_module_to_its_owner(self):
        target = "/example/nodeb-eval/code/workflows/peer-scorer.py"
        old, new = (dict(tag=tag) for tag in hotfix.SHORT_UPGRADE)
        old["files"] = [dict(host="nodeb", place="nodeb", path=hotfix.SCORE_WORKFLOW.split("/", 1)[1],
                             target=target, sha256="sha256:" + "a"*64)]
        report = {"缺少": [], "多出": [], "读不到": [], "不同": []}
        moved = [f"nodeb {target}：内容不同，线上 sha256:{score}，应为 sha256:{'a'*64}" for score in ("b"*64, "e"*64)]
        for drift in ([], [moved[0]], [moved[1]]):
            with patch.object(hotfix, "module", return_value=json.dumps(dict(report, 不同=drift))):
                hotfix.check_base(self.home, self.home/"private", self.home/"renewal", old, new)
        for wrong in (dict(不同=[moved[0].replace("peer-scorer.py", "site_runner.py")]), dict(缺少=[target]), dict(不同=[target + "：权限不同"])):
            with patch.object(hotfix, "module", return_value=json.dumps({**report, **wrong})), self.assertRaises(files.Refused):
                hotfix.check_base(self.home, self.home/"private", self.home/"renewal", old, new)

    def test_prepare_supplies_the_reruns_default_to_the_v233_renderer_and_check(self):
        private = self.home / "private.env"
        raw = b"SCORE_RERUNS_SHA=\n"
        files.put(private, raw, "0600")
        old, new = hotfix.SHORT_UPGRADE
        calls = []

        def use(resolved):
            self.assertNotEqual(resolved, private)
            self.assertEqual(resolved.stat().st_mode & 0o777, 0o600)
            self.assertEqual(hotfix.read_env(resolved)["SCORE_RERUNS_SHA"], hotfix.resident.DEFAULT_SCORE_RERUNS)
            calls.append(resolved)

        def tree(tag, resolved, renewal, scratch, *, ops_tag=None):
            use(resolved)
            return scratch, scratch, dict(tag=tag, commit="c"*40, files=[]), []

        def check_base(source, resolved, renewal, before, after):
            use(resolved)

        with patch.object(hotfix.resident, "version", return_value=("c"*40, new)), patch.object(hotfix, "running_renewal", return_value=self.home), \
                patch.object(hotfix, "tree", side_effect=tree), patch.object(hotfix, "check_base", side_effect=check_base), patch.object(hotfix.os, "umask"):
            hotfix.prepare(SimpleNamespace(private=private, old=old, ops_from=None, out=self.home / "package"))
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(set(calls)), 1)
        self.assertFalse(calls[0].exists())
        self.assertEqual(private.read_bytes(), raw)

    def test_paired_tags_bind_the_hold_change_to_engine_versions(self):
        table = {"from": "ops-v2.3.3-1", "to": "ops-v2.3.4-1", "from_engine": "v2.3.3",
                 "engine_tag": "v2.3.4", "rows": [{"name": hotfix.SHORT_POLICY}]}
        live = SimpleNamespace(table=table)
        self.assertTrue(hotfix.changes_short_hold(live))
        table["from_engine"] = "v2.3.4"
        self.assertFalse(hotfix.changes_short_hold(live))

    def test_hotfix_still_refuses_a_nonempty_native_queue(self):
        checks = hotfix.checks
        (self.home / "runtime-owners").mkdir(mode=0o700)
        job = "submit@submit#12.0#1"
        sup = SimpleNamespace(p={"submit_container_id": "fixture"}, submit_exec=[], queue=lambda: [{"globaljobid": job}],
                              inflight_open=lambda: True, admission_open=lambda: True)
        modules = {"supervisor": SimpleNamespace(Supervisor=lambda admin: sup, NativeFailure=ValueError, NativeReadTimeout=TimeoutError),
                   "long_carry": SimpleNamespace(station=lambda *_: None)}
        old, new = hotfix.SHORT_UPGRADE
        live = SimpleNamespace(admin=self.home, roots={"mac": self.home}, deadline=None, remaining=lambda seconds: seconds,
                               table={"from": old, "to": new, "rows": [{"name": hotfix.SHORT_POLICY}]})

        def invoke(argv, *_args, **_kwargs):
            with patch.object(sys, "argv", ["-c", *argv[4:]]):
                exec(argv[3], {})

        with patch.dict(sys.modules, modules), patch.object(sys, "path", sys.path[:]), \
                patch.object(subprocess, "check_output", return_value=b"fixture"), patch.object(checks, "quiet_extended"), \
                patch.object(checks, "long_runs", return_value={}), patch.object(checks, "invoke", side_effect=invoke), patch.object(checks, "remote") as remote:
            with self.assertRaisesRegex(ValueError, "native work in progress"):
                hotfix.quiet(live)
            self.assertEqual(checks.native(self.home, False, report_queue=True), {"queued": [job]})
        remote.assert_not_called()


class JobPolicy(Folder):
    """Scoring policy documents are synthetic and follow the installed layout."""
    BEFORE = dict(short_module="1"*64, launch_sha256="2"*64, verify_sha256="3"*64, catalogue="4"*64)
    AFTER = dict(short_module="5"*64, launch_sha256="6"*64, verify_sha256="7"*64, catalogue="8"*64)

    def setUp(self):
        super().setUp()
        self.rows.clear()

    def policy_setup(self, work, mac, score):
        root = self.live/work
        (root/"jobs/code").mkdir(parents=True)
        self.add(root/"jobs/code/pins.json", json.dumps(self.BEFORE).encode(), json.dumps(self.AFTER).encode())
        self.rows[-1]["name"] = "jobs/pins.json" if mac else "jobs-nodeb/pins.json"
        self.write()
        self.short, self.short_pin, self.long, self.long_pin = self.policy_documents(root, mac, score)

    @classmethod
    def policy_documents(cls, root, mac, score):
        paths = files.job_policy_files(root, mac)
        short, short_pin, long, long_pin = paths
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
        cls.seal(short, short_pin, dict(schema="agentinfra.eval-policy/1", eval_identities=["score-signer", "agent-infra"], workflows={
            "peer-scorer": dict(module_sha256=score, environment="score-example", backend="host-systemd", image_id=None),
            "declared-command": dict(module_sha256=cls.BEFORE["short_module"], environment="declared-command-1", backend="host-systemd", image_id=None),
        }))
        cls.seal(long, long_pin, dict(schema="agentinfra.eval-long-policy/1", eval_identities=["agent-infra"], grants={"workflow:declared-command": "by-specification"}, workflows={
            "declared-command": dict(launch_sha256=cls.BEFORE["launch_sha256"], verify_sha256=cls.BEFORE["verify_sha256"], environment_sha256=cls.BEFORE["catalogue"]),
            "other": dict(environment_sha256="d"*64),
        }))
        return paths

    @staticmethod
    def seal(path, pin, policy):
        raw = (json.dumps(policy, sort_keys=True, separators=(",", ":")) + "\n").encode()
        files.put(path, raw, "0400")
        files.put(pin, (files.digest(raw).split(":")[1]+"\n").encode(), "0400")

    def check_policy(self, path, pin, expected):
        raw = path.read_bytes()
        self.assertEqual(json.loads(raw), expected)
        self.assertEqual(pin.read_text().strip(), files.digest(raw).split(":")[1])
        self.assertEqual(path.stat().st_mode & 0o777, 0o400)

    def test_install_and_back_keep_the_current_scoring_digest_on_both_hosts(self):
        for host in ("mac", "nodeb"):
            for release, score in (("before-change", "b"*64), ("after-change", "e"*64)):
                with self.subTest(host=host, release=release):
                    self.host = host
                    self.policy_setup(host+release, host == "mac", score)
                    store = self.home/(host+release)
                    short, long = (json.loads(p.read_bytes()) for p in (self.short, self.long))
                    files.backup(self.half, store)
                    files.place(self.half, store)
                    installed_short = json.loads(json.dumps(short))
                    installed_short["workflows"]["declared-command"]["module_sha256"] = self.AFTER["short_module"]
                    self.check_policy(self.short, self.short_pin, installed_short)
                    installed_long = json.loads(json.dumps(long))
                    installed_long["workflows"]["declared-command"].update(
                        launch_sha256=self.AFTER["launch_sha256"], verify_sha256=self.AFTER["verify_sha256"], environment_sha256=self.AFTER["catalogue"])
                    self.check_policy(self.long, self.long_pin, installed_long)
                    files.restore(self.half, store)
                    self.check_policy(self.short, self.short_pin, short)
                    self.check_policy(self.long, self.long_pin, long)
                    self.rows.pop()

    def test_back_after_the_scoring_policy_changes_uses_the_new_scoring_digest(self):
        self.policy_setup("changed", True, "b"*64)
        store = self.home/"backup"
        files.backup(self.half, store, (self.short, self.short_pin, self.long, self.long_pin))  # earlier installers saved full copies
        files.place(self.half, store)
        policy = json.loads(self.short.read_bytes())
        policy["workflows"]["peer-scorer"]["module_sha256"] = "e"*64
        self.seal(self.short, self.short_pin, policy)
        files.restore(self.half, store)
        policy["workflows"]["declared-command"]["module_sha256"] = self.BEFORE["short_module"]
        self.check_policy(self.short, self.short_pin, policy)

    def test_a_torn_pair_can_finish_or_reverse_without_touching_scoring(self):
        self.policy_setup("interrupted", True, "e"*64)
        store = self.home/"backup"
        before = json.loads(self.short.read_bytes())
        files.backup(self.half, store)
        put = files.put

        def cut(target, *args):
            if target == self.short_pin:
                raise OSError("before the new seal")
            put(target, *args)

        for undo in (False, True):
            with self.subTest(undo=undo):
                with patch.object(files, "put", side_effect=cut), self.assertRaises(OSError):
                    files.place(self.half, store)
                if not undo:
                    files.place(self.half, store)
                    installed = json.loads(self.short.read_bytes())
                    self.assertEqual(installed["workflows"]["peer-scorer"], before["workflows"]["peer-scorer"])
                files.restore(self.half, store)
                self.check_policy(self.short, self.short_pin, before)


class Station(Folder):
    """A made-up remote node: nodeb_place.py and systemctl write down what they were asked, and when."""
    host, services = "nodeb", ("site",)

    def setUp(self):
        super().setUp()
        self.root = self.home / ".agent-infra-resident/resident-example-v1"
        self.code, authority = self.root / "lf-site/code", self.root / "lf-site/authority"
        self.switch = self.home / "devslot-runtime/devslot/switch"
        self.runs = self.root / "nodeb-eval/runs"
        for folder in (self.code, authority, self.switch, self.home / "units", self.runs / "run-0001"):
            folder.mkdir(parents=True)
        self.add(self.code / "nodeb_place.py", (PLACE % "old").encode(), (PLACE % "new").encode())
        self.write()
        for path, text in ((self.code / "lf_site_pin.py", "ORDER = 'old'\n"), (authority / "order.json", "{}")):
            path.write_text(text)
        shutil.copy(RUNTIME / "hotfix/remote_apply.py", self.half)
        shutil.copy(ROOT / "integration/hotfix_files.py", self.half)
        (self.root / "eval-long/code").mkdir(parents=True)
        for folder in (self.half, self.root / "eval-long/code"):
            (folder / "given_back.py").write_text(GIVEN)
        self.store = self.home / ".agent-infra-resident/backup-v1.0.1"
        self.ctl = self.home / "systemctl"
        self.ctl.write_text(CTL)
        self.ctl.chmod(0o755)
        self.unit("lf-site.service").touch()

    def unit(self, name):
        return self.home / "units" / name

    def calls(self):
        path = self.home / "calls"
        said = path.read_text().splitlines() if path.exists() else []
        path.unlink(missing_ok=True)
        return said


class NODEB(Station):
    """The real program in a process of its own."""

    def run_it(self, *verb):
        done = subprocess.run([sys.executable, "-IBS", str(self.half / "remote_apply.py"), *verb], env={"HOME": str(self.home), "PLACE_FAKE_CTL": str(self.ctl)},
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.stderr, "")
        return done.returncode, done.stdout.strip().splitlines()

    def test_apply_and_back(self):
        code, said = self.run_it("check")
        self.assertEqual((code, said[-1]), (0, "可以装 v1.0.1，什么都没动"))
        self.assertEqual(self.calls(), [])
        before = self.state()
        code, said = self.run_it("apply")
        self.assertEqual((code, said[-1]), (0, "NODEB 装好了 v1.0.1"))
        # Nothing can start while the files change, and the service that would refuse them is down. The new program writes the papers.
        self.assertEqual(self.calls(), ["locked", "unsite old, b.py b", "unlocked", "site new, b.py bb", "site-verify new, b.py bb"])
        self.assertEqual((self.store / files.DONE).read_bytes(), files.paper(files.load(self.half)))        # what the Mac asks for
        paper = json.loads((self.store / "backup.json").read_text())
        self.assertEqual(files.kept(self.store, len(self.rows)).read_text(), "ORDER = 'old'\n")     # what the service had written itself
        self.assertEqual([Path(row["target"]).name for row in paper["extra"]], ["lf_site_pin.py", "order.json"])
        code, said = self.run_it("apply")                                                       # again: looks, and leaves it
        self.assertEqual((code, self.calls()), (0, ["site-verify new, b.py bb"]))
        code, said = self.run_it("back")
        self.assertEqual((code, said[-1]), (0, "NODEB 已退回 v1.0.0"))
        self.assertEqual(self.calls(), ["locked", "unsite new, b.py bb", "unlocked", "restart lf-site.service", "site-verify old, b.py b"])
        self.assertEqual((self.state(), (self.code / "lf_site_pin.py").read_text(), (self.store / files.DONE).exists()), (before, "ORDER = 'old'\n", False))
        self.assertEqual(self.run_it("apply")[0], 0)                                            # and once more, with the same backup

    def test_nothing_to_go_back_from(self):
        code, said = self.run_it("back")
        self.assertEqual((code, said[-1], self.calls()), (0, "NODEB 已退回 v1.0.0", []))
        self.live.joinpath("c.py").touch()
        self.assertEqual(self.run_it("back")[0], 1)

    def test_cut_off_and_given_again(self):
        """Any number of files may be new, with the backup there and the site service down."""
        before = self.state()
        for verb, content in (("apply", {"a.py": b"import b, c", "c.py": b"c"}), ("back", before)):
            files.backup(self.half, self.store, (self.code / "lf_site_pin.py", self.root / "lf-site/authority/order.json"))
            for row in self.rows[3:4] + self.rows[:1]:                                          # c.py is there, a.py is new, nothing else
                files.put(row["target"], files.payload(self.half, row), row["mode"])
            self.unit("lf-site.service").unlink()
            code, said = self.run_it(verb)
            self.assertEqual(code, 0, said)
            self.assertLessEqual(content.items() if verb == "back" else set(content.items()), self.state().items() if verb == "back" else {(k, v[0]) for k, v in self.state().items()})
            self.assertTrue(self.unit("lf-site.service").exists())
            self.assertEqual(self.run_it("back")[0], 0)
            self.assertEqual(self.state(), before)
            shutil.rmtree(self.store)
        (self.store.parent / (self.store.name + ".part")).mkdir()                               # cut off while the backup was written
        (self.store.parent / (self.store.name + ".part") / "000").write_text("half")
        self.assertEqual(self.run_it("apply")[0], 0)

    def test_a_backup_of_something_else(self):
        files.backup(self.half, self.store)
        self.add(self.live / "d.py", None, b"d")
        self.write()
        for verb in ("apply", "back"):
            code, said = self.run_it(verb)
            self.assertEqual((code, self.calls()), (1, []))
            self.assertIn("不是这一次安装的", said[-2])

    def test_in_a_unit_of_its_own(self):
        """`start` answers at once, the same number starts it once, `ask` tells how it ended."""
        self.assertEqual(self.run_it("start", "apply", "apply-1"), (0, []))
        self.assertEqual(self.run_it("start", "apply", "apply-1"), (0, []))
        for _ in range(100):
            row = json.loads(self.run_it("ask", "apply-1")[1][0])
            if row["end"] is not None:
                break
            time.sleep(.1)
        self.assertEqual((row["end"], row["said"].splitlines()[-1]), (0, "NODEB 装好了 v1.0.1"))
        while self.unit("agent-infra-hotfix-apply-1").exists():
            time.sleep(.05)
        self.assertEqual(self.run_it("start", "apply", "apply-1"), (0, []))
        self.assertFalse(self.unit("agent-infra-hotfix-apply-1").exists())
        self.calls()
        before = self.state()
        self.assertEqual(self.run_it("start", "check", "check-1"), (0, []))                     # the one that changes nothing, by the same way
        while not (self.half / "check-1.end").exists():
            time.sleep(.05)
        self.assertEqual((json.loads(self.run_it("ask", "check-1")[1][0])["end"], self.state(), self.calls()), (1, before, []))     # installed, so not to be installed
        for words in (("start", "ask", "ask-1"), ("start", "apply", "../x-1"), ("ask",), ("back", "--mac-is-back"), ()):
            self.assertEqual(subprocess.run([sys.executable, "-IBS", str(self.half / "remote_apply.py"), *words], capture_output=True, timeout=30).returncode, 1)

    def test_one_at_a_time(self):
        """An earlier one that the Mac has lost sight of may still be running."""
        with open(self.half / "run.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            later = threading.Timer(1, lambda: fcntl.flock(lock, fcntl.LOCK_UN))
            later.start()
            begin = time.monotonic()
            self.assertEqual(self.run_it("back")[0], 0)
            self.assertGreater(time.monotonic() - begin, .9)
            later.join()

    def test_a_running_job(self):
        before = self.state()
        for thing, why in (("busy", "a job is running"), ("units/devslot-slot.service", "手工开的开发位"), ("left", "没退净：agentinfra-eval-long-x.service")):
            (self.home / thing).write_text("agentinfra-eval-long-x.service loaded active running a job\n")
            code, said = self.run_it("apply")
            self.assertEqual((code, said[-1]), (1, "没装，什么都没换"))
            self.assertIn(why, said[-2])
            self.assertEqual((self.store.exists(), self.calls(), self.state()), (False, [], before))
            (self.home / thing).unlink()

    def test_a_heavy_ticket_that_is_signed_and_not_started(self):
        before = self.state()
        for name, verbs in (("signed", ("check", "apply")), ("signed-late", ("apply",))):
            (self.home / name).touch()
            for verb in verbs:
                code, said = self.run_it(verb)
                self.assertEqual((code, self.store.exists(), self.state()), (1, False, before))
                self.assertIn("R-HEAVY-1", "".join(said))
            (self.home / name).unlink()
        self.assertEqual(self.calls(), ["locked", "unlocked"])
        self.only()                                                                         # also when nothing has to stop
        (self.home / "signed").touch()
        self.assertEqual(self.run_it("check")[0], 1)
        (self.home / "signed").unlink()
        self.assertEqual(self.run_it("apply")[0], 0)
        (self.home / "signed").touch()
        self.assertEqual(self.run_it("back")[0], 0)                        # going back does not ask

    def test_a_short_run_of_which_nobody_can_say_whether_it_began(self):
        self.assertEqual(self.run_it("apply")[0], 0)
        (self.runs / "run-0001/launch-budget.json").touch()
        (self.home / "old").write_text('{"run-0001": [false, true]}')
        code, said = self.run_it("back")
        self.assertEqual((code, said[-2]), (1, "  run-0001"))
        self.assertIn("说不清起没起跑", said[-3])
        files.check(self.half, installed=True)
        (self.runs / "run-0001/native-running.json").touch()
        self.assertEqual(self.run_it("back")[0], 0)
        (self.runs / "run-0001/native-running.json").unlink()
        self.assertEqual(self.run_it("apply")[0], 1)
        (self.runs / "run-0001/returned.json").touch()                                      # somebody has looked at it
        self.assertEqual(self.run_it("apply")[0], 0)
        self.assertEqual(self.run_it("back")[0], 0)

    def test_a_job_that_came_after_the_look(self):
        """It is asked again under the two locks, before anything stops."""
        (self.home / "late").touch()
        code, said = self.run_it("apply")
        self.assertEqual((code, said[-1], self.calls()), (1, "没装，什么都没换", ["locked", "unlocked"]))
        self.assertTrue(self.unit("lf-site.service").exists())

    def test_service_that_does_not_come_up(self):
        (self.home / "broken").touch()
        code, said = self.run_it("apply")
        self.assertEqual(code, 1)
        self.assertIn("没装好", said[-1])
        self.assertFalse((self.store / files.DONE).exists())
        (self.home / "broken").unlink()
        self.assertEqual(self.run_it("back")[0], 0)
        self.assertTrue(self.unit("lf-site.service").exists())

    def only(self, *services):
        self.services = services
        self.write()

    def test_job_starter_alone_stops_nothing(self):
        self.only("作业启动")
        self.assertEqual(self.run_it("apply")[0], 0)
        self.assertEqual(self.calls(), ["locked", "unlocked"])
        self.assertEqual(self.run_it("back")[0], 0)
        self.assertEqual(self.calls(), ["locked", "unlocked"])

    def seat_switch(self, listed=b"new broker"):
        self.add(self.switch / "devslot.py", (SWITCH % "old").encode(), (SWITCH % "new").encode())
        self.add(self.switch / "broker.py", b"old broker", b"new broker")
        self.add(self.switch / "MANIFEST.sha256", files.digest(b"old broker").encode(), files.digest(listed).encode())
        self.only("开发位开关")

    def test_seat_switch(self):
        self.seat_switch()
        self.assertEqual(self.run_it("apply")[0], 0)
        self.assertEqual(self.calls(), ["locked", "unlocked"])                              # it was off and stays off
        self.assertEqual(self.run_it("back")[0], 0)
        self.assertEqual(self.calls(), ["locked", "unlocked"])
        shutil.rmtree(self.store)
        self.unit("devslot-watch.service").touch()
        self.assertEqual(self.run_it("apply")[0], 0)
        self.assertEqual(self.calls(), ["locked", "stop devslot-watch.service", "unlocked", "watcher on new"])
        self.assertEqual(self.run_it("back")[0], 0)
        self.assertEqual(self.calls(), ["locked", "stop devslot-watch.service", "unlocked", "watcher on old"])
        self.assertEqual(self.run_it("apply")[0], 0)
        self.unit("devslot-watch.service").unlink()                                         # somebody turned it off since
        self.calls()
        self.assertEqual(self.run_it("back")[0], 0)
        self.assertEqual(self.calls(), ["locked", "unlocked"])

    def test_seat_switch_that_does_not_fit_its_list(self):
        self.seat_switch(listed=b"another broker")
        self.unit("devslot-watch.service").touch()
        code, said = self.run_it("apply")
        self.assertEqual(code, 1)
        self.assertIn("清单对不上", said[-2])
        self.assertEqual(self.calls(), ["locked", "stop devslot-watch.service", "unlocked"])
        self.assertEqual(self.run_it("back")[0], 0)                                         # on again, although it was off when going back
        self.assertEqual(self.calls(), ["locked", "unlocked", "watcher on old"])

    def test_programs_of_eval_of_another_release(self):
        self.add(self.code / "lf_eval_pin.py", None, EVAL_PIN)
        self.write()
        (self.home / "late-eval").touch()
        code, said = self.run_it("apply")
        self.assertEqual(code, 1)
        self.assertIn("不是同一版：nodeb resident-example-v1", said[-2])
        self.assertNotIn("site new, b.py bb", self.calls())                                 # the service does not start with them
        self.assertEqual(self.run_it("back")[0], 0)
        shutil.rmtree(self.store)
        (self.home / "late-eval").unlink()
        self.assertEqual(self.run_it("apply")[0], 0)


class Both(Station):
    """The one command on the Mac, with the real program of NODEB behind a made-up login. Only what looks at queues and moves services is made up."""

    def setUp(self):
        super().setUp()
        self.far_live, self.far_half = self.live, self.half
        self.host, self.services, self.rows, self.live = "mac", ("队列",), [], self.home / "mac"
        self.live.mkdir()
        for name, old, new, inplace in (("a.py", b"import b", b"import b, c", False), ("b.py", b"b", b"bb", False), ("rules.yml", b"long old rules", b"rules", True),
                                        ("c.py", None, b"c", False), ("gone.py", b"g", None, False)):
            self.add(self.live / name, old, new, inplace)
        self.write()
        self.up, self.said, self.busy, self.breaks, self.gone, self.reach = {"worker", "driver", "supervisor"}, [], [], {}, [], 0
        self.keep = self.home / "state/backup-v1.0.1"
        for folder in (self.keep.parent, self.home / "health/item07", self.home / "admin/eval-declared/runs"):
            folder.mkdir(parents=True, mode=0o700)
        self.before = self.everything()

        @contextlib.contextmanager
        def locks(live, queue):
            self.told("locked")
            yield
            self.told("unlocked")

        def quiet(live, supervised=True):
            self.told("quiet")
            files.need(not (self.busy and self.busy.pop(0)), "还有作业在跑")

        def service(live, verb, name):
            self.act("supervisor", verb == "on")

        def driver(live, verb):
            if verb == "running":
                files.need("driver" in self.up, "driver is not running")
            else:
                files.need(verb == "stop" or "driver" not in self.up, "launchd already has it")
                self.act("driver", verb == "start")

        def worker(live, verb):
            if verb in ("worker", "worker-undo"):
                self.act("worker", verb == "worker")
            else:
                files.need(("worker" in self.up) == (verb == "worker-check"), "worker")

        def ssh(values, argv):
            """No login: 255. gone says which of the calls find none."""
            self.reach += 1
            if self.gone and self.gone.pop(0):
                return ["/bin/sh", "-c", "echo 'login has ended' >&2; exit 255"]
            return ["/usr/bin/env", "-i", f"HOME={self.home}", f"PLACE_FAKE_CTL={self.ctl}", *argv]

        def look(host, names, folders, values):
            return hotfix.resident.survey(names, folders)
        self.history = self.known = lambda runs: json.dumps({"runs": {row["run"]: True for row in runs}}).encode()
        for thing, name, value in ((hotfix, "quiet", quiet), (hotfix, "history", lambda runs: self.history(runs)), (hotfix, "driver", driver), (hotfix, "service", service), (hotfix, "worker", worker), (hotfix, "Live", self.new_live),
                                   (hotfix, "loaded", lambda live: "driver" in self.up), (hotfix, "green", lambda live: files.need(self.up == {"worker", "driver", "supervisor"}, "健康红了")),
                                   (hotfix.checks, "locks", locks), (hotfix.resident, "version", lambda: ("c" * 40, "v1.0.1")), (hotfix.resident, "look", look),
                                   (hotfix.hotfix_far.cutover_plan, "ssh", ssh), (hotfix.hotfix_far.time, "sleep", lambda _, real=time.sleep: real(.02))):
            patcher = patch.object(thing, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def new_live(self, options=None):
        live = self.now = object.__new__(LIVE)
        live.folder, live.table, live.store, live.admin, live.roots = self.half, files.load(self.half), self.keep, self.home / "admin", {"mac": self.home}
        live.values = {"NODEB_HOME": str(self.home)}
        live.source = SimpleNamespace(target={"health": str(self.home / "health"), "supervisor": str(self.live)})
        live.far = hotfix.hotfix_far.Far(live.values, self.far_half, files.load(self.far_half))
        live.deadline, live.touched, live.done, live.left, live.waiting = None, False, False, [], []
        return live

    def told(self, what):
        """In one list with what NODEB was told, in the order in which it happened."""
        with open(self.home / "calls", "a") as calls:
            calls.write(what + "\n")
        if self.breaks.get(what):
            self.breaks[what] -= 1
            raise files.Refused(what + " 坏了")

    def act(self, name, on):
        if (name in self.up) != on:
            self.told(name + (" on " if on else " off ") + ("new" if (self.live / "c.py").exists() else "old"))
            (self.up.add if on else self.up.discard)(name)

    def everything(self):
        folders = (self.live, self.far_live, self.code, self.root / "lf-site/authority", self.switch)
        return {str(path): (path.read_bytes(), path.stat().st_mode & 0o777) for folder in folders for path in sorted(folder.iterdir())}

    def run_it(self, verb, *more):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = hotfix.main([verb, "--private", "/p", "--out", str(self.out), *more])
        return code, said.getvalue().strip().splitlines()

    def held(self):
        return (self.keep / hotfix.HELD).exists()

    def assert_as_before(self, version="v1.0.0"):
        """Everything runs again and both machines have one version."""
        self.assertEqual((self.up, self.held()), ({"worker", "driver", "supervisor"}, False))
        if version == "v1.0.0":
            self.assertEqual(self.everything(), self.before)
        else:
            files.check(self.half, installed=True)
            files.check(self.far_half, installed=True)
        self.assertTrue(self.unit("lf-site.service").exists())

    def test_there_and_back(self):
        code, said = self.run_it("check")
        self.assertEqual((code, said[-1], self.calls()), (0, "可以装 v1.0.1，什么都没动", ["quiet"]))
        self.assertEqual((self.everything(), self.keep.exists()), (self.before, False))
        code, said = self.run_it("apply")
        self.assertEqual((code, said[-1]), (0, "两端都装好了 v1.0.1"), said)
        # Stopped, empty once more, NODEB, this Mac, started. In this order and between the two entry locks.
        self.assertEqual(self.calls(), ["quiet", "locked", "quiet", "worker off old", "driver off old", "supervisor off old", "quiet",
                                        "locked", "unsite old, b.py b", "unlocked", "site new, b.py bb", "site-verify new, b.py bb",
                                        "supervisor on new", "driver on new", "worker on new", "unlocked"])
        order = lambda *words: [next(n for n, line in enumerate(said) if word in line) for word in words]
        self.assertEqual(order("NODEB｜", "Mac 5 个已换"), sorted(order("NODEB｜", "Mac 5 个已换")))
        self.assertEqual([line.split("用时：")[1].split(" ")[0:2] for line in said if "用时" in line], [["停住", "0"], ["再核一遍没有作业", "0"], ["装", "NODEB"], ["补归还回执", "0"], ["装", "Mac"], ["放开", "0"]])
        self.assert_as_before("v1.0.1")
        code, said = self.run_it("apply")                                       # again: only looks
        self.assertEqual((code, self.calls()), (0, []))
        code, said = self.run_it("back")
        self.assertEqual((code, said[-1]), (0, "两端都已退回 v1.0.0"), said)
        self.assertEqual(order("Mac 已放回", "NODEB｜"), sorted(order("Mac 已放回", "NODEB｜")))
        self.assertEqual(self.calls(), ["quiet", "locked", "quiet", "worker off new", "driver off new", "supervisor off new", "quiet",
                                        "locked", "unsite new, b.py bb", "unlocked", "restart lf-site.service", "site-verify old, b.py b",
                                        "supervisor on old", "driver on old", "worker on old", "unlocked"])
        self.assert_as_before()
        self.assertEqual(self.run_it("apply")[0], 0)                            # and once more, with the same backup

    def test_check_apply_and_back_with_an_independent_scoring_install(self):
        old, new = (json.dumps(pins).encode() for pins in (JobPolicy.BEFORE, JobPolicy.AFTER))
        station = (("mac", self.home, self.half, "jobs"), ("nodeb", self.root, self.far_half, "jobs-nodeb"))
        for host, root, half, place in station:
            code = root / "jobs/code"
            code.mkdir(parents=True)
            setup = (RUNTIME / "resident/jobs/setup.py").read_text()
            # NODEB's fake login runs on this Mac. Choose the real NODEB paths in that copy.
            setup = setup.replace('MAC = sys.platform == "darwin"', f"MAC = {host == 'mac'}")
            (code / "setup.py").write_text(setup)
            pins = code / "pins.json"
            files.put(pins, old, "0400")
            table = files.load(half)
            table["rows"].append(dict(name=place + "/pins.json", target=str(pins), file="job-pins",
                                      old=files.digest(old), old_mode="0400", new=files.digest(new), mode="0400", inplace=False))
            (half / "files/job-pins").write_bytes(new)
            (half / "table.json").write_text(json.dumps(table))

        for release in ("first", "second"):
            with self.subTest(release=release):
                score = self.root / "nodeb-eval/code/workflows"
                untouched = [score / name for name in ("peer-scorer.py", "peer-scorer/tickets.json", "peer-scorer/reruns.json", "peer-scorer/kit/known/example")]
                for path in untouched:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    files.put(path, (release + path.name).encode(), "0400")
                initial = [path.read_bytes() for path in untouched]
                score_digest = files.digest(initial[0]).removeprefix("sha256:")
                policies = [JobPolicy.policy_documents(root, host == "mac", score_digest)[:2] for host, root, _, _ in station]
                for verb, expected in (("check", JobPolicy.BEFORE), ("apply", JobPolicy.AFTER), ("back", JobPolicy.BEFORE)):
                    code, said = self.run_it(verb)
                    self.assertEqual(code, 0, said)
                    self.assertEqual([path.read_bytes() for path in untouched], initial)
                    for short, pin in policies:
                        raw = short.read_bytes()
                        workflows = json.loads(raw)["workflows"]
                        self.assertEqual(workflows["peer-scorer"]["module_sha256"], score_digest)
                        self.assertEqual(workflows["declared-command"]["module_sha256"], expected["short_module"])
                        self.assertEqual(pin.read_text().strip(), files.digest(raw).removeprefix("sha256:"))

    def test_seat_unit_is_packaged_installed_and_restored_with_a_reload_notice(self):
        name = "lf-dev-seat.service"
        target = self.home / ".config/systemd/user" / name
        target.parent.mkdir(parents=True)
        old, new = b"[Service]\nCPUAffinity=7 8\n", (ROOT / "config/dual-host-example/dev-slot/seat/units/dev-seat.service").read_bytes()
        files.put(target, old, "0644")
        row = dict(place="dev-site-units", path=name, host="nodeb", target=str(target), mode="0644")
        before, after = ({"files": [dict(row, sha256=files.digest(content))], "tag": tag, "commit": "c" * 40}
                         for content, tag in ((old, "v1.0.0"), (new, "v1.0.1")))
        diff = hotfix.compare(before, after)["nodeb"]
        self.assertEqual([(r["service"], r["inplace"]) for r in diff], [(hotfix.SITE, False)])
        for other_place, other_file in (("lf-site-units", "lf-site.service"), ("dev-site-units", name + ".d/90-agentinfra-lf-limits.conf")):
            with self.assertRaisesRegex(files.Refused, other_place):
                hotfix.compare(before, dict(after, files=[dict(after["files"][0], place=other_place, path=other_file)]))

        source, package = self.home / "render", self.home / "generated"
        (source / "dev-site-units").mkdir(parents=True)
        (source / "dev-site-units" / name).write_bytes(new)
        hotfix.write_half(package, "nodeb", diff, source, before["tag"], after)
        packaged = package / "nodeb"
        unit_row, = files.load(packaged)["rows"]
        self.assertEqual(files.payload(packaged, unit_row), new)
        self.assertEqual(files.check(packaged), 1)

        remote = files.load(self.far_half)
        remote["rows"].append(unit_row)
        (self.far_half / "table.json").write_text(json.dumps(remote))
        shutil.copy(packaged / "files" / unit_row["file"], self.far_half / "files")
        (self.home / "seat-reload-pending").touch()
        code, said = self.run_it("check")
        self.assertEqual((code, said[-1], target.read_bytes()), (0, "可以装 v1.0.1，什么都没动", old))

        notice = "NODEB 请核对 NeedDaemonReload，若为 yes，手工重载用户级 systemd 后才能开位"
        code, said = self.run_it("apply")
        self.assertEqual((code, said[-1], files.seen(target)), (0, "两端都装好了 v1.0.1。" + notice, (unit_row["new"], "0644")), said)
        self.assertTrue((self.store / files.DONE).exists())
        self.assert_as_before("v1.0.1")
        code, said = self.run_it("back")
        self.assertEqual((code, said[-1], files.seen(target)), (0, "两端都已退回 v1.0.0。" + notice, (unit_row["old"], "0644")), said)
        self.assertFalse((self.store / files.DONE).exists())
        self.assert_as_before()
        self.assertNotIn("unexpected", "\n".join(self.calls()))

    def test_work_in_progress(self):
        for busy, touched in (([True], False), ([False, True], False), ([False, False, True], True)):
            with self.subTest(busy):
                self.busy = list(busy)
                code, said = self.run_it("apply")
                self.assertEqual(code, 1)
                self.assertIn("还有作业在跑", "".join(said))
                self.assertIn("什么都没换", said[-1])
                self.assert_as_before()
                self.assertEqual("worker off old" in self.calls(), touched)     # the third look comes after the stop, and all starts again
        self.busy = [True]
        self.assertEqual(self.run_it("check")[1][-1], "现在不能装，什么都没动")

    def test_files_of_neither_version(self):
        for path in (self.live / "b.py", self.far_live / "b.py"):
            path.chmod(0o600)
            for verb in ("check", "apply"):
                code, said = self.run_it(verb)
                self.assertEqual((code, "off old" in "".join(self.calls()), self.keep.exists()), (1, False, False))
                self.assertIn(str(path), "".join(said))
            path.chmod(0o400)

    def test_a_heavy_ticket_is_seen_before_anything_stops(self):
        (self.home / "signed").touch()
        for verb in ("check", "apply"):
            code, said = self.run_it(verb)
            self.assertEqual((code, self.calls(), self.keep.exists()), (1, [], False))
            self.assertIn("R-HEAVY-1", "".join(said))
        (self.home / "signed").unlink()
        self.assertEqual(self.run_it("apply")[0], 0)
        (self.home / "signed").touch()
        self.assertEqual(self.run_it("back")[0], 0)                             # going back does not ask

    def test_a_short_run_of_which_nobody_can_say_whether_it_began(self):
        (self.runs / "run-0001/launch-budget.json").touch()
        receipt = self.runs / "run-0001/returned.json"
        self.olds(**{"run-0001": [False, True]})
        for verb, before, then in (("check", "v1.0.0", "v1.0.0"), ("apply", "v1.0.0", "v1.0.1"), ("back", "v1.0.1", "v1.0.0")):
            receipt.unlink(missing_ok=True)
            code, said = self.run_it(verb)
            self.assertEqual((code, self.calls()), (1, []))
            self.assertRegex("\n".join(said), r"说不清起没起跑.*\n.*/resident/short-lane/give_back\.py'? run-0001 --go msg_x{12}\n")
            self.assert_as_before(before)
            receipt.touch()                                                     # a person has looked and gave it its receipt: no longer in the way
            code, said = self.run_it(verb)
            self.assertEqual(code, 0, said)
            self.assert_as_before(then)
            self.calls()

    def olds(self, **rows):
        (self.home / "old").write_text(json.dumps(rows))

    def written(self):
        return [call for call in self.calls() if call.startswith("receipt")]

    ORDER = "msg_"+"a1"*6
    GO = ("--go", ORDER)

    def test_receipts_for_old_tickets(self):
        self.olds(heavy1=[True, True], light1=[False, True], light2=[False, False])
        code, said = self.run_it("check")
        self.assertEqual((code, self.written()), (0, []), said)
        self.assertIn("3 张旧短票要补，补不上的 1 张都是轻票", "".join(said))
        code, said = self.run_it("apply")                                       # without the number of the order nothing begins
        self.assertEqual((code, "worker off old" in self.calls()), (1, False))
        self.assertIn("--go", "".join(said))
        code, said = self.run_it("apply", *self.GO)
        self.assertEqual((code, said[-1]), (0, "两端都装好了 v1.0.1"), said)
        self.assertIn("light2 cannot", "".join(said))
        calls = self.calls()
        where = [calls.index(call) for call in ("site-verify new, b.py bb", "receipt heavy1 "+self.ORDER, "receipt light1 "+self.ORDER, "receipt light2 "+self.ORDER, "supervisor on new")]
        self.assertEqual(where, sorted(where))                                  # after the newer programs, before anything can begin
        self.assertEqual(self.run_it("back")[0], 0)
        self.assertTrue((self.runs / "heavy1/returned.json").exists())          # it stays, the older programs do not mind it
        self.assertEqual(self.written(), [])

    def test_a_heavy_one_that_cannot_get_its_receipt(self):
        self.olds(heavy1=[True, False], light1=[False, True])
        for verb, more in (("check", ()), ("apply", self.GO)):
            code, said = self.run_it(verb, *more)
            self.assertEqual((code, "worker off old" in self.calls()), (1, False))
            self.assertIn("heavy1  no history", "".join(said))

    def answers(self, *good):
        """Which of the readings of the native history give an answer: the first is the one before anything stops."""
        left = list(good)
        def history(runs):
            files.need(left.pop(0), "no answer")
            return self.known(runs)
        self.history = history
        return left

    def test_the_newer_version_does_not_open_without_every_heavy_receipt(self):
        self.olds(heavy1=[True, True], light1=[False, True], light2=[False, False])
        left = self.answers(True, False, False)
        code, said = self.run_it("apply", *self.GO)
        self.assertEqual((code, left, self.written()), (1, [], []))
        self.assertIn("Mac 现在是 v1.0.0，两边都照原样", said[-1])
        self.assertTrue(said[-1].endswith("没有归还回执：heavy1"), said[-1])
        self.assert_as_before()
        self.answers(True, False, True)                                         # the second time it is there
        code, said = self.run_it("apply", *self.GO)
        self.assertEqual((code, said[-1]), (0, "两端都装好了 v1.0.1"), said)
        self.assertEqual(self.written(), [f"receipt {run} {self.ORDER}" for run in ("heavy1", "light1", "light2")])     # light2 cannot, and that is no reason
        self.assert_as_before("v1.0.1")

    def test_one_that_the_second_time_does_not_get_either(self):
        """Tried twice, both go back, what was written stays."""
        self.olds(heavy1=[True, True], heavy2=[True, True])
        (self.home / "refused").write_text("heavy2")
        code, said = self.run_it("apply", *self.GO)
        self.assertEqual(code, 1)
        self.assertEqual(self.written(), [f"receipt {run} {self.ORDER}" for run in ("heavy1", "heavy2", "heavy2")])
        self.assertTrue(said[-1].endswith("没有归还回执：heavy2"), said[-1])
        self.assertTrue((self.runs / "heavy1/returned.json").exists())
        self.assert_as_before()

    def test_installed_already_and_one_without_a_receipt(self):
        self.assertEqual(self.run_it("apply")[0], 0)
        self.olds(heavy1=[True, True])
        self.calls()
        code, said = self.run_it("apply", *self.GO)
        self.assertEqual((code, self.calls()), (1, []))                         # told, and nothing is stopped, written or put back
        self.assertRegex(said[-1], "Mac 现在是 v1.0.1，收单也放开了.*没有归还回执：heavy1$")
        self.assert_as_before("v1.0.1")
        self.up.discard("worker")                                               # and whether it works is looked at too
        self.assertIn("健康红了", "".join(self.run_it("apply")[1]))

    def test_receipts_that_break(self):
        self.olds(light1=[False, True])
        (self.home / "torn").touch()
        code, said = self.run_it("apply", *self.GO)
        self.assertEqual((code, self.written()), (1, ["receipt light1 "+self.ORDER]))
        self.assertIn("补回执的程序出错，退出 20：light1", "".join(said))
        self.assert_as_before()

    def test_another_package_on_nodeb(self):
        self.assertEqual(self.run_it("apply")[0], 0)
        self.calls()
        (self.home / ".agent-infra-resident/hotfix-v1.0.1/files/000").write_bytes(b"not what was sent")
        code, said = self.run_it("back")
        self.assertEqual((code, self.calls()), (1, ["quiet"]))
        self.assertIn("is another package: files/000", "".join(said))

    def test_a_step_that_fails_puts_both_back(self):
        def station(name):
            (self.home / name).touch()
        for why, begin in (("NODEB 的站点起不来", lambda: station("broken")), ("NODEB 有了刚签的大内存票", lambda: station("signed-late")), ("NODEB 起不了单元", lambda: station("no-units")),
                           ("监督器起不来", lambda: self.breaks.update({"supervisor on new": 1})), ("驱动起不来", lambda: self.breaks.update({"driver on new": 1})),
                           ("后台起不来", lambda: self.breaks.update({"worker on new": 1})), ("驱动停不下", lambda: self.breaks.update({"driver off old": 1}))):
            with self.subTest(why):
                begin()
                code, said = self.run_it("apply")
                self.assertEqual(code, 1)
                self.assertRegex(said[-1], "两边都照原样|什么都没换")
                self.assert_as_before()
                if why == "驱动起不来":                                         # what was up already goes down again before the files go back
                    self.assertIn("supervisor off new", self.calls())
                for name in ("broken", "signed-late", "no-units", "calls"):
                    (self.home / name).unlink(missing_ok=True)
        with patch.object(files, "place", side_effect=files.Refused("换到这里时变了")):
            code, said = self.run_it("apply")
        self.assertIn("没装好，已经放开收单。Mac 现在是 v1.0.0，两边都照原样", said[-1])
        self.assert_as_before()
        self.assertEqual(self.run_it("apply")[0], 0)

    def test_a_signal(self):
        """The handler itself is called: no signal is sent."""
        real = files.place
        def told(folder, store):
            real(folder, store)
            hotfix.signal.getsignal(hotfix.signal.SIGTERM)(hotfix.signal.SIGTERM, None)
        was = hotfix.signal.getsignal(hotfix.signal.SIGTERM)
        with patch.object(files, "place", told):
            code, said = self.run_it("apply")
        self.assertEqual(code, 1)
        self.assertIn("收到 SIGTERM", "".join(said))
        self.assert_as_before()
        self.assertEqual(hotfix.signal.getsignal(hotfix.signal.SIGTERM), was)

    def test_login_that_ends(self):
        """1 stuck runs, 2 heavy tickets, 3 receipts, 4 sent, 5 started, from 6 on asked. On the way back there is no 2 and no 3."""
        self.gone = [False] * 5 + [True] * 4                                    # away for a while: only waits
        code, said = self.run_it("apply")
        self.assertEqual(code, 0, said)
        self.assertIn("连不上 NODEB：login has ended", "".join(said))
        self.gone = [False] * 2 + [True] * 2                                    # not even started at first
        self.assertEqual(self.run_it("back")[0], 0)
        self.assert_as_before()
        self.calls()
        with patch.object(hotfix.hotfix_far, "LOST", 0):
            self.gone = [False] * 4 + [True] * 99                               # for good: not started there
            code, said = self.run_it("apply")
            self.assertEqual((code, self.up, self.held()), (1, {"worker", "driver", "supervisor"}, False))
            self.assertIn("已经放开收单。Mac 现在是 v1.0.0，NODEB 那一半做到哪一步不知道", said[-1])
            self.assertEqual(self.everything(), self.before)
            self.gone = [True]                                                  # before anything stops
            self.calls()
            self.assertEqual(self.run_it("apply")[0], 1)
            self.assertNotIn("worker off old", self.calls())
            self.gone = []
            self.assertEqual(self.run_it("apply")[0], 0)
            self.gone = [False] * 2 + [True] * 99                               # on the way back, and NODEB had not begun: this Mac fits it as it was
            code, said = self.run_it("back")
            self.assertEqual(code, 1)
            self.assertIn("Mac 现在是 v1.0.1", said[-1])
            self.assert_as_before("v1.0.1")
            self.gone = [False] * 3 + [True] * 99                               # NODEB had begun and ends by itself: this Mac stays with the older one
            code, said = self.run_it("back")
            self.assertIn("Mac 现在是 v1.0.0，NODEB 那一半做到哪一步不知道", said[-1])
            for _ in range(200):
                if not any((self.home / "units").glob("agent-infra-hotfix-*")):
                    break
                time.sleep(.05)
            self.assert_as_before()
            self.gone = []
            self.assertEqual(self.run_it("back")[0], 0)
        self.assert_as_before()

    def test_too_long(self):
        for name, value in (("WAY_BACK", hotfix.LIMIT), ("LAST", 0)):
            patcher = patch.object(hotfix, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        code, said = self.run_it("apply")
        self.assertEqual(code, 1)
        self.assertIn("到时间了", "".join(said))
        self.assert_as_before()

    def test_too_long_on_this_mac(self):
        real = files.place
        def slow(folder, store):
            real(folder, store)
            self.now.deadline = time.time() - 1
        with patch.object(files, "place", slow):
            code, said = self.run_it("apply")
        self.assertEqual(code, 1)
        self.assertIn("太久了", "".join(said))
        self.assertNotIn("supervisor on new", self.calls())
        self.assert_as_before()

    def crash(self, verb):
        """As a kill leaves it: stopped and noted, NODEB done, one file of this Mac new."""
        live = self.new_live()
        if not self.keep.exists():
            files.backup(self.half, self.keep)
        files.put(self.keep / hotfix.HELD, b"{}", "0400")
        self.up.clear()
        live.far.send()
        live.far.run("apply", time.time() + 30)
        files.put(self.rows[3]["target"], b"c", "0400")
        self.calls()

    def test_killed_in_the_middle(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.crash("apply")
        self.busy = [True]                                                      # refused: it does not stay stopped for that
        code, said = self.run_it("apply")
        self.assertEqual(code, 1, said)
        self.assert_as_before()
        for verb, version in (("apply", "v1.0.1"), ("back", "v1.0.0")):
            with self.subTest(verb), contextlib.redirect_stdout(io.StringIO()):
                self.run_it("back")
                self.crash(verb)
                code, said = self.run_it(verb)
                self.assertEqual(code, 0, said)
                self.assert_as_before(version)
        with contextlib.redirect_stdout(io.StringIO()):
            self.crash("apply")
        self.gone = [True] * 99                                                 # and no login either
        with patch.object(hotfix.hotfix_far, "LOST", 0):
            code, said = self.run_it("apply")
        self.assertEqual((code, self.up, self.held()), (1, {"worker", "driver", "supervisor"}, False))
        self.assertIn("Mac 现在是 v1.0.0，NODEB 那一半做到哪一步不知道", said[-1])

    def test_recovered_batch_allows_a_stopped_install_to_resume_or_go_back(self):
        plan, batch, _, _, _ = recovered_batch(self.home)
        quiet = hotfix.quiet
        observations = []

        def check_when_stopped(live, supervised=True):
            observations.append((self.held(), supervised, hotfix.checks.batch(plan)["name"]))
            quiet(live, supervised)

        with patch.object(Path, "home", return_value=self.home), patch.object(hotfix, "quiet", check_when_stopped):
            for verb, version in (("apply", "v1.0.1"), ("back", "v1.0.0")):
                with self.subTest(verb), contextlib.redirect_stdout(io.StringIO()):
                    self.crash(verb)
                    code, said = self.run_it(verb)
                    self.assertEqual(code, 0, said)
                    self.assert_as_before(version)
        self.assertEqual(observations, [(True, False, batch)] * 2)

    def test_what_does_not_start_again_stays_noted(self):
        self.breaks = {"supervisor on new": 1, "supervisor on old": 1}
        code, said = self.run_it("apply")
        self.assertEqual((code, self.held()), (1, True))
        self.assertIn("还停着", said[-1])
        self.assertEqual(self.everything(), self.before)
        self.assertEqual(self.run_it("back")[0], 0)
        self.assert_as_before()

    def test_a_mixture_does_not_start(self):
        def torn(folder, store):
            files.put(self.live / "a.py", b"somebody else", "0400")
            raise OSError("disk")
        with patch.object(files, "place", torn):
            code, said = self.run_it("apply")
        self.assertEqual((code, self.held(), self.up), (1, True, set()))
        self.assertIn("还停着", said[-1])

    def test_way_back_that_nodeb_refuses(self):
        self.assertEqual(self.run_it("apply")[0], 0)
        (self.home / "busy").touch()
        with patch.object(files, "place", side_effect=files.place) as place:
            code, said = self.run_it("back")
        self.assertEqual((code, place.call_count), (1, 1))                      # the newer files of this Mac again
        self.assertIn("Mac 现在是 v1.0.1", said[-1])
        self.assert_as_before("v1.0.1")

    def test_runs_that_only_the_new_programs_can_close(self):
        self.assertEqual(self.run_it("apply")[0], 0)
        self.calls()
        run = self.home / "admin/eval-declared/runs/run-0001"
        run.mkdir()
        for name in ("cancel-intent.json", "arm-intent.json"):
            (run / name).touch()
        code, said = self.run_it("back")
        self.assertEqual((code, self.calls()), (1, []))
        self.assertIn("eval-declared/code/entry.py reconcile eval-nodeb-declared-v1 run-0001", "".join(said))
        for name in ("gate97-closed.json", "release-intent.json", "finished.json"):
            (run / name).touch()
            self.assertIsNone(hotfix.open_ends(self.new_live()))
            (run / name).unlink()
        (run / "arm-intent.json").rename(run / "start-intent.json")             # a start without an answer, withdrawn or not
        (run / "cancel-intent.json").rename(run / "release-intent.json")
        code, said = self.run_it("back")
        self.assertEqual((code, self.calls()), (1, []))
        self.assertIn("run-0001", "".join(said))
        for name in ("gate97-closed.json", "payload-started.json", "finished.json"):
            (run / name).touch()
            self.assertIsNone(hotfix.open_ends(self.new_live()))
            (run / name).unlink()
        (run / "start-intent.json").unlink()
        self.assertEqual(self.run_it("back")[0], 0)

    def test_programs_of_eval_of_another_release(self):
        """Seen while everything is still down, so the driver never starts with them."""
        self.add(self.live / "lf_eval_pin.py", None, EVAL_PIN)
        self.write()
        (self.home / "late-eval").touch()
        with patch.object(Path, "home", lambda: self.home):
            code, said = self.run_it("apply")
            self.assertEqual(code, 1)
            self.assertIn("不是同一版：mac " + self.home.name, "".join(said))
            self.assertNotIn("driver on new", self.calls())
            self.assert_as_before()
            (self.home / "late-eval").unlink()
            self.assertEqual(self.run_it("apply")[0], 0)

    def test_approval_time(self):
        now = int(time.time())
        for wrong in (now + 3600, now - 13 * 3600):
            self.assertEqual(self.run_it("apply", "--approved-at", str(wrong))[0], 1)
            self.assert_as_before()
        self.assertEqual(self.run_it("apply", "--approved-at", str(now - 60))[0], 0)
        path = self.home / "health/item07/login.json"
        self.assertEqual((json.loads(path.read_text()), path.stat().st_mode & 0o777), ({"approved_at": now - 60}, 0o600))

    def test_nothing_that_has_to_stop(self):
        self.services = ()
        self.write()
        table = files.load(self.far_half)
        (self.far_half / "table.json").write_text(json.dumps({**table, "rows": [], "services": []}))
        for verb in ("apply", "back"):
            self.assertEqual(self.run_it(verb)[0], 0)
        real, count = files.put, []
        def cut(target, *more):
            count.append(target)
            if len(count) == 2:
                raise OSError("disk")
            real(target, *more)
        with patch.object(files, "put", cut):
            code, said = self.run_it("apply")
        self.assertEqual(code, 1)
        self.assertIn("Mac 现在是 v1.0.0，两边都照原样", said[-1])
        self.assertEqual((self.calls(), self.everything(), self.reach), ([], self.before, 0))

    def test_booking_table(self):
        self.assertNotIn("预约表", "".join(self.run_it("apply")[1] + self.run_it("back")[1]))
        shutil.rmtree(self.keep)
        shutil.rmtree(self.store)
        shutil.rmtree(self.home / ".agent-infra-resident/hotfix-v1.0.1")
        table = files.load(self.far_half)
        table["rows"][3]["name"] = "nodeb/eval-long/code/bookings.py"
        (self.far_half / "table.json").write_text(json.dumps(table))
        self.assertNotIn("预约表", "".join(self.run_it("apply")[1]))
        self.assertIn("预约表", "".join(self.run_it("back")[1]))

    def test_hotfix_recognizes_reboot_mac_budget_settle_and_after_boot(self):
        """hotfix.kind 与 prepare/compare 认得 reboot-mac 下的新增脚本与 after-boot.json，check/place/restore 能装能退。"""
        self.assertEqual(hotfix.kind("mac", "reboot-mac/akmatori_budget_settle.py"), (True, None))
        self.assertEqual(hotfix.kind("mac", "reboot-mac/after-boot.json"), (True, None))

        old_after = json.dumps([{"id": "lf-site", "host": "nodeb"}]).encode()
        new_after = (ROOT / "config/dual-host-example/reboot/node-a/after-boot.json").read_bytes()
        settle_bytes = (ROOT / "runtime/recovery/akmatori_budget_settle.py").read_bytes()

        old_idx = {"files": [
            {"host": "mac", "place": "reboot-mac", "path": "after-boot.json",
             "target": "/example-home/reboot/after-boot.json", "sha256": files.digest(old_after), "mode": "0600"},
        ]}
        new_idx = {"files": [
            {"host": "mac", "place": "reboot-mac", "path": "after-boot.json",
             "target": "/example-home/reboot/after-boot.json", "sha256": files.digest(new_after), "mode": "0600"},
            {"host": "mac", "place": "reboot-mac", "path": "akmatori_budget_settle.py",
             "target": "/example-home/reboot/akmatori_budget_settle.py", "sha256": files.digest(settle_bytes), "mode": "0600"},
        ]}
        compared = hotfix.compare(old_idx, new_idx)
        self.assertEqual(compared["nodeb"], [])
        self.assertEqual([row["name"] for row in compared["mac"]],
                         ["reboot-mac/after-boot.json", "reboot-mac/akmatori_budget_settle.py"])
        self.assertIsNone(compared["mac"][1]["old"])
        self.assertEqual(compared["mac"][1]["mode"], "0600")


if __name__ == "__main__":
    unittest.main()
