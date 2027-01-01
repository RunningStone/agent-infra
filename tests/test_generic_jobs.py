"""通用提交：在临时目录里按仓库生成两端的程序，用替身代替队列和 ssh，走完短票和长票。"""
from tests.runtime_fixture import RUNTIME
import ast
import base64
import contextlib
import fcntl
import hashlib
import importlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from integration import phase as switch
from integration import resident
from tests import lane_papers as papers_of_the_lanes
from tests.switch_turns import turning
from tests.test_nodeb_login import SSH

GEN = "resident-example-v1"
KEY = "ALPHA#101"
SITE_DIR = resident.ROOT / "config/dual-host-example"
RUNTIME_DIR = RUNTIME
NAMES = ("spec", "nodeb_login", "phase_switch", "job", "setup", "receive", "authority", "order_model", "protected_io", "long_ticket", "coexist", "joint", "schedd_gate", "long_resources", "trial_budget", "lf_eval_light", "lf_fixed_cores")


def values(home):
    rows = {}
    for line in (SITE_DIR / "resident/private.env.example").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name = line.partition("=")[0]
            rows[name] = "0" * 64 if name.endswith(("_SHA", "_SEAL", "_CONTRACT")) or name.endswith("SEAL") else "msg_" + "0" * 12 if name.startswith("MSG_") else "example-" + name.lower().replace("_", "-")
    rows.update(MAC_HOME=str(home / "mac"), NODEB_HOME=str(home / "nodeb"), NODE_A_HOME=str(home / "mac"), NODE_B_HOME=str(home / "nodeb"),
                GUEST_HOME="/guest", MAC_OUTPUTS=str(home / "outputs"), NODE_A_OUTPUTS=str(home / "outputs"), ACCOUNT="example", COMPUTE="Example")
    return rows


class Base(unittest.TestCase):
    """每条测试一套新的目录。两端各有自己的家目录，模块按端分开载入。"""

    def contract(self, base, run):
        """given_back.py 只看签发文件算出的合同摘要。"""
        sys.modules.pop("given_back", None)
        with mock.patch.object(sys, "path", [*sys.path, str(self.far / "eval-long/code")]):
            return importlib.import_module("given_back").contract(base, run)

    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(os.umask, os.umask(0o077))
        modules = mock.patch.dict(sys.modules)          # NAMES are thrown out again and again; other test modules in this process keep theirs
        modules.start()
        cls.addClassCleanup(modules.stop)
        cls.kept = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        cls.addClassCleanup(cls.kept.cleanup)
        cls.top = Path(cls.kept.name)
        private = cls.top / "private.env"
        private.write_text("".join(f"{k}={v}\n" for k, v in values(cls.top).items()), encoding="utf-8")
        private.chmod(0o600)
        plan = resident.Plan(private, {})
        wanted = ("jobs", "jobs-nodeb", "jobs-short", "jobs-long", "nodeb", "supervisor", "eval", "dev-seat-mac", "dev-slot-home", *(name for name, place in plan.places.items() if place["to"].endswith("eval-long/code")))
        for row in plan.rows:
            if row["place"] in wanted:
                path = Path(row["target"])
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(plan.content(f"{row['place']}/{row['path']}"))
                path.chmod(int(row["mode"], 8))

    def setUp(self):
        self.mac, self.far = (self.top / one / ".agent-infra-resident" / GEN for one in ("mac", "nodeb"))
        self.short, self.long = self.mac / "supervisor-retry-02/eval-declared", self.mac / "supervisor-retry-02/eval-long"
        fresh = [self.top / "stages", self.mac / "supervisor-retry-02/a2", self.mac / "jobs/runs", self.mac / "jobs/keys", self.far / "jobs/runs"]
        for base in (self.short, self.long, self.far / "nodeb-eval", self.far / "eval-long"):
            fresh += [base / "runs", base / "authority/approvals", base / "inputs", base / "receipts", base / "connections"]
        for folder in fresh:
            subprocess.run(["/bin/rm", "-rf", str(folder)], check=True)     # inside this test's own temporary folder
            folder.mkdir(mode=0o700, parents=True)
        for base in (self.short, self.far / "nodeb-eval"):
            self.put(base / "authority/policy.json", {"schema": "agentinfra.eval-policy/1", "eval_identities": ["eval-desk"], "workflows": {}}, base / "code/policy.sha256")
        for base in (self.long, self.far / "eval-long"):
            self.put(base / "authority/long-policy.json", {"schema": "agentinfra.long-policy/1", "eval_identities": ["eval-desk"], "workflows": {}, "grants": {"some-older-run-1": "0" * 64}}, base / "code/long-policy.sha256")
        self.setups = {side: self.load(root, "setup", root / "jobs/code") for side, root in (("mac", self.mac), ("nodeb", self.far))}
        for side, module in self.setups.items():
            module.MAC = side == "mac"
            module.SHORT = self.short if side == "mac" else self.far / "nodeb-eval"
            module.LONG = self.long if side == "mac" else self.far / "eval-long"
            module.policy(True)
        self.J = self.load(self.mac, "job", self.mac / "jobs/code")
        # 只替换模拟提交端的磁盘读数，输入复制和校验仍走真实文件系统。
        self.J.shutil = mock.Mock(wraps=self.J.shutil)
        self.J.shutil.disk_usage.return_value = types.SimpleNamespace(free=64 * 2**30)
        self.R = self.load(self.far, "receive", self.far / "jobs/code")
        self.real = types.SimpleNamespace(far=self.J.far, entry=self.J.entry, operator=self.J.operator)
        self.J.far, self.J.entry, self.J.operator = self.reach, self.entry, self.operator
        self.R.headroom = lambda add: None
        self.R.survey = lambda q: {"cores": list(range(q["cpus"])), "peer_clearance": "msg_" + "c" * 12, "same_device": True, "memory_free_mib": 30000, "full": None, "at": int(time.time())}
        self.R.VERBS["survey"] = self.R.survey
        self.at_lock, self.seats = [], set                         # what happens on taking team-alpha's lock; the threads of a development seat
        self.R.site_pool = lambda: types.SimpleNamespace(transaction=self.locked, seat_now=lambda: self.seats(),
                                                        sibling_set=lambda n: {n, n + 12}, exclusive_short_gap=lambda: None)
        self.R.VERBS["bookings"] = lambda q: {"state": "kept", "again_at": int(time.time()) + 180}
        (self.mac / "jobs/bookings.json").unlink(missing_ok=True)
        self.R.stage = lambda run: self.top / "stages" / run / "case"
        now = int(time.time())
        self.put(self.mac / "transport/hot-epochs.json", {"active": "b1"})
        self.put(self.top / "mac/Library/Application Support/Example/overlays/resident-overlays-v1/production-identity-20261228/prod-v1/b1/activation.json", {"renew_at": now + 2000, "activated_at": now - 200})
        self.put(self.mac / "supervisor-retry-02/a2/hot-runtime.json", {"locator_until": now + 90000})
        (self.mac / "supervisor-retry-02/a2-v2").mkdir(mode=0o700, exist_ok=True)
        self.allow(KEY)
        self.calls, self.away = [], False

    @contextlib.contextmanager
    def locked(self):
        """team-alpha's site.lock on NODEB. The real one is in test_dev_seat_waits."""
        for act in self.at_lock:
            act()
        yield

    def put(self, path, value, pin=None):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        raw = value if type(value) is bytes else (json.dumps(value) + "\n").encode()
        for one, text in ((path, raw), *([(pin, (hashlib.sha256(raw).hexdigest() + "\n").encode())] if pin else [])):
            one.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            one.unlink(missing_ok=True)
            one.write_bytes(text)
            one.chmod(0o400)

    def load(self, root, name, folder):
        for one in NAMES:
            sys.modules.pop(one, None)
        home = root.parents[1]
        with mock.patch.dict(os.environ, {"HOME": str(home)}), mock.patch.object(sys, "path", [str(folder), *sys.path]):
            loader = importlib.util.spec_from_file_location(name, folder / (name + ".py"))
            module = importlib.util.module_from_spec(loader)
            loader.loader.exec_module(module)
        module.path_of_side, module.home_of_side = list(dict.fromkeys([str(folder), str(root / "eval-long/code"), str(root / "nodeb-eval/code")])), home
        return module

    def allow(self, *keys, phase="trial"):
        self.put(self.mac / "phase.json", {"schema": "agent-infra.phase/1", "phase": phase, "allow": list(keys), "changed_at": 1, "go": "example" if phase == "handed-over" else None})

    # ---- stand-ins

    def reach(self, words, data=b"", out=None, seconds=0):
        """ssh 的替身：同一进程里直接叫 NODEB 那一端。"""
        if self.away:
            raise self.J.Later("NODEB cannot be reached")
        self.calls.append(words[0])
        for one in NAMES[5:]:
            sys.modules.pop(one, None)
        sys.modules["spec"] = self.R.S
        raw = data.read() if hasattr(data, "read") else data
        said = types.SimpleNamespace(buffer=io.BytesIO())
        with mock.patch.dict(os.environ, {"HOME": str(self.top / "nodeb")}), mock.patch.object(sys, "path", [*self.R.path_of_side, *sys.path]), \
                mock.patch.object(self.R.sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(raw))), mock.patch.object(self.R.sys, "stdout", said), \
                mock.patch.object(self.R.socket, "gethostname", lambda: "nodeb"), mock.patch.object(self.R.fcntl, "flock", lambda *_: None):
            try:
                self.R.main(words)
            except (OSError, ValueError, KeyError, IndexError, TypeError) as why:
                raise self.J.S.Refused(str(why)) from why
        if out:
            out.write(said.buffer.getvalue())
            return None
        return said.buffer.getvalue()

    def entry(self, verb, run):
        self.calls.append("entry " + verb)
        folder = self.short / "runs" / run
        job = "submit@submit#90.0#1"
        if verb == "submit":
            if not folder.exists():
                folder.mkdir(mode=0o700)
                self.put(folder / "submit-intent.json", {"run": run})
                self.put(folder / "native-held.json", {"job": job})
            return {"state": "held", "native": {"globaljobid": job}}
        if verb == "cancel":
            self.put(folder / "cancel-intent.json", {"job": job})
            self.put(folder / "unstarted.json", {"job": job})
            return {"state": "removed", "native": {"globaljobid": job}}
        why = self.held_back(json.loads((self.short / "authority/approvals" / run / "request.json").read_bytes()), folder)
        if why:
            self.put(folder / "withdrawn.json", {"job": job})
            self.put(folder / "cancel-intent.json", {"job": job})
            self.put(folder / "unstarted.json", {"job": job})
            return {"state": "withdrawn", "native": {"globaljobid": job}, "reason": why}
        if not (folder / "release-intent.json").exists():
            self.put(folder / "release-intent.json", {"job": job})
            self.put(folder / "payload-started.json", {"at": 1})
            return {"state": "running", "native": {"globaljobid": job}}
        return {"state": "running", "native": {"globaljobid": job}}

    def held_back(self, order, folder):
        """短票放行前看总开关的那一条，用装上去的 eval/lane.py 里的原文。"""
        found = [node for node in ast.parse(self.lane().read_bytes()).body if isinstance(node, ast.FunctionDef) and node.name == "held_back"]
        scope = {"json": json, "os": os, "ADMIN": self.mac / "supervisor-retry-02"}
        exec(compile(ast.Module(body=found, type_ignores=[]), "lane.py", "exec"), scope)
        return scope["held_back"](order, folder) if found else ""

    def lane(self):
        return self.short / "code/lane.py"

    def operator(self, verb, run, *more):
        self.calls.append("operator " + verb)
        folder = self.long / "runs" / run
        if verb == "submit" and not folder.exists():
            folder.mkdir(mode=0o700)
            self.put(folder / "native-held.json", {"job": "submit@submit#91.0#1"})
        return 0, {"ready": True, "state": "held"}, ""

    # ---- specifications

    def source(self, text=b"print(1)\n"):
        path = self.top / "sources" / hashlib.sha256(text).hexdigest()[:12]
        path.parent.mkdir(exist_ok=True)
        if not path.exists():
            path.write_bytes(text)
        return {"path": "main.py", "bytes": len(text), "sha256": hashlib.sha256(text).hexdigest(), "at": "Mac", "source": str(path)}

    def spec(self, key=KEY, run="example-run-0001", **changes):
        now = int(time.time())
        row = {"schema": "agent-infra.job/1", "team": "team-alpha", "requester": "orca_session_id:example", "key": key, "run": run,
               "authority": {"request_ref": "e10000", "business_ref": "e10001", "not_before": now - 60, "not_after": now + 86000}, "priority": 0,
               "command": ["python3", "/job/in/main.py"], "variables": {}, "environment": "linux-python3", "inputs": [self.source()],
               "outputs": [{"path": "sub/result.json", "required": True, "max_bytes": 1000, "return": True}],
               "resources": {"cpus": 1, "memory_mib": 2048, "disk_mib": 1024, "minutes": 10}, "node": "NODEB", "retention": {"policy": "disposable"},
               "finish_by": now + 80000, "not_submitted_elsewhere": True}
        row.update(changes)
        return json.dumps(row).encode()

    def long_spec(self, **changes):
        return self.spec(resources={"cpus": 2, "memory_mib": 4096, "disk_mib": 4096, "minutes": 180}, **changes)


class Rules(Base):
    def refused(self, raw, word):
        with self.assertRaises(self.J.S.Refused) as seen:
            self.J.submit(raw)
        self.assertIn(word, str(seen.exception))

    def test_one_key_is_taken_once(self):
        raw = self.spec()
        self.assertEqual(self.J.submit(raw)["state"], "waiting")
        self.assertTrue(self.J.submit(raw)["already"])
        self.refused(self.spec(priority=1), "already submitted with other content")
        self.refused(self.spec(run="example-run-0002"), "already submitted with other content")
        self.assertEqual(len(list((self.mac / "jobs/runs").iterdir())), 1)

    def test_a_submission_broken_off_after_its_key_is_completed(self):
        raw = self.spec()
        with mock.patch.object(self.J, "take_in", side_effect=OSError("power")), self.assertRaises(OSError):
            self.J.submit(raw)
        self.away = True                            # its key is taken; what stopped it then is no reason to refuse it now
        self.addCleanup(setattr, self, "away", False)
        self.allow(KEY, "ALPHA#829")
        self.refused(self.spec(key="ALPHA#829"), "belongs to another business key")
        self.assertEqual(self.J.submit(raw)["state"], "waiting")

    def test_room_that_nobody_can_read_uses_up_no_key(self):
        """预约表过期、连不上、占用读不出：当场拒收，什么都不留下。好了以后同一份再交。"""
        real, long = self.R.VERBS["survey"], self.long_spec()
        def stale(q):
            raise ValueError("fresh signed-off shared bookings")
        full = "测试期总量不足，等待归还：现在的占用读不出（ValueError: x）"
        cases = {"过期": (stale, "预约表过期"), "占用读不出": (lambda q: {**real(q), "full": full}, "占用读不出"), "没有这一项": (lambda q: {}, "full"), "连不上": (None, "cannot be reached")}
        for name, (survey, word) in cases.items():
            for raw in (self.spec(), long):
                with self.subTest(name):
                    self.away, self.R.VERBS["survey"] = survey is None, survey or real
                    self.refused(raw, "业务键没有用掉")
                    self.refused(raw, word)
                    self.assertIsNone(self.J.check(raw)["room_now"])
                    self.assertEqual([list((self.mac / "jobs" / one).iterdir()) for one in ("keys", "runs")], [[], []])
        self.away, self.R.VERBS["survey"] = False, real
        self.assertEqual(self.J.submit(long)["state"], "waiting")
        self.away = True                            # taken in already: the same bytes still get the first job
        self.assertTrue(self.J.submit(long)["already"])

    def test_the_booking_table_of_nodeb_is_counted_in_the_background(self):
        clock, asked = [int(time.time())], []
        def count(q):
            asked.append(clock[0])
            if self.wrong:
                raise ValueError(self.wrong)
            return {"state": "written", "again_at": clock[0] + 180, "table": {"unrealized_memory": 0}, "remarks": []}
        self.R.VERBS["bookings"], self.wrong = count, None
        told = lambda: json.loads((self.mac / "jobs/bookings.json").read_bytes())
        def at(second):
            clock[0] = first + second
            with mock.patch.object(self.J.time, "time", lambda: clock[0]):
                self.J.work()
            return told()
        first = clock[0]
        self.assertEqual({k: at(0)[k] for k in ("ok", "state", "at")}, {"ok": True, "state": "written", "at": first})
        at(30), at(179)
        self.assertEqual(len(asked), 1)
        self.wrong = "值守人停了自动刷新"
        self.assertEqual((at(180)["ok"], told()["reason"], told()["again_at"]), (False, "Refused: 值守人停了自动刷新", first + 210))
        pause = self.mac / "supervisor-retry-02/ROTATION-PAUSE"
        pause.write_text("x")
        self.addCleanup(lambda: pause.unlink(missing_ok=True))
        at(211)
        self.assertEqual(len(asked), 2)             # during an installation or a renewal nothing is written on NODEB
        pause.unlink()
        self.away, self.wrong = True, None
        self.assertIn("cannot be reached", at(211)["reason"])
        self.away = False
        self.assertTrue(at(241)["ok"])
        (self.mac / "jobs/bookings.json").chmod(0o600)
        (self.mac / "jobs/bookings.json").write_bytes(b"{")
        self.assertTrue(at(242)["ok"])

    def test_no_room_is_still_waited_for(self):
        real = self.R.VERBS["survey"]
        def busy(q):
            raise ValueError("idle-physical-cores")
        self.allow(*(f"ALPHA#{number}" for number in range(3)))
        for number, survey in enumerate((busy, lambda q: {**real(q), "memory_free_mib": 0}, lambda q: {**real(q), "full": "测试期总量不足，等待归还：other-run 占着 4 核、16384 MiB"})):
            self.R.VERBS["survey"] = survey
            raw = self.spec(key=f"ALPHA#{number}", run=f"example-run-000{number}")
            self.assertIs(self.J.check(raw)["room_now"], False)
            self.assertEqual(self.J.submit(raw)["state"], "waiting")

    def test_names_that_fall_together_on_the_mac(self):
        for one, two in (("Result.dat", "result.dat"), ("a", "A/b")):
            rows = [{"path": name, "required": True, "max_bytes": 10, "return": True} for name in (one, two)]
            self.refused(self.spec(outputs=rows), "fall together")
            self.refused(self.spec(inputs=[{**self.source(), "path": name} for name in (one, two)]), "fall together")

    def test_known_to_an_older_entry(self):
        folder = self.short / "authority/approvals/other-run-00001"
        folder.mkdir()
        self.put(folder / "request.json", {"key": KEY})
        self.refused(self.spec(), "already known here")

    def test_closed_without_a_list(self):
        whole = {"schema": "agent-infra.phase/1", "phase": "handed-over", "allow": [KEY], "changed_at": 1, "go": "example"}
        for text in (None, b"{", *(json.dumps({**whole, **odd}).encode() for odd in ({"phase": "done"}, {"allow": [KEY, ""]}, {"go": None}, {"changed_at": "1"}, {"more": 1}))):
            (self.mac / "phase.json").unlink()
            if text:
                self.put(self.mac / "phase.json", text)
            else:
                self.put(self.mac / "other.json", b"{}")
            self.refused(self.spec(), "测试期，请走原入口")
            self.put(self.mac / "phase.json", b"{}")
        self.allow("ALPHA#829")
        self.refused(self.spec(), "测试期，请走原入口")
        answer = self.J.check(self.spec())
        self.assertEqual((answer["state"], answer["lane"], answer["room_now"]), ("supported", "short", True))
        self.assertIn("测试期，请走原入口", answer["gaps"])

    def test_trial_limits_and_choice_of_lane(self):
        big = {"cpus": 1, "memory_mib": 17000, "disk_mib": 1024, "minutes": 10}
        self.assertIn("测试期内不支持", self.J.check(self.spec(resources=big))["gaps"][0])
        self.assertEqual(self.J.submit(self.spec(resources={**big, "cpus": 5, "memory_mib": 1024}))["state"], "unsupported")
        self.assertEqual(self.J.check(self.long_spec())["lane"], "long")
        self.allow(KEY, phase="handed-over")
        self.assertEqual(self.J.check(self.spec(resources=big))["state"], "supported")

    def test_the_word_that_it_went_nowhere_else(self):
        row = json.loads(self.spec())
        for wrong in (False, None, "yes"):
            self.refused(json.dumps({**row, "not_submitted_elsewhere": wrong}).encode(), "not_submitted_elsewhere")
        del row["not_submitted_elsewhere"]
        self.refused(json.dumps(row).encode(), "exactly the fields")

    def test_extend_only_before_the_start_and_inside_the_authority(self):
        self.J.submit(self.spec())
        job = self.J.Job("example-run-0001")
        self.assertNotIn("refused", self.J.extend(job, minutes=15))
        self.assertEqual(self.J.Job(job.run).s["resources"]["minutes"], 15)
        with self.assertRaises(self.J.S.Refused):
            self.J.extend(job, finish_by=job.s["authority"]["not_after"] + 1)
        self.J.step(self.J.Job(job.run))
        self.assertIn("不能加", self.J.extend(self.J.Job(job.run), minutes=16)["refused"])

    def test_retention_registers_and_deletes_nothing(self):
        self.J.submit(self.spec())
        said = self.J.retention(self.J.Job("example-run-0001"), b'{"policy":"after_days","days":3,"starts_at":"business-accepted"}')
        self.assertEqual((said["registered"]["days"], said["deleted"]), (3, False))


class Short(Base):
    def go(self, raw=None):
        self.J.submit(raw or self.spec())
        return self.J.Job("example-run-0001")

    def finish(self, job, text=b"{}\n", outcome="ok"):
        """作业在 NODEB 结束、入口核完之后留下的样子。"""
        base = self.far / "nodeb-eval/runs" / job.run
        (base / "stage/out/record").mkdir(parents=True)
        (base / "stage/out/job/sub").mkdir(parents=True)
        (base / "stage/out/job/sub/result.json").write_bytes(text)
        rows = self.J.S.collect(job.s, base / "stage/out/job")
        self.put(base / "stage/out/record/outputs.json", {"files": rows})
        listed = hashlib.sha256((base / "stage/out/record/outputs.json").read_bytes()).hexdigest()
        self.put(base / "terminal.json", {"outcome": outcome, "result": [{"sha256": listed}], "usage": {"memory_peak_bytes": 5, "exit_code": 0, "started_ms": 1000, "ended_ms": 9000}})
        self.put(self.short / "runs" / job.run / "finished.json", {"state": "verified" if outcome == "ok" else "failed", "starts": 1, "job": "submit@submit#90.0#1"})
        return base

    def test_captured_seat_notice_reaches_the_agent(self):
        run = "eval-run-123"
        alert = "AGENTINFRA_ALERT "+json.dumps(dict(event="eval-seat-wait",run=run,seat="seat-000001"))+"\n"
        other = alert.replace(run, "eval-run-999")
        response = types.SimpleNamespace(stdout=b"{}",stderr=(other+alert+"waiting").encode(),returncode=0)
        for path in (self.J.SHORT/"code/entry.py", self.J.ADMIN/"a2-v2/long_operator.py"):
            with mock.patch.object(self.J.subprocess,"run",return_value=response), \
                    mock.patch.object(sys,"stderr",io.StringIO()) as stream:
                self.assertEqual(self.J.tool(path,"check","profile",run),(0,{},other+"waiting"))
                self.assertEqual(stream.getvalue(),alert)

    def test_running_seat_does_not_require_long_share(self):
        heartbeat = self.J.ADMIN / "active-readback.json"
        self.put(heartbeat, {"peer":{"development":{"nodeb/development":{}}}})
        self.addCleanup(heartbeat.unlink)
        job = self.go()
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        self.assertNotIn("share", self.calls)
        self.assertEqual(self.calls.count("entry submit"), 1)

    def test_from_the_specification_to_the_returned_file(self):
        job = self.go()
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        self.assertEqual(self.J.step(job)["state"], "running")
        self.finish(job)
        self.assertEqual(self.J.step(job)["state"], "returned", job.state())
        self.assertEqual((job.path / "returned/files/sub/result.json").read_bytes(), b"{}\n")
        self.assertEqual(self.J.fetch(job)["outputs"][0]["path"], "sub/result.json")
        self.assertEqual(self.calls.count("entry submit"), 1)
        receipt = json.loads((job.path / "receipt.json").read_bytes())
        self.assertEqual((receipt["spec"]["key"], receipt["site"], receipt["exit_code"]), (KEY, "NODEB", 0))

    def test_signed_papers_pass_the_checks_of_the_entry_on_both_sides(self):
        job = self.go()
        self.J.step(job)
        here, there = (base / "authority/approvals" / job.run for base in (self.short, self.far / "nodeb-eval"))
        for name in ("request.json", "approval.json"):
            self.assertEqual((here / name).read_bytes(), (there / name).read_bytes())
        given = self.far / "nodeb-eval/inputs" / job.run / "files"
        self.assertEqual((given / "spec.json").read_bytes(), job.raw)
        self.assertEqual((given / "in/main.py").read_bytes(), b"print(1)\n")

    def test_a_short_ticket_is_signed_under_the_same_lock(self):
        self.J.submit(self.spec())
        job, there = self.J.Job("example-run-0001"), self.far / "nodeb-eval/authority/approvals"

        def busy():
            raise ValueError("site transaction still busy")
        self.at_lock = [busy]
        said = self.J.step(job)
        self.assertEqual((said["state"], "still busy" in said["reason"], list(there.iterdir())), ("waiting", True, []))
        self.at_lock = [lambda: self.assertEqual([p.name for p in there.iterdir()], [".example-run-0001.new"])]     # all of it is ready before the lock
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        self.assertEqual([p.name for p in there.iterdir()], ["example-run-0001"])

    def test_the_installed_workflow_accepts_the_order_and_builds_the_sandbox(self):
        job = self.go(self.spec(command=["python3", "/job/in/main.py", "--word", "a b"]))
        self.J.step(job)
        module, order = self.workflow(job)
        ctx = types.SimpleNamespace(stage=self.top / "stage", run_dir=self.top / "run", cpus=(3,))
        real = os.readlink
        with mock.patch.object(module.os, "readlink", lambda path, **more: "pid:[1]" if str(path).startswith("/proc/") else real(path, **more)), mock.patch.object(module, "tools", lambda _: {"path": "/usr/bin", "readonly": [], "variables": {}, "lock": None, "huge_pages": True}):
            plan = module.layout(order, module.validate(order), ctx, 5)
        self.assertEqual(plan["argv"][-4:], ["python3", "/job/in/main.py", "--word", "a b"])
        self.assertIn("--unshare-all", plan["argv"])
        self.assertEqual(plan["readonly"], [str(self.far / "nodeb-eval/inputs" / job.run / "files/in")])

    def test_a_key_starts_once_on_nodeb_whatever_the_run_is_called(self):
        job = self.go()
        self.J.step(job)
        module, order = self.workflow(job)
        self.addCleanup(lambda: module.marker(order).unlink())
        module.once(order)
        with self.assertRaisesRegex(ValueError, "already been started once"):
            module.once({**order, "run": "another-run-0001"})

    def workflow(self, job):
        for one in NAMES:
            sys.modules.pop(one, None)
        with mock.patch.object(sys, "path", [str(self.far / "nodeb-eval/code"), *sys.path]):
            authority = importlib.import_module("authority")
            order, _, contract, env = authority.permit(authority.SYSTEM_SITE, job.run)
            self.assertEqual(self.contract(self.far / "nodeb-eval", job.run), contract)
            return authority.load_workflow(self.far / "nodeb-eval/code", order, env, os.getuid()), order

    def test_nothing_is_submitted_twice_when_the_answer_is_lost(self):
        job = self.go()
        real = self.entry

        def lost(verb, run):
            real(verb, run)
            raise self.J.Later("no answer")
        self.J.entry = lost
        self.J.step(job)
        self.J.entry = real
        self.J.step(job)
        self.assertEqual(len(list((self.short / "runs").iterdir())), 1)
        self.assertEqual(self.J.step(job)["state"], "running")

    def test_cancel_before_the_start_and_not_after(self):
        job = self.go()
        self.assertEqual(self.J.cancel(job)["state"], "cancelled")
        self.assertNotIn("entry submit", self.calls)
        self.assertEqual(json.loads((job.path / "receipt.json").read_bytes())["state"], "cancelled")
        for _ in range(2):                          # a second cancel, or the background program, that comes to its turn later
            self.assertEqual(self.J.step(job)["state"], "cancelled")
            self.assertEqual(self.J.cancel(job)["state"], "cancelled")
        self.assertNotIn("entry submit", self.calls)

    def test_a_handed_over_job_without_a_record_is_not_submitted_again(self):
        job = self.go()
        job.note("held", None)
        self.assertIn("not submitted again", self.J.step(job)["reason"])
        self.assertNotIn("entry submit", self.calls)

    def test_a_file_that_lies_where_an_output_belongs_is_kept(self):
        job = self.go()
        self.J.step(job)
        self.J.step(job)
        self.finish(job)
        path = job.path / "returned/files/sub/result.json"
        self.put(path, b"another\n")
        self.assertIn("both are kept", self.J.step(job)["reason"])
        self.assertEqual(path.read_bytes(), b"another\n")
        self.assertFalse((job.path / "receipt.json").exists())

    def test_a_failing_receipt_program_holds_nothing_back(self):
        job = self.go()
        self.J.cancel(job)
        self.put(self.mac / "usage-receipts-v1/code/usage_receipt.py", b"")
        with mock.patch.object(self.J, "tool", side_effect=subprocess.TimeoutExpired("x", 20)):
            self.J.report(job)
        self.assertFalse((job.path / "receipt-sent.json").exists())

    def test_cancel_of_a_held_job(self):
        job = self.go()
        self.J.step(job)
        self.assertEqual(self.J.cancel(job)["state"], "cancelled")

    def test_a_released_job_is_never_asked_again(self):
        self.allow(phase="handed-over")
        job = self.go()
        self.J.step(job)
        self.assertEqual(self.J.step(job)["state"], "running")
        self.allow(phase="returning")
        self.assertEqual(self.J.step(job)["state"], "running")
        self.finish(job)
        self.assertEqual(self.J.step(job)["state"], "returned", job.state())
        self.assertEqual(self.calls.count("entry submit"), 1)

    def test_cancel_of_a_running_job_is_refused(self):
        job = self.go()
        self.J.step(job)
        self.J.step(job)
        self.assertIn("refused", self.J.cancel(job))
        self.assertNotIn("entry cancel", self.calls)

    def test_the_lane_is_taken_or_nodeb_is_away(self):
        self.put(self.short / "runs/other-run-00001/submit-intent.json", {})
        job = self.go()
        self.assertIn("taken by other-run-00001", self.J.step(job)["reason"])
        self.put(self.short / "runs/other-run-00001/finished.json", {})
        self.away = True
        self.assertEqual(self.J.step(job)["state"], "waiting")
        self.away = False
        self.assertEqual(self.J.step(job)["state"], "held", job.state())

    def test_a_changed_output_is_not_returned(self):
        job = self.go()
        self.J.step(job)
        self.J.step(job)
        base = self.finish(job)
        (base / "stage/out/job/sub/result.json").write_bytes(b"[]\n")
        self.assertNotEqual(self.J.step(job)["state"], "returned")
        self.assertFalse((job.path / "returned/files/sub/result.json").exists())

    def test_wrong_input_never_arrives(self):
        # 即使复制前恰好有 20 GiB，扣除输入后也不能低于保留线。
        with mock.patch.object(self.J.shutil, "disk_usage", return_value=types.SimpleNamespace(free=20 * 2**30)):
            with self.assertRaisesRegex(self.J.S.Refused, "no room for a copy"):
                self.J.submit(self.spec(inputs=[self.source(b"one")]))
        wrong = {**self.source(), "sha256": "1" * 64}
        gone = {**self.source(), "source": str(self.top / "nothing")}
        for one in (wrong, gone, {**self.source(), "bytes": 3}):
            with self.assertRaises(self.J.S.Refused):
                self.J.submit(self.spec(inputs=[one]))
        self.assertEqual([p.name for p in (self.mac / "jobs").iterdir() if p.name.startswith(".new-")], [])
        far = {**self.source(b"two"), "at": "NODEB", "sha256": "1" * 64}
        job = self.go(self.spec(inputs=[far]))      # the key is still free
        self.assertIn("digest", self.J.step(job)["reason"])
        self.assertNotIn("entry submit", self.calls)

    def test_the_original_may_change_after_the_submission(self):
        path = self.top / "sources/changing"
        path.write_bytes(b"one")
        job = self.go(self.spec(inputs=[{"path": "a/main.py", "bytes": 3, "sha256": hashlib.sha256(b"one").hexdigest(), "at": "Mac", "source": str(path)}]))
        path.unlink()
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        self.assertEqual((self.far / "nodeb-eval/inputs" / job.run / "files/in/a/main.py").read_bytes(), b"one")

    def test_a_pause_begins_nothing(self):
        job, pause = self.go(), self.mac / "supervisor-retry-02/ROTATION-PAUSE"
        self.calls.clear()
        pause.write_text("x")
        self.addCleanup(lambda: pause.exists() and pause.unlink())
        self.J.work()
        self.assertEqual((job.state()["state"], self.calls), ("waiting", []))
        pause.unlink()
        self.short.joinpath("drive.lock").touch()
        with mock.patch.object(self.J.time, "sleep", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            self.J.work()
        self.assertEqual(job.state()["state"], "held", job.state())


class ShortCommand(unittest.TestCase):
    """第一进程 guard.py 和外面的执行程序一起跑。单元、cgroup 和内核接口用替身，等待时间是真的。"""
    FLOW = RUNTIME_DIR / "resident/remote/nodeb-eval/code/workflows/declared-command.py"
    INSIDE = """
import contextlib, ctypes, json, os, runpy, shutil, signal, subprocess, sys, threading, types
from pathlib import Path
guard, spec, unit, begun, stop_after = sys.argv[1:]
g = runpy.run_path(guard, run_name="guard")
inner = g["main"].__globals__
class Libc:
    def prctl(self, *a): return 0
inner["ctypes"] = types.SimpleNamespace(CDLL=lambda *a, **k: Libc())
inner["group"] = lambda: ("/unit", Path(unit))
inner["others"] = lambda folder: set()
inner["lock"] = lambda spec: None
inner["boundary"] = lambda spec, folder: {"memory_max": "268435456"}
inner["finish_others"] = lambda folder, grace: 0
class Child(subprocess.Popen):
    def __init__(self, argv, **more):
        Path(begun).touch()
        super().__init__([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL)
inner["subprocess"] = types.SimpleNamespace(Popen=Child, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
if float(stop_after):
    threading.Timer(float(stop_after), os.kill, (os.getpid(), signal.SIGTERM)).start()
code = g["main"](spec)
shutil.rmtree(unit)
sys.exit(code)
"""

    def attempt(self, stop_after=0):
        """返回 (执行程序的结果, 隔离证明, 命令起过没有, 用了几秒)。"""
        kept = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(kept.cleanup)
        top = Path(kept.name)
        site, unit, stage, run_dir, begun = (top / n for n in ("nodeb-eval", "unit", "run/stage", "run", "begun"))
        code = site / "code/workflows/declared-command.py"
        (code.parent / "declared-command").mkdir(parents=True)
        for folder in (unit, stage / "out", stage / "scratch"):
            folder.mkdir(parents=True)
        raw = {"spec.py": (RUNTIME_DIR / "resident/jobs/spec.py").read_bytes(), "guard.py": self.FLOW.with_suffix("").joinpath("guard.py").read_bytes()}
        text = self.FLOW.read_text(encoding="utf-8")
        for name, pin in (("guard.py", "@@PIN_JOB_GUARD@@"), ("spec.py", "@@PIN_JOB_SPEC@@")):
            (code.parent / "declared-command" / name).write_bytes(raw[name])
            (code.parent / "declared-command" / name).chmod(0o400)
            text = text.replace(pin, hashlib.sha256(raw[name]).hexdigest())
        code.write_text(text, encoding="utf-8")
        for name, value in (("memory.max", str(256 * 2**20)), ("memory.swap.max", "0"), ("cpu.max", "100000 100000"), ("pids.max", "256"), ("cgroup.procs", ""), ("cpu.stat", "usage_usec 1000")):
            (unit / name).write_text(value + "\n")
        flow = types.ModuleType("short_command")
        flow.__file__ = str(code)
        exec(compile(text, str(code), "exec"), flow.__dict__)
        order = {"key": KEY, "run": "example-run-0001", "limits": {"cpus": 1, "memory_mib": 256, "disk_mib": 96, "seconds": 60}}
        ctx = types.SimpleNamespace(stage=stage, run_dir=run_dir, cluster=1, not_after=time.time() + 90, cpus=(0,), alive=lambda: time.sleep(.5))      # 外面每看一眼要半秒，命令早就完了
        spec = {"argv": ["/usr/bin/bwrap", "--unshare-all", "--clearenv"], "huge_pages": True, "stage": str(stage)}
        with mock.patch.multiple(flow, units=lambda: [], meminfo=lambda: dict(MemAvailable=2**40, SwapFree=2**40, MemFree=2**40), swapped_out=lambda: 0, layout=lambda *a: spec, validate=lambda order: {}, tools=lambda s: {"lock": None},
                                 group_folder=lambda run_dir: unit if "locked" in flow.events(run_dir) else None, show=lambda unit: {"ActiveState": "inactive", "Result": "success"}, manager=mock.Mock(),
                                 unit_command=lambda name, spec, path, seconds: [sys.executable, "-IBS", "-c", self.INSIDE, str(code.parent / "declared-command/guard.py"), str(path), str(unit), str(begun), str(stop_after)]):
            since = time.monotonic()
            result = flow.run(order, ctx)
            return result, flow.readback(order, ctx), begun.exists(), time.monotonic() - since

    def test_the_limits_are_still_read_from_outside_when_the_command_ends_at_once(self):
        (code, reason, usage), proof, begun, seconds = self.attempt()
        self.assertEqual((code, reason, begun), (0, None, True))
        self.assertEqual((proof["host"]["memory.max"], proof["host"]["memory.swap.max"]), (str(256 * 2**20), "0"))
        self.assertLess(usage["wall_seconds"], 2)       # 停的 3 秒不算进命令的用时
        self.assertLess(seconds, 15)

    def test_a_stop_in_the_pause_starts_no_command(self):
        (code, reason, _), _, begun, _ = self.attempt(stop_after=1)
        self.assertEqual((code, begun), (97, False))
        self.assertIn("stopped before start", reason)


class Long(Base):
    def go(self):
        self.J.submit(self.long_spec())
        job = self.J.Job("example-run-0001")
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        return job

    def test_papers_pass_the_long_checks_on_nodeb(self):
        job = self.go()
        folder = self.far / "eval-long/authority/approvals" / job.run
        self.assertEqual(json.loads((folder / "long-grant.json").read_bytes())["go"], "msg_" + "0" * 12)
        self.assertEqual(self.calls.count("operator submit"), 1)
        self.J.step(job)
        self.assertEqual(self.calls.count("operator submit"), 1)

    def test_a_seal_timeout_keeps_the_long_ticket_waiting_for_retry(self):
        raw = self.long_spec()
        self.J.submit(raw)
        job = self.J.Job("example-run-0001")
        waits = []

        def reach(words, data=b"", out=None, seconds=0):
            if words == ["seal"]:
                waits.append(seconds)
                if len(waits) == 1:
                    raise subprocess.TimeoutExpired("seal", seconds)
                if len(waits) == 2:
                    self.reach(words, data, out, seconds)  # NODEB sealed the papers, but the reply never arrived.
                    raise subprocess.TimeoutExpired("seal", seconds)
            return self.reach(words, data, out, seconds)

        with mock.patch.object(self.J, "far", side_effect=reach):
            for sealed in (False, True):
                with self.subTest(sealed=sealed):
                    state = self.J.step(job)
                    self.assertEqual(state["state"], "waiting")
                    self.assertIn("timed out after 600 seconds", state["reason"])
                    self.assertEqual((self.far / "eval-long/authority/approvals" / job.run).exists(), sealed)
                    self.assertFalse(self.R.used(job.run, "long"))
                    self.assertFalse((self.long / "authority/approvals" / job.run).exists())
                    self.assertNotIn("operator submit", self.calls)
                    self.assertTrue(self.J.submit(raw)["already"])
            self.assertEqual(self.J.step(job)["state"], "held", job.state())
        self.assertEqual(waits, [600, 600, 600])
        self.assertEqual(self.calls.count("operator submit"), 1)

    def test_a_seat_that_comes_between_the_survey_and_the_signature(self):
        """落位时席位已经在了：和一开始就在一样，签发文件一件不留，业务键没有用掉，这份作业接着等，席位走了用新的一份签进去。"""
        self.J.submit(self.long_spec())
        job, base = self.J.Job("example-run-0001"), self.far / "eval-long"
        nothing = lambda: self.assertEqual([sorted(p.name for p in (root / one).iterdir()) for root in (base, self.long) for one in ("runs", "authority/approvals")], [[]] * 4)
        light = self.far / "lf-site"
        self.addCleanup(lambda: subprocess.run(["/bin/rm", "-rf", str(light)], check=True))
        self.at_lock = [lambda: self.put(light / "ledger/dev-occupancy.json", {"schema": "agentinfra.lf-dev-occupancy/1", "generation": GEN, "at": int(time.time()), "revision": 1,
                                                                          "jobs": [{"run": "seat-run-000001", "threads": [5, 7, 8, 10, 17, 19, 20, 22]}]})]
        said = self.J.step(job)                             # in the trial the seat takes the whole share
        self.assertEqual((said["state"], "等待归还：开发位" in said["reason"]), ("waiting", True), said)
        nothing()
        subprocess.run(["/bin/rm", "-rf", str(light)], check=True)
        self.at_lock, self.seats = [], lambda: {0, 12}         # and after it, only its cores
        said = self.J.step(job)
        self.assertEqual((said["state"], said["reason"]), ("waiting", "the development seat has taken cores of this reservation"))
        nothing()

        def busy():
            raise ValueError("site transaction still busy")
        self.at_lock, self.seats = [busy], set
        self.assertIn("still busy", self.J.step(job)["reason"])
        nothing()
        self.at_lock = []
        self.assertEqual(self.J.step(job)["state"], "held", job.state())

    def real_operator(self, gaps, cutoff=None):
        """真的 long_operator.py 当命令跑。它底下只换掉三样：两把锁、Submit 容器里的查询，和 NODEB 对核对的回答。"""
        home, folder = self.mac / "supervisor-retry-02/a2-v2", self.top / "stand-ins"
        folder.mkdir(exist_ok=True)
        (folder / "run.py").write_text("""
import json, runpy, sys
from types import SimpleNamespace
from unittest.mock import Mock
home, program, gaps = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
sys.argv = [program, *sys.argv[4:]]
sys.path.insert(0, home)
sys.modules["long_resident"] = SimpleNamespace(lock=lambda *a: __import__("os").open("/", 0), JOURNAL=None, UID=None, ORIGINAL_ADMIN=None, Resident=Mock(), PROGRAM=None)
sys.modules["supervisor"] = Mock()
import long_bind, long_entry, long_rpc
long_entry.guard = lambda *a: "address"
long_entry.prior_settled = lambda: None
long_entry.peers = SimpleNamespace(long_room=lambda *a: ([], [], {}), same_site=lambda *a: None)
long_rpc.forecast = lambda *a: None
def answer(verb, data):
    if gaps is None:
        raise TimeoutError("lost")
    return dict(data, gaps=gaps, confirmed=not gaps, at=0)
long_rpc.request = answer
issue = long_entry.Issue(Mock(), Mock(), None, dict(shadow=None), None, None, Mock())
issue.call = lambda *a, **k: dict(observation=None)
long_bind.issue_for = lambda *a: issue
runpy.run_path(program, run_name="__main__")
""")
        real = self.J.subprocess.run

        def run(words, **more):
            program = str(home / "long_operator.py")
            if program in words:
                words = [sys.executable, str(folder / "run.py"), str(home), program, json.dumps(gaps), *words[words.index(program) + 1:]]
                more["env"] = {**os.environ, "HOME": str(self.top / "mac"), "PYTHONDONTWRITEBYTECODE": "1"}
            return real(words, **more)
        self.J.operator = self.real.operator
        scope = mock.patch.object(self.J.subprocess, "run", run)
        scope.start()
        self.addCleanup(scope.stop)

    def test_what_is_short_reaches_the_status_of_the_submission(self):
        self.real_operator(["idle-physical-cores", "development-seat-cores"])
        self.J.submit(self.long_spec())
        job = self.J.Job("example-run-0001")
        self.J.step(job)
        view, grant = self.J.Job(job.run).view(), json.loads((self.long / "authority/approvals" / job.run / "long-grant.json").read_bytes())
        self.assertEqual((view["state"], view["waiting"]), ("waiting", {"step": "check", "gaps": ["idle-physical-cores", "development-seat-cores"], "login": False,
                                                                        "cutoff": grant["cutoff"], "at": mock.ANY}))
        self.assertRegex(view["reason"], "^NODEB had no room at [-0-9: ]+ UTC: idle-physical-cores, development-seat-cores; this ticket may still start until ")
        self.assertFalse((self.long / "runs" / job.run).exists())

    def test_an_answer_that_was_lost_is_not_called_waiting_for_room(self):
        self.real_operator(None)
        self.J.held_up = lambda look=False: False
        self.J.submit(self.long_spec())
        job = self.J.Job("example-run-0001")
        view = self.J.step(job)
        self.assertEqual(view["state"], "waiting")
        self.assertNotIn("waiting", self.J.Job(job.run).view())
        self.assertIn("TimeoutError", view["reason"])
        self.assertNotIn("None", view["reason"])

    def test_a_held_job_says_what_it_waits_for_and_then_no_longer(self):
        job = self.go()
        mark = self.long / "runs" / job.run / "waiting.json"
        now = int(time.time())
        row = {"step": "start", "gaps": ["external-peer-clearance"], "login": False, "cutoff": 1798580000, "at": now}
        self.put(mark, {**row, "since": 1, "run": job.run})
        self.put(self.long / "runs" / job.run / "arm-intent.json", {})
        self.J.step(job)
        view = job.view()
        self.assertEqual((view["state"], view["waiting"]), ("queued", row))
        login = {**row, "gaps": [], "login": True, "earlier": {name: row[name] for name in ("step", "gaps", "at")}}       # 登录在等主人：撞的那一次只是历史
        self.put(mark, login)
        self.J.step(job)
        self.assertEqual(job.view()["waiting"], login)
        self.assertRegex(job.view()["reason"], "^not checked now, .*; before that NODEB had no room at .*external-peer-clearance; this ticket may")
        self.put(mark, {**row, "at": now - 200})                # 很久没有人再核过
        self.J.step(job)
        self.assertEqual(("waiting" in job.view(), job.view()["waited"]["gaps"]), (False, row["gaps"]))
        mark.unlink()
        self.J.step(job)
        self.assertEqual((job.view()["reason"], "waiting" in job.view()), (None, False))

    def test_a_short_job_says_the_same(self):
        self.J.submit(self.spec())
        job = self.J.Job("example-run-0001")
        self.J.step(job)
        said = {"state": "waiting", "step": "start", "gaps": ["development-seat-cores"], "cutoff": 1798580000, "native": {"globaljobid": "submit@submit#90.0#1"}}
        self.J.entry = lambda verb, run: said
        self.put(self.short / "runs" / job.run / "release-intent.json", {"job": "submit@submit#90.0#1"})
        self.J.step(job)
        self.assertEqual((job.view()["state"], job.view()["waiting"]["step"], job.view()["job"]), ("queued", "start", "submit@submit#90.0#1"))

    def test_the_installed_launcher_accepts_the_ticket(self):
        job = self.go()
        for one in (*NAMES, "launch", "verify"):
            sys.modules.pop(one, None)
        folder = self.far / "eval-long/workflows/declared-command"
        with mock.patch.object(sys, "path", [str(folder), str(self.far / "eval-long/code"), *sys.path]):
            verified = importlib.import_module("long_ticket").accepted(self.far / "eval-long", job.run)
            self.assertEqual(self.contract(self.far / "eval-long", job.run), verified[3])
            with mock.patch("os.access", return_value=True):
                spec, _, _, _ = importlib.import_module("launch").check(verified)
            self.assertEqual(spec["key"], KEY)
            self.assertEqual(importlib.import_module("verify").check(verified)["run"], job.run)

    def test_running_then_a_reminder_then_no_more_time(self):
        job = self.go()
        self.put(self.long / "runs" / job.run / "observed.json", {"owner": {"started_at": int(time.time())}})
        view = self.J.step(job)
        self.assertEqual((view["state"], view["stops_at"] - view["started_at"] <= 10800), ("running", True))
        self.assertIn("不能加", self.J.extend(job, minutes=200)["refused"])
        self.put(self.mac / "usage-receipts-v1/code/usage_receipt.py", b"")
        sent = []
        with mock.patch.object(self.J, "tool", lambda *words, data=b"", **_: sent.append(json.loads(data)) or (0, None, "")):
            self.J.remind(job, time.time() + 300)
            self.J.remind(job, time.time() + 200)
        self.assertEqual([one["kind"] for one in sent], ["ending-soon"])

    def end(self, job, outcome="ok", **usage):
        """长票退完以后两端留下的样子。"""
        base, case = self.far / "eval-long/runs" / job.run, self.top / "stages" / job.run / "case"
        (case / "out/sub").mkdir(parents=True)
        (case / "out/sub/result.json").write_bytes(b"{}\n")
        rows = self.J.S.collect(job.s, case / "out")
        self.put(base / "terminal.json", {"outcome": outcome})
        self.put(base / "usage.json", {"cpu_seconds": 7, "memory_peak_bytes": 9, "disk_peak_bytes": None, "wall_seconds": 8, "ended_at": 5000, "reason": "complete" if outcome == "ok" else "time limit"})
        if outcome == "ok":
            self.put(case / "manifest.json", {"cpu_seconds": 6, "wall_seconds": 8, "started_at": 4990, "ended_at": 5000, "problem": None})
            self.put(base / "assessment.json", {"assessment": {"accepted": True, "reason": None, "files": rows}})
        self.put(self.long / "runs" / job.run / "retired.json", {"technical_ok": outcome == "ok", "result": {"starts": 1, "job": "submit@submit#91.0#1"}})

    def test_the_files_of_a_long_job_come_back(self):
        job = self.go()
        self.end(job)
        self.R.VERBS["accept"] = lambda q: self.R.state({"run": q["run"], "lane": "long"})
        self.assertEqual(self.J.step(job)["state"], "returned", job.state())
        self.assertEqual((job.path / "returned/files/sub/result.json").read_bytes(), b"{}\n")
        self.assertEqual(json.loads((job.path / "receipt.json").read_bytes())["usage"]["memory_peak_bytes"], 9)

    def test_a_long_job_that_hit_its_limit_says_so(self):
        job = self.go()
        self.end(job, "failed")
        view = self.J.step(job)
        self.assertEqual((view["state"], view["reason"]), ("failed", "time limit"))

    def test_cancel_marks_the_job_so_that_it_is_not_released(self):
        job = self.go()
        said = self.J.cancel(job)
        self.assertIn("cancelled", said["reason"])
        self.assertTrue((self.long / "runs" / job.run / "attention.json").exists())
        self.put(self.long / "runs" / job.run / "arm-intent.json", {})
        self.assertIn("refused", self.J.cancel(job))

    def test_a_long_job_that_the_switch_stopped_ends_as_withdrawn(self):
        """被总开关挡下的长票：等起跑窗过去离开队列，不算失败，也不算业务自己撤的。"""
        for number, (mark, unwanted, state) in enumerate(((True, False, "withdrawn"), (False, True, "cancelled"), (False, False, "failed"))):
            with self.subTest(state=state):
                run = "example-run-000%d" % (number + 1)
                self.allow(phase="handed-over")
                self.J.submit(self.long_spec(run=run, key="ALPHA#%d" % (900 + number)))
                job = self.J.Job(run)
                self.assertEqual(self.J.step(job)["state"], "held", job.state())
                self.assertIsNone(self.J.step(job)["reason"])
                native = self.long / "runs" / run
                if mark:
                    self.put(native / "withdrawn.json", {"job": "j"})
                    self.put(native / "arm-intent.json", {})
                    seen = self.J.step(job)
                    self.assertEqual(seen["state"], "held")
                    self.assertRegex(seen["reason"], "已经撤回.*[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
                    self.assertNotIn("refused", self.J.cancel(job))
                    self.assertFalse((job.path / "cancel.json").exists())
                if unwanted:
                    self.J.cancel(job)
                self.put(self.far / "eval-long/runs" / run / "terminal.json", {"outcome": "failed"})
                self.put(native / "retired.json", {"technical_ok": False, "result": {"starts": 0, "job": "submit@submit#91.0#1"}})
                ended = self.J.step(job)
                self.assertEqual(ended["state"], state, ended)
                self.assertEqual(ended["reason"] == self.J.WITHDRAWN, mark)
                self.assertEqual(json.loads((job.path / "receipt.json").read_bytes())["state"], state)

    def test_too_close_to_a_renewal(self):
        self.J.renewal = lambda: {"renew_at": int(time.time()) + 400, "activated_at": 1}
        self.J.submit(self.long_spec())
        job = self.J.Job("example-run-0001")
        self.assertIn("renewal", self.J.step(job)["reason"])
        self.assertNotIn("operator submit", self.calls)


class FirstRelease(Base):
    """放行前的最后一眼，直接跑装上去的 lane.py 和 long_supervisor.py。平台、队列和 NODEB 是替身。"""
    ODD = ("handed-over", {"allow": [""]}), ("handed-over", {"go": ""}), ("handed-over", {"more": 1}), ("handed-over", {"changed_at": "1"}), ("trial", {"go": "x"}), ("returning", {})

    def switch(self, phase, change):
        self.put(self.mac / "phase.json", {"schema": "agent-infra.phase/1", "phase": phase, "allow": [KEY], "changed_at": 1, "go": "example" if phase == "handed-over" else None, **change})

    def monitor(self, workflow, during=None):
        """long_supervisor.Monitor.release，走到 condor_release 为止。during 在 NODEB 已经开门之后调用一次。"""
        sup = self.load(self.mac, "long_supervisor", self.mac / "supervisor-retry-02/a2-v2")
        base = Path(tempfile.mkdtemp(dir=self.top))
        done, ticket = [], types.SimpleNamespace(run="example-run-0001", job="j", cutoff=time.time() + 500, signature={}, admissible=lambda now: True)
        order = {"workflow": workflow, "key": KEY, "parameters": {}}
        room = types.SimpleNamespace(admission_open=lambda: True, root=base, native=lambda *words: done.append("release") or b"")
        one = sup.Monitor(room, lambda root: contextlib.nullcontext())
        one.close = lambda t, b: done.append("close")
        limits = types.SimpleNamespace(change=lambda *_: None, verify=lambda t: None)
        one.issue = lambda: types.SimpleNamespace(fence=lambda: None, preflight=lambda *_: None, limits=limits, share=None, shadow=None, read=None, client=types.SimpleNamespace(p={"submit_id": 1}), pin={"shadow": 1})

        def check(*_):
            if during:
                during()
        fakes = dict(accepted=lambda root, run: (order,), save=lambda path, value, **_: done.append(Path(path).name), pred=lambda row: "x")
        with mock.patch.multiple(sup, **fakes), mock.patch.multiple(sup.c, claim=lambda: (ticket, base), identity=lambda t: {}, HELD={}), \
                mock.patch.multiple(sup.peers, long_room=lambda *_: ([], None, None), consistent=lambda *_: None, same_site=lambda *_: None), \
                mock.patch.object(sup.long_rpc, "request", lambda *_: {"armed": True, "slot": sup.LONG, "at": time.time()}), \
                mock.patch.dict(sys.modules, {"shadow_ready": types.SimpleNamespace(check=check)}):
            try:
                one.release(ticket, base)
            except sup.dev.Deferred as why:
                done.append(str(why))
        return done

    WHOLE = ["arm-intent.json", "armed.json", "release-intent.json", "release", "release-rpc.json"]

    def test_long_looks_in_the_lock_before_anything_is_written(self):
        for phase, change in self.ODD:
            self.switch(phase, change)
            self.assertEqual(self.monitor("declared-command"), ["withdrawn.json", "the switch of this Mac does not let a generic job go"], (phase, change))
            for other in ("infra-long-probe", "training-v1"):
                self.assertEqual(self.monitor(other), self.WHOLE)
        for phase in ("handed-over", "trial"):
            self.switch(phase, {})
            self.assertEqual(self.monitor("declared-command"), self.WHOLE)

    def test_every_reader_of_the_switch_follows_the_same_rule(self):
        """每个程序在自己那台机器上各读各的，规则只有一条：integration/phase.py 的 valid()。"""
        base = self.mac / "supervisor-retry-02/a2-v2"
        order, path = {"workflow": "declared-command", "key": "another-key"}, self.top / "ticket"
        with mock.patch.dict(sys.modules):              # 别的测试也用这几个名字
            sup, desk = self.load(self.mac, "long_supervisor", base), self.load(self.mac, "lf_seat_desk", base)
        about = importlib.util.spec_from_file_location("seat_for_rule", RUNTIME_DIR / "dev-slot/mac/mac_seat.py")
        seat = importlib.util.module_from_spec(about)
        about.loader.exec_module(seat)
        desk.SWITCH = self.mac / "phase.json"
        raws = [b"", b"{", b"[]", b"null", b'"handed-over"']
        for phase, change in (*self.ODD, ("handed-over", {}), ("trial", {}), ("handed-over", {"changed_at": True}), ("handed-over", {"schema": "x"}), ("handed-over", {"allow": None}), ("open", {}), ([], {})):
            self.switch(phase, change)
            raws.append((self.mac / "phase.json").read_bytes())
        seen = set()
        for raw in raws:
            self.put(self.mac / "phase.json", raw)
            told = (switch.stored(self.mac / "phase.json") or {}).get("phase") == "handed-over"
            seen.add(told)
            with self.subTest(raw=raw):
                self.assertEqual([not self.J.phase()[0], seat.handed_over({"base": self.mac}), bool(desk.handed_over()), self.held_back(order, path) == "", sup.let_go(order)], [told] * 5)
        self.assertEqual(seen, {True, False})

    def test_long_looks_again_right_before_the_release(self):
        self.switch("handed-over", {})
        done = self.monitor("declared-command", during=lambda: self.switch("returning", {}))
        self.assertNotIn("release", done)
        self.assertNotIn("release-intent.json", done)
        self.assertIn("close", done)                    # NODEB 已经开的门照旧关上

    def test_a_long_job_that_was_refused_leaves_after_its_start_window(self):
        """被总开关挡过一次，再交接也不放行；起跑窗一过，关门、作废、移除，和团队自己撤掉走同一条路。team-alpha 的票不受影响。"""
        for workflow, arming in (("declared-command", True), ("declared-command", False), ("training-v1", True)):
            with self.subTest(workflow=workflow, arming=arming):
                self.switch("handed-over" if arming else "returning", {})
                sup = self.load(self.mac, "long_supervisor", self.mac / "supervisor-retry-02/a2-v2")
                base = Path(tempfile.mkdtemp(dir=os.path.realpath(self.top)))
                done, row = [], {"globaljobid": "j", "numjobstarts": 0, "jobstatus": 5}
                ticket = types.SimpleNamespace(run="example-run-0001", job="j", cutoff=time.time() + 500, signature={}, admissible=lambda now: True)
                room = types.SimpleNamespace(admission_open=lambda: True, root=base, queue=lambda: [row], native=lambda *words: done.append("release") or b"")
                one = sup.Monitor(room, lambda root: contextlib.nullcontext())
                limits = types.SimpleNamespace(change=lambda *_: None, verify=lambda t: None)
                one.issue = lambda: types.SimpleNamespace(fence=lambda: None, preflight=lambda *_: None, limits=limits, share=None, shadow=None, read=None, client=types.SimpleNamespace(p={"submit_id": 1}), pin={"shadow": 1})

                def request(verb, *_):
                    done.append(verb)
                    if verb == "arm":
                        self.switch("returning", {})            # 退回正好在 NODEB 答复途中开始
                        return {"armed": True, "slot": sup.LONG, "at": time.time()}
                    return {"closed": True, "loaded_closed": True, "abandoned": True, "result": {"starts": 0}}
                with mock.patch.multiple(sup, accepted=lambda root, run: ({"workflow": workflow, "key": KEY, "parameters": {}},), pred=lambda row: "x"), \
                        mock.patch.multiple(sup.c, claim=lambda: (ticket, base), identity=lambda t: {}, HELD={}, abandoned=lambda *_: None), \
                        mock.patch.multiple(sup.peers, long_room=lambda *_: ([], None, None), consistent=lambda *_: None, same_site=lambda *_: None), \
                        mock.patch.object(sup.long_rpc, "request", request), mock.patch.object(sup.long_remove, "send", lambda *_: done.append("remove")), \
                        mock.patch.dict(sys.modules, {"shadow_ready": types.SimpleNamespace(check=lambda *_: None)}):
                    try:
                        one.tick(True)
                    except sup.dev.Deferred:
                        pass
                    if workflow != "declared-command":
                        self.assertEqual((done, (base / "withdrawn.json").exists()), (["arm", "release"], False))
                        continue
                    self.switch("handed-over", {})
                    one.tick(True)
                    self.assertEqual((done, (base / "withdrawn.json").exists(), (base / "release-intent.json").exists()), (["arm", "close"] if arming else [], True, False))
                    ticket.cutoff = time.time()
                    one.tick(True)
                self.assertEqual(done, ["arm", "close", "abandon", "remove"] if arming else ["close", "abandon", "remove"])


class ShortLane(Base):
    """短票通道整条走：job.py、lane.py、drive.py 和已封存的 eval_entry.py 都用原文，只有队列和 NODEB 是替身。"""
    EVAL = "sample-batch-p2-example-01"
    MINE = ("drive", "outlived", "withdraw", "cancel", "leave", "proved", "shut", "take_out", "reconcile", "lost_answer", "unclaimed", "close_site", "gone", "kept", "lock", "stopped", "renewal")
    SEALED = ("status", "drive", "cancel")

    def setUp(self):
        super().setUp()
        self.queue, self.past, self.order, self.gate, self.during, self.broken, self.told = {}, {}, {}, None, None, set(), []
        self.listed = [self.EVAL]
        self.slot, self.answers, self.next, self.not_after = {"State": "Unclaimed", "Activity": "Idle"}, True, 90, int(time.time()) + 3600
        self.lane = self.build()
        self.J.entry = self.entry
        clean = lambda: subprocess.run(["/bin/rm", "-rf", str(self.mac / "usage-receipts-v1"), str(self.mac / "jobs/attention.json")], check=True)
        clean()
        self.addCleanup(clean)
        Damaged.alarms(self)
        (self.short / "drive.lock").touch()

    def build(self):
        shared_folder = RUNTIME_DIR / "resident/shared"
        renewal_folder = RUNTIME_DIR / "resident/renewal"
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", [str(shared_folder), *sys.path]):
            for one in NAMES:
                sys.modules.pop(one, None)
            files, model = importlib.import_module("protected_io"), importlib.import_module("order_model")
        test, SLOT = self, model.SLOT

        def picked(path, names, methods, scope):
            """这个文件里点名的函数，和 Coordinator 里点名的方法，一字不改。"""
            tree = ast.parse(Path(path).read_bytes()).body
            class_ = next(node for node in tree if isinstance(node, ast.ClassDef) and node.name == "Coordinator")
            class_.body = [node for node in class_.body if isinstance(node, ast.FunctionDef) and node.name in methods]
            assert {node.name for node in class_.body} == set(methods)
            named = [node for node in tree if (node.targets[0].id if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) else getattr(node, "name", None)) in names]
            assert len(named) == len(names)
            exec(compile(ast.Module(body=named + [class_], type_ignores=[]), str(path), "exec"), scope)
            return scope

        def slots(_):
            return {SLOT: {**self.slot, "AGENTINFRAAdmission": False, "AGENTINFRAEvalAdmission": self.gate is not None, "MyAddress": "a", "LastHeardFrom": int(time.time())}}
        self.slept = 0                                          # lane.py 等队列撤完，最多 25 秒。这里它一睡，钟就走，不真等
        clock = types.SimpleNamespace(time=lambda: time.time(), time_ns=time.time_ns, strftime=time.strftime, gmtime=time.gmtime, monotonic=lambda: self.slept, sleep=lambda seconds: setattr(self, "slept", self.slept + seconds))
        shared = dict(os=os, time=clock, json=json, Path=Path, subprocess=subprocess, SLOT=SLOT, matches=model.matches, reject=model.reject, slot_rows=slots,
                      object_file=files.object_file, save=files.save, sync=files.sync, next_legacy=lambda *_: None)
        sealed = types.SimpleNamespace(ROOT=self.short, slot_rows=slots, Unready=type("Unready", (ValueError,), {}), wall=lambda order: 60, nonmutation=lambda: [])
        base = picked(renewal_folder / "eval_entry.py", ("Wait", "waiting"), self.SEALED, {**shared, "site": lambda action, data: sealed.site(action, data), "save": lambda *words, **more: sealed.save(*words, **more)})
        sealed.Wait, sealed.waiting = base["Wait"], base["waiting"]

        class Fake(base["Coordinator"]):
            """已封存的那一层里，碰真机器的几步。"""
            def __init__(one, run):
                one.run, one.path, one.room = run, test.short / "runs" / run, test.short / "runs"
                one.o = {"limits": {"cpus": 1, "memory_mib": 512, "disk_mib": 256, "seconds": 120}, **test.order[run]}
                one.a, one.scope, one.contract, one.resident = {"not_after": test.not_after}, {"run": run}, "c", None
                one.live = {"lock": lambda path, uid, name: os.open(path / name, os.O_RDWR | os.O_CREAT, 0o600)}
                one.submitting, one.withdrawing, one.arming, one.peers = False, None, None, []
                scope["LIVE"][run] = one

            def lock(one):
                fd = os.open(test.short / "queue.lock", os.O_RDWR | os.O_CREAT, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    os.close(fd)
                    raise
                return fd

            def observe(one):
                for source, rows in (("queue", test.queue), ("history", test.past)):
                    if one.run in rows:
                        return {"source": source, "row": dict(rows[one.run])}

            def timebox(one, now):
                return now + 900, False, {"sites": {"nodeb": {"address": "a"}}}

            def mac(one, action, global_job_id):
                test.calls.append(action + " " + one.run)
                row = test.queue[one.run]
                assert row["globaljobid"] == global_job_id and row["numjobstarts"] == 0
                if action in test.broken:
                    raise ValueError("same schedd refused: " + action)
                if action == "cancel" and "lazy" in test.broken:       # 队列收下了撤销令，票还在
                    return {"receipt_sha256": "0"}
                if action == "cancel":
                    test.past[one.run] = {**test.queue.pop(one.run), "jobstatus": 3}
                elif "still" in test.broken:                            # 队列收下了放行令，票一直没起跑
                    row.update(jobstatus=1)
                else:
                    row.update(jobstatus=2, numjobstarts=1, numshadowstarts=1, remotehost=SLOT)
                return {"receipt_sha256": "0"}

            def submit(one):
                """真的那一份在 test_generic_jobs 以外核过。这里只要队列里多一张 Held 的票，同号的不再收。"""
                if one.path.exists():
                    return one.status()
                assert one.run not in test.past and not test.queue, "同号再交，或队列里还有别的票"
                one.path.mkdir(mode=0o700)
                test.next += 1
                test.queue[one.run] = {"globaljobid": "submit@submit#%d.0#1" % test.next, "jobstatus": 5, "holdreasoncode": 15, "numjobstarts": 0}
                test.put(one.path / "submit-intent.json", {"run": one.run})
                test.put(one.path / "native-held.json", {"native": test.queue[one.run]})
                return one.status()

        def nodeb(action, data):
            test.calls.append("nodeb " + action)
            if action == "arm":
                if test.during:
                    test.during()
                if test.answers is None:
                    raise ValueError("no answer from NODEB")
                test.gate = data["job"] if test.answers else None
                return {"armed": test.answers, "gaps": [] if test.answers else ["memory"], "ticket": {"job": data["job"], "starts_by": int(time.time()) + 45}}
            if action == "close":
                model.reject("close" not in test.broken, "NODEB does not answer")
                test.gate = None
                return {"gate": {"AGENTINFRAEvalAdmission": "FALSE", "AGENTINFRAEvalUntil": "0", "AGENTINFRAEvalRun": "UNDEFINED", "AGENTINFRAEvalGlobal": "UNDEFINED"}, "slot": {"Name": SLOT, "State": "Unclaimed", "Activity": "Idle"}}
            return {"run": data["run"], "observing": True}
        nothing = lambda *_: None
        scope = {**shared, "__file__": str(self.short / "code/lane.py"), "sealed": sealed, "ADMIN": self.mac / "supervisor-retry-02", "LIVE": {}, "AFTER_A2": "after-a2", "ask_site": nodeb, "between_renewals": nothing,
                 "expanded_cutoff": nothing,
                 "peer_lane": types.SimpleNamespace(current=nothing, peers=types.SimpleNamespace(require_releasable=nothing, seat_notice=nothing)),
                 "short": types.SimpleNamespace(engine=nothing, authorize=lambda *_: {"window": "after-a2"}), "HeldAfterStart": type("HeldAfterStart", (ValueError,), {}),
                 "FAILURES": (OSError, ValueError, KeyError, TypeError), "phase_switch": self.J.phase_switch}
        sealed.Coordinator = Fake
        picked(self.short / "code/lane.py", ("site", "keep", "held_back", "NATIVE", "hand_back", "SubmissionDeferred", "NotStarted", "Started", "begin", "ask_start", "ask_began"), self.MINE, scope)
        scope["Coordinator"].timebox = lambda one, now: Fake.timebox(one, now)
        sealed.site, sealed.save, sealed.batch_policy = scope["site"], scope["keep"], lambda: {"orders": [{"run": run, "key": "k"} for run in self.listed if run in self.order]}
        lane = types.SimpleNamespace(**{name: scope[name] for name in ("Coordinator", "held_back", "FAILURES", "HeldAfterStart")}, sealed=sealed, LEGACY09_RUN="old",
                                     recover_interrupted=lambda live: 0, interrupted=lambda: [])
        # drive.py 的一轮
        body = [node for node in ast.parse((self.short / "code/drive.py").read_bytes()).body if isinstance(node, ast.FunctionDef) and node.name in ("one_pass", "tick", "under_way") or isinstance(node, ast.Assign) and node.targets[0].id == "OVER"]
        drive = {**shared, "lane": types.SimpleNamespace(**{**vars(lane), "Coordinator": lambda _r, _p, _l, run: scope["Coordinator"](run)}), "sealed": sealed, "RUNS": self.short / "runs",
                 **{name: getattr(lane, name) for name in ("LEGACY09_RUN", "FAILURES", "HeldAfterStart")}}
        exec(compile(ast.Module(body=body, type_ignores=[]), "drive.py", "exec"), drive)
        lane.tick = lambda: drive["tick"]({"Resident": lambda: None, "PROGRAM": None})
        return lane

    def entry(self, verb, run):
        """entry.py：不成就退出非零，job.py 看到的是 Later。"""
        self.calls.append("entry " + verb)
        if run not in self.order:
            self.order[run] = json.loads((self.short / "authority/approvals" / run / "request.json").read_bytes())
        try:
            return getattr(self.lane.Coordinator(run), verb)()
        except self.lane.sealed.Wait as why:
            return {"run": run, "state": "waiting", "reason": str(why)}
        except (OSError, ValueError, KeyError, TypeError) as why:
            raise self.J.Later("declined: " + str(why)) from why

    def held(self, key=KEY, run="example-run-0001"):
        self.allow(phase="handed-over")
        self.J.submit(self.spec(key, run))
        job = self.J.Job(run)
        self.assertEqual(self.J.step(job)["state"], "held", job.state())
        return job

    def eval_goes(self):
        """后面排着的 team-alpha 票：交上去、放行，一样不少。总开关这时怎么写都不问它。"""
        self.order[self.EVAL] = {"workflow": "batch-legacy", "key": "k"}
        self.during, self.answers = None, True
        code, view = self.lane.tick()
        self.assertEqual((code, view["state"]), (0, "held"), view)
        code, view = self.lane.tick()
        self.assertEqual((code, view["state"]), (0, "running"), view)
        self.assertEqual((self.gate, (self.short / "runs" / self.EVAL / "release-intent.json").exists()), (self.queue[self.EVAL]["globaljobid"], True))

    def withdrawn(self, job):
        native = self.short / "runs" / job.run
        self.assertEqual((job.state()["state"], job.state()["reason"]), ("withdrawn", "没有起跑，因为退回测试期被撤回，请用新的业务键和 Run 重新提交"))
        self.assertEqual((job.run in self.queue, self.past[job.run]["jobstatus"], self.gate, list(native.glob("release*"))), (False, 3, None, []))
        self.assertNotIn("release " + job.run, self.calls)
        said = json.loads((job.path / "receipt.json").read_bytes())
        self.assertEqual((said["state"], said["started_at"], said["job"]), ("withdrawn", None, self.past[job.run]["globaljobid"]))

    def test_a_parked_short_job_leaves_the_lane_and_the_eval_ticket_behind_it_goes(self):
        """改之前：通用票停在队列最前面，team-alpha 的推进程序每次都停在它上面。"""
        for number, (phase, allowed) in enumerate((("returning", [KEY]), ("trial", ["another-key"]), (None, []))):
            with self.subTest(phase=phase):
                self.setUp()
                job = self.held()
                self.allow(*allowed, phase=phase) if phase else self.put(self.mac / "phase.json", b"{")
                if number == 1:                         # 这一次由 team-alpha 的推进程序先碰到它：撤完就接着看后面的，这时后面没有别的票
                    self.assertEqual(self.lane.tick()[1]["state"], "complete")
                self.J.step(job)
                self.withdrawn(job)
                self.eval_goes()

    def test_the_way_back_during_the_answer_of_nodeb(self):
        """NODEB 的答复拖着，这时写了「正在退回」：不写放行记录，NODEB 开的收回，票撤回。"""
        for driver in ("job", "eval"):
            with self.subTest(driver=driver):
                self.setUp()
                job = self.held()
                self.during = lambda: self.allow(phase="returning")
                self.J.step(job) if driver == "job" else self.assertEqual(self.lane.tick()[0], 0)
                self.assertEqual([one for one in self.calls if one.startswith("nodeb")][:2], ["nodeb arm", "nodeb close"])
                self.J.step(job)
                self.withdrawn(job)
                self.eval_goes()

    def test_nodeb_does_not_answer_or_does_not_close(self):
        """答复丢了，或收不回：票和 NODEB 都不动，过了三分钟报警；能收回了就接着办完。"""
        for fault in ("answer", "close"):
            with self.subTest(fault=fault):
                self.setUp()
                job = self.held()
                self.during, self.answers = lambda: self.allow(phase="returning"), None if fault == "answer" else True
                self.broken.add("close")
                for _ in range(2):
                    self.J.step(job)
                self.assertEqual((job.state()["state"], self.queue[job.run]["jobstatus"]), ("held", 5))
                self.assertNotIn("cancel " + job.run, self.calls)
                self.assertFalse(list((self.short / "runs" / job.run).glob("release*")))
                self.alarm_after_three_minutes(job)
                self.broken.clear()
                self.J.step(job)
                self.withdrawn(job)
                self.eval_goes()

    def aged(self, job):
        """这张票和总开关的记录都是 190 秒以前写的。"""
        for path in (self.mac / "phase.json", *job.path.glob("cancel.json"), *(self.short / "runs" / job.run).glob("*.json")):
            os.utime(path, (time.time() - 190,) * 2)

    def alarm_after_three_minutes(self, job):
        Damaged.rounds(self, 1)
        self.assertEqual(self.told, [])
        self.aged(job)
        Damaged.rounds(self, 1)
        self.assertEqual([(row["name"], row["site"], row["state"]) for row in self.told], [("GenericJobUnreadable", job.run, "firing")])
        row = json.loads((self.mac / "jobs/attention.json").read_bytes())[job.run]
        self.assertIn("撤不出短票通道", row["reason"])
        self.assertFalse(row["stops_new_starts"])

    def test_what_is_not_surely_held_and_unstarted_is_left_alone(self):
        for change, slot in (({"holdreasoncode": 1}, {}), ({"numjobstarts": 1}, {}), ({"remotehost": "x"}, {}), ({"jobstatus": 1}, {}), ({}, {"State": "Claimed"})):
            with self.subTest(change=change, slot=slot):
                self.setUp()
                job = self.held()
                self.queue[job.run].update(change)
                self.slot.update(slot)
                self.allow(phase="returning")
                self.J.step(job)
                self.assertNotIn("cancel " + job.run, self.calls)
                self.assertNotIn("nodeb arm", self.calls)
                self.assertNotIn(job.state()["state"], self.J.DONE)
                self.assertFalse((self.short / "runs" / job.run / "cancel-intent.json").exists())
                self.alarm_after_three_minutes(job)

    def test_a_removal_that_failed_is_not_let_go_later(self):
        """撤销令写了，队列没撤成：不再放行，再交接也不放行，报警等人看。"""
        job = self.held()
        self.broken.add("cancel")
        self.allow(phase="returning")
        self.J.step(job)
        self.assertEqual(job.state()["state"], "held")
        self.allow(phase="handed-over")
        self.J.step(job)
        self.assertNotIn("nodeb arm", self.calls)
        self.alarm_after_three_minutes(job)
        self.queue.pop(job.run)
        self.past[job.run] = {"globaljobid": "submit@submit#91.0#1", "jobstatus": 3, "numjobstarts": 0}
        self.J.step(job)
        self.withdrawn(job)

    def let_go(self):
        """放行了，队列一直没让它起跑，起跑窗已经过去。"""
        job = self.held()
        self.broken.add("still")
        self.J.step(job)
        native = self.short / "runs" / job.run
        intent = json.loads((native / "release-intent.json").read_bytes())
        self.put(native / "release-intent.json", {**intent, "ticket": {**intent["ticket"], "starts_by": int(time.time()) - 1}})
        self.assertEqual((job.state()["state"], self.queue[job.run]["numjobstarts"], (native / "cancel-intent.json").exists()), ("queued", 0, False))
        return job, native

    def test_a_released_ticket_that_is_to_be_cancelled_and_does_not_go_raises_the_alarm(self):
        """放行过也一样报：从撤销时算三分钟，不从放行算。撤下来、收了门、证明零起跑，才照旧结案。"""
        for fault in ("cancel", "lazy"):
            with self.subTest(fault=fault):
                self.setUp()
                job, native = self.let_go()
                self.aged(job)
                self.broken.add(fault)
                self.J.step(job)                                # 起跑窗过了，已封存的那一层自己按同号撤
                self.assertTrue((native / "cancel-intent.json").exists())
                with self.assertRaisesRegex(self.J.Later, "taken by " + job.run):
                    self.J.start_short(types.SimpleNamespace(run="example-run-0002"))
                self.alarm_after_three_minutes(job)
                self.assertEqual((job.state()["state"], (native / "unstarted.json").exists(), (job.path / "receipt.json").exists(), job.run in self.queue), ("queued", False, False, True))
                self.broken.clear()
                self.assertEqual((self.J.step(job)["state"], self.gate, json.loads((native / "unstarted.json").read_bytes())["starts"]), ("failed", None, 0), job.state())
                self.eval_goes()

    def test_what_nobody_cancelled_or_what_began_raises_no_such_alarm(self):
        """放行了、没有人要撤的，不报，总开关后来怎么转都一样。要撤、可是真的起跑了的，也不报：盘上有起跑的记录，或队列说起跑过，或已经记成在跑。"""
        job, native = self.let_go()
        self.allow(phase="returning")
        self.aged(job)
        self.assertEqual(self.J.in_the_way(job), "")
        (native / "release-intent.json").rename(native / "release-intent.1767225600.json")
        self.assertEqual(self.J.in_the_way(job), "")
        (native / "release-intent.1767225600.json").rename(native / "release-intent.json")
        self.put(native / "cancel-intent.json", {"job": self.queue[job.run]["globaljobid"]})
        self.assertEqual(self.J.in_the_way(job), "")
        self.aged(job)
        self.assertIn("撤不出短票通道", self.J.in_the_way(job))
        for name in ("start-intent.json", "payload-started.json", "finished.json"):
            self.put(native / name, {})
            self.assertEqual(self.J.in_the_way(job), "", name)
            (native / name).unlink()
        kept = (job.path / "state.json").read_bytes()
        for view, state in (({"state": "running", "native": {"numjobstarts": 2}}, "queued"), ({"state": "waiting", "step": "start", "reason": "r", "native": {}}, "queued"), ({"state": "attention", "reason": "HELD-AFTER-START"}, "running")):
            with self.subTest(view=view):
                self.assertIn("撤不出短票通道", self.J.in_the_way(job))
                with mock.patch.object(self.J, "entry", return_value=view):
                    self.assertEqual(self.J.step(job)["state"], state)
                self.assertEqual(self.J.in_the_way(job), "")
                (job.path / "state.json").unlink()
                self.put(job.path / "state.json", kept)

    def test_a_cancel_whose_answer_was_lost_is_finished_and_nothing_is_let_go(self):
        """撤销令写下了，队列没撤成。总开关这时是放行的：下一遍把同一张撤完，不去问 NODEB，也不说成被退回撤的。业务自己撤，或人直接用 entry.py 撤，都一样。"""
        for who, end in (("team", "cancelled"), ("hand", "failed")):
            with self.subTest(who=who):
                self.setUp()
                job = self.held()
                native = self.short / "runs" / job.run
                self.broken.add("cancel")
                if who == "team":
                    self.assertEqual(self.J.cancel(job)["state"], "held")
                else:
                    with self.assertRaises(self.J.Later):
                        self.entry("cancel", job.run)
                self.assertTrue((native / "cancel-intent.json").exists())
                self.broken.clear()
                self.assertEqual(self.J.step(job)["state"], end, job.state())
                self.assertEqual((job.run in self.queue, self.past[job.run]["jobstatus"], (native / "withdrawn.json").exists(), list(native.glob("release*"))), (False, 3, False, []))
                self.assertNotIn("nodeb arm", self.calls)
                self.eval_goes()

    def test_a_ticket_whose_time_ran_out_is_not_said_to_be_withdrawn(self):
        """审批时间不够跑完，v2.1.0 按原号撤下。撤销的回答丢了，下一遍接着撤，结果照实写成没跑。"""
        job = self.held()
        self.not_after = int(time.time()) + 30
        self.broken.add("cancel")
        self.J.step(job)
        self.assertEqual((job.state()["state"], (self.short / "runs" / job.run / "cancel-intent.json").exists()), ("held", True))
        self.broken.clear()
        self.assertEqual(self.J.step(job)["state"], "failed", job.state())
        self.assertFalse((self.short / "runs" / job.run / "withdrawn.json").exists())
        self.not_after += 3600
        self.eval_goes()

    def test_once_it_is_to_be_withdrawn_it_stays_so(self):
        """NODEB 一时收不回，这中间又交接了：照旧撤回，不会一会儿撤、一会儿放。"""
        job = self.held()
        self.during = lambda: self.allow(phase="returning")
        self.broken.add("close")
        self.J.step(job)
        self.assertTrue((self.short / "runs" / job.run / "withdrawn.json").exists())
        self.allow(phase="handed-over")
        self.broken.clear()
        self.J.step(job)
        self.withdrawn(job)
        self.assertEqual(self.calls.count("nodeb arm"), 1)
        self.eval_goes()

    def test_a_ticket_that_was_let_go_once_and_is_continued_on_an_order_is_not_withdrawn(self):
        job = self.held()
        self.put(self.short / "runs" / job.run / "release-intent.1767225600.json", {})
        self.allow(phase="returning")
        self.assertEqual([self.J.step(job)["state"] for _ in range(2)], ["queued", "running"])

    def test_the_switch_that_turns_again_in_the_last_moment_keeps_the_ticket(self):
        job = self.held()
        self.allow(phase="returning")
        real = self.lane.Coordinator.unclaimed

        def turned(one, view):
            self.allow(phase="handed-over")
            return real(one, view)
        with mock.patch.object(self.lane.Coordinator, "unclaimed", turned):
            self.J.step(job)
        self.assertNotIn("cancel " + job.run, self.calls)
        self.assertFalse((self.short / "runs" / job.run / "withdrawn.json").exists())
        self.assertEqual([self.J.step(job)["state"] for _ in range(2)], ["queued", "running"])

    def test_the_old_number_never_starts_again_and_a_new_one_goes(self):
        job = self.held()
        self.allow(phase="returning")
        self.J.step(job)
        self.withdrawn(job)
        self.allow(phase="handed-over")
        again = self.J.submit(job.raw)
        self.assertEqual((again["already"], again["state"]), (True, "withdrawn"))
        for _ in range(2):
            self.assertEqual(self.J.step(job)["state"], "withdrawn")
            self.assertEqual(self.lane.Coordinator(job.run).submit()["state"], "removed")
            self.assertEqual(self.lane.Coordinator(job.run).drive()["state"], "removed")
        for raw in (self.spec(run="example-run-0002"), self.spec("ALPHA#829")):         # 只换一个号都不收
            with self.assertRaises(self.J.S.Refused):
                self.J.submit(raw)
        self.assertEqual(self.calls.count("nodeb arm"), 0)
        new = self.held("ALPHA#829", "example-run-0002")
        self.assertEqual([self.J.step(new)["state"] for _ in range(2)], ["queued", "running"])
        del self.queue[new.run]
        Short.finish(self, new)
        self.assertEqual(self.J.step(new)["state"], "returned", new.state())

    def test_cancelled_by_its_team_after_nodeb_had_no_room(self):
        """NODEB 答过一次「没有余量」，业务自己撤。以前 team-alpha 的推进程序会一直停在这张票上。"""
        job = self.held()
        self.answers = False
        self.J.step(job)
        self.assertEqual(self.J.cancel(job)["state"], "cancelled")
        self.eval_goes()

    def opened_twice(self, run):
        """team-alpha 复现时盘上的样子：第一次开门收过，第二次 NODEB 开着、没有收，撤销意向已经写了，票还 Held。收场记录里没有写是第几次，旧版就是这样写的。"""
        native, job = self.short / "runs" / run, self.queue[run]["globaljobid"]
        self.gate = job
        self.put(native / "arm-intent.json", {"job": job, "attempt": 2, "answer": None})
        self.put(native / "gate97-closed.json", {"job": job, "why": "arm", "starts_by": None, "at": 1})
        self.put(native / "cancel-intent.json", {"job": job})
        return native, job

    def test_an_old_receipt_and_a_wish_to_cancel_are_no_reason_to_pass_over_a_run(self):
        """以前这样就跳过原票、报批次完成，票仍 Held、门没关。team-alpha 自己的票和通用票都一样。"""
        for whose, fault, hand in ((whose, fault, hand) for whose in ("eval", "generic") for fault in (None, "cancel", "lazy", "close") for hand in ("drive", "cancel")):
            with self.subTest(whose=whose, fault=fault, hand=hand):
                self.setUp()
                run = self.held().run if whose == "generic" else "sample-batch-p2-example-02"
                if whose == "eval":
                    self.order[run] = {"workflow": "batch-legacy", "key": "k2"}
                    self.lane.Coordinator(run).submit()
                native, job = self.opened_twice(run)
                if fault:
                    self.broken.add(fault)
                    for _ in range(2):
                        view = self.lane.tick()[1]
                        self.assertNotEqual(view["state"], "complete")
                        self.assertEqual((view.get("run", run), (native / "unstarted.json").exists()), (run, False))
                    self.assertIn(run, self.queue)
                    self.broken.clear()
                if hand == "cancel":
                    self.entry("cancel", run)
                self.assertEqual(self.lane.tick()[1]["state"], "complete")
                proof = json.loads((native / "unstarted.json").read_bytes())
                self.assertEqual((self.gate, run in self.queue, self.past[run]["jobstatus"], proof["job"], proof["starts"], proof["attempt"], proof["native"]["jobstatus"]), (None, False, 3, job, 0, 2, 3))
                said = json.loads((native / "gate97-closed.json").read_bytes())
                self.assertEqual((said["job"], said["attempt"]), (job, 2))
                self.assertFalse([one for one in self.calls if one in ("nodeb arm", "release " + run)])
                self.eval_goes()

    def test_a_stopped_lane_still_closes_what_an_old_receipt_seems_to_cover(self):
        run = self.held().run
        self.opened_twice(run)
        (self.short / "STOP").touch()
        self.addCleanup((self.short / "STOP").unlink)
        self.assertEqual((self.lane.tick()[1]["state"], self.gate, run in self.queue), ("stopped", None, True))

    def test_a_person_cancels_a_ticket_that_nodeb_may_have_opened_for(self):
        """team-alpha 自己的票，NODEB 的回答丢了，人用 entry.py 撤：撤下来、门也关了，才算完。"""
        self.order[self.EVAL] = {"workflow": "batch-legacy", "key": "k"}
        self.answers = None
        self.lane.tick()
        self.during = lambda: setattr(self, "gate", self.queue[self.EVAL]["globaljobid"])
        self.lane.tick()
        native = self.short / "runs" / self.EVAL
        self.assertEqual((self.gate is None, json.loads((native / "arm-intent.json").read_bytes())["answer"]), (False, None))
        self.assertEqual(self.entry("cancel", self.EVAL)["state"], "removed")
        self.assertEqual((self.gate, self.EVAL in self.queue, (native / "unstarted.json").exists()), (None, False, True))

    def test_a_ticket_of_the_signed_list_that_was_taken_back_stops_the_list_there(self):
        """以前签批那一遍只看 finished.json：撤掉、证明没起跑的票，每一轮都按原号再走一次提交，回 removed、退出 1。现在停在它这里等 team-alpha，不提交，也不往下发。"""
        behind = "sample-batch-p2-example-02"
        for when in ("before", "within"):                       # 证明在这一轮以前就写好了，或正好是这一轮写的
            with self.subTest(when=when):
                self.setUp()
                self.listed.append(behind)
                self.order.update({run: {"workflow": "batch-legacy", "key": "k"} for run in self.listed})
                self.assertEqual(self.lane.tick()[1], {"run": self.EVAL, "state": "held", "submitted": True})
                native = self.short / "runs" / self.EVAL
                if when == "within":
                    self.broken.add("cancel")
                    with self.assertRaises(self.J.Later):
                        self.entry("cancel", self.EVAL)
                    self.broken.clear()
                else:
                    self.entry("cancel", self.EVAL)
                self.assertEqual((native / "unstarted.json").exists(), when == "before")
                with mock.patch.object(self.lane.Coordinator, "submit") as submit:
                    for _ in range(2):
                        self.assertEqual(self.lane.tick(), (0, {"run": self.EVAL, "state": "paused", "reason": "这张票撤销了、没有起跑，等 team-alpha 决定后面的怎么走"}))
                self.assertEqual((submit.mock_calls, (native / "unstarted.json").exists(), (native / "finished.json").exists()), ([], True, False))
                self.assertEqual((self.queue, (self.short / "runs" / behind).exists(), json.loads((self.short / "drive-state.json").read_bytes())["state"]), ({}, False, "paused"))

    def test_an_answered_cancel_is_not_the_end_of_a_job(self):
        """以前收到撤销的回执就写「已取消」，以后不再查，队列里可能仍 Held。现在同号的历史说撤下了、没有起跑，才结案。"""
        for who in ("team", "hand"):
            with self.subTest(who=who):
                self.setUp()
                job = self.held()
                self.broken.add("lazy")
                self.assertEqual(self.J.cancel(job)["state"], "held") if who == "team" else self.entry("cancel", job.run)
                for _ in range(2):
                    self.assertEqual((self.J.step(job)["state"], self.queue[job.run]["jobstatus"]), ("held", 5))
                self.assertEqual((self.calls.count("cancel " + job.run), (job.path / "receipt.json").exists()), (3, False))
                with self.assertRaisesRegex(self.J.Later, "taken by " + job.run + ", which is cancelled, but not proved to be gone"):      # 后面的通用短票也还进不来
                    self.J.start_short(types.SimpleNamespace(run="example-run-0002"))
                self.alarm_after_three_minutes(job)
                self.broken.clear()
                self.assertEqual(self.J.step(job)["state"], "cancelled" if who == "team" else "failed", job.state())
                self.assertEqual((json.loads((job.path / "receipt.json").read_bytes())["job"], self.past[job.run]["jobstatus"]), (self.past[job.run]["globaljobid"], 3))
                count = len(self.calls)
                self.J.step(job)
                self.assertEqual(self.calls[count:], [])        # 结了案就不再问
                self.eval_goes()

    def test_a_new_opening_puts_the_receipt_of_the_last_one_aside(self):
        """长票和开发位（peers.py）也读这份收场记录，只认作业号。第二次开门以前，第一次的那份要先搬开。"""
        job = self.held()
        native = self.short / "runs" / job.run
        self.answers = None
        for _ in range(2):
            self.J.step(job)
        first = json.loads((native / "gate97-closed.json").read_bytes())
        self.assertEqual(first["attempt"], json.loads((native / "arm-intent.json").read_bytes())["attempt"])
        there = []
        self.during = lambda: there.append((native / "gate97-closed.json").exists())
        self.J.step(job)
        self.assertEqual((there, json.loads((native / ("gate97-closed.%d.json" % first["attempt"])).read_bytes())), ([False], first))

    def test_a_ticket_that_somebody_else_removed_is_proved_as_well(self):
        """人直接用队列的命令撤的，Mac 这边没有撤销意向：历史里零起跑，照样写下凭据、结案、放行后面的。"""
        for at in ("before", "after"):
            with self.subTest(at=at):
                self.setUp()
                job = self.held()
                native = self.short / "runs" / job.run

                def remove():
                    self.past[job.run] = {**self.queue.pop(job.run), "jobstatus": 3}
                if at == "before":
                    remove()
                else:                                           # 正好在 NODEB 答「没有余量」的时候
                    self.answers, real = False, self.lane.Coordinator.reconcile
                    with mock.patch.object(self.lane.Coordinator, "reconcile", lambda one: (real(one), job.run in self.queue and remove())[0]):
                        self.J.step(job)
                self.assertEqual((self.J.step(job)["state"], (native / "cancel-intent.json").exists(), json.loads((native / "unstarted.json").read_bytes())["starts"]), ("failed", False, 0), job.state())
                self.eval_goes()

    def test_a_cancel_ends_only_with_the_gate_closed_too(self):
        """票已经不在队列里，NODEB 开过的门还没有回执：不结案，接着收。"""
        job = self.held()
        self.answers = None
        self.during = lambda: setattr(self, "gate", "submit@submit#91.0#1")
        self.J.step(job)
        native = self.short / "runs" / job.run
        self.past[job.run] = {**self.queue.pop(job.run), "jobstatus": 3}
        self.broken.add("close")
        self.J.cancel(job)
        for _ in range(2):
            self.assertNotIn(self.J.step(job)["state"], self.J.DONE)
        self.broken.clear()
        self.assertEqual((self.J.step(job)["state"], self.gate, (native / "unstarted.json").exists()), ("cancelled", None, True), job.state())

    def test_a_released_ticket_that_left_the_queue_waits_until_its_start_interval_is_over(self):
        """放行了、没起跑就被人撤下。起跑窗还没过，NODEB 的门还不能收，也就还不结案；窗一过，收了门才结。"""
        job = self.held()
        self.J.step(job)
        native = self.short / "runs" / job.run
        (native / "payload-started.json").unlink(missing_ok=True)
        self.past[job.run] = {"globaljobid": self.queue.pop(job.run)["globaljobid"], "jobstatus": 3, "numjobstarts": 0}
        for _ in range(2):
            self.assertNotIn(self.J.step(job)["state"], self.J.DONE)
            self.assertEqual((self.gate is None, (native / "unstarted.json").exists()), (False, False))
        intent = json.loads((native / "release-intent.json").read_bytes())
        intent["ticket"]["starts_by"] = int(time.time()) - 1
        self.put(native / "release-intent.json", intent)
        self.assertEqual((self.J.step(job)["state"], self.gate, (native / "unstarted.json").exists()), ("failed", None, True), job.state())
        self.eval_goes()

    def test_a_job_that_began_after_all_is_not_said_to_be_cancelled(self):
        """撤销令和起跑撞在一起，历史里有一次起跑：不写「没有起跑」，照实写。"""
        job = self.held()
        self.broken.add("lazy")
        self.J.cancel(job)
        self.past[job.run] = {**self.queue.pop(job.run), "jobstatus": 3, "numjobstarts": 1}
        now = self.J.step(job)
        self.assertEqual((now["state"], now["reason"]), ("failed", "the queue removed it after it had begun"))
        self.assertFalse((self.short / "runs" / job.run / "unstarted.json").exists())

    def test_the_way_back_between_the_last_look_and_the_intent(self):
        """两个方向都走：退回先写，就不放行；意向先落盘，退回就等它，这张照跑。"""
        for inside in (False, True):
            with self.subTest(inside=inside):
                self.setUp()
                job = self.held()
                intent = self.short / "runs" / job.run / "release-intent.json"
                with turning(self.J.phase_switch, self.mac / "phase.json", intent.exists, inside) as seen:
                    self.J.step(job)
                self.assertEqual((seen, intent.exists(), self.J.phase()), ([inside], inside, (True, [])))
                state = self.J.step(job)["state"]
                self.assertEqual((state, self.calls.count("release " + job.run)), ("running", 1) if inside else ("withdrawn", 0))
                inside or self.withdrawn(job)

    def test_an_eval_ticket_is_never_asked(self):
        for phase in ("returning", "trial"):
            self.setUp()
            self.allow(phase=phase)
            self.during = lambda: self.allow(phase="returning")
            with self.J.phase_switch.still(self.mac / "phase.json"), mock.patch.object(self.J.phase_switch, "still", side_effect=AssertionError):       # 也不等它的锁
                self.eval_goes()


class Mac(Base):
    """Mac 执行端是另一份程序，这里只看入口怎么叫它。"""

    def go(self, state="running", gaps=("this run was never submitted here",), **changes):
        self.asked, self.there, self.gaps, self.gives = [], None, list(gaps), None
        self.J.node = self.node
        self.answers = state
        self.J.submit(self.spec(environment="mac-linux-python3", node="Mac", resources={"cpus": 1, "memory_mib": 512, "disk_mib": 512, "minutes": 5}, **changes))
        self.assertEqual(self.asked, ["check"])
        self.asked = []
        return self.J.Job("example-run-0001")

    def node(self, verb, raw, *more):
        self.assertEqual(more, ("--inputs", str(self.mac / "jobs/runs/example-run-0001/in")) if verb == "submit" else ())
        self.asked.append(verb)
        if verb == "unprepare":
            return self.gives or {"state": "waiting", "gaps": self.gaps}
        if verb == "submit":
            self.there = self.answers
        elif verb == "cancel":
            self.there = "cancelled"
        return {"state": self.there or "waiting", "gaps": self.gaps if not self.there else [], "job": "c1", "outputs": [], "folder": "/example"}

    def test_it_is_handed_over_once(self):
        job = self.go()
        self.assertEqual(self.J.step(job)["state"], "running")
        job.note("running", None, checked=0)
        self.J.step(job)
        self.assertEqual(self.asked, ["submit", "status"])

    def test_a_job_that_waits_for_room_does_not_start_after_the_way_back(self):
        """交给过 Mac、因为没位子在等的作业：退回以后不起跑、不丢、不算失败，写明原因；再交接就接着跑。"""
        self.allow(phase="handed-over")
        job = self.go(None)
        self.gaps = ["the Mac slot has a job"]
        self.assertEqual(self.J.step(job)["state"], "waiting")
        self.assertTrue((job.path / "handed.json").exists())
        self.gaps, self.answers = ["this run was never submitted here"], "running"
        for word, allowed in (("returning", [KEY]), ("trial", ["another-key"])):
            self.allow(*allowed, phase=word)
            now = self.J.step(job)
            self.assertEqual((now["state"], now["reason"]), ("waiting", self.J.TRIAL_ELSEWHERE), word)
            self.assertNotIn("submit", self.asked[1:], word)
        self.allow(phase="handed-over")
        self.assertEqual(self.J.step(job)["state"], "running")
        self.assertEqual(self.asked, ["submit", "status", "status", "status", "submit"])

    def test_what_was_prepared_and_not_started_goes_back_and_the_job_waits_on(self):
        """建好容器、记了账、还没写起跑令就断了：退回以后先归还，再等。还不了就写明，并报警。"""
        self.allow(phase="handed-over")
        job = self.go("running")
        self.gaps = ["prepared, but not started"]
        self.J.store(job.path / "handed.json", {"at": 1})
        self.allow(KEY, phase="returning")
        self.assertEqual((self.J.step(job)["state"], job.state()["reason"]), ("waiting", self.J.TRIAL_ELSEWHERE))
        self.assertEqual(self.asked, ["status", "unprepare"])
        for told in ({"state": "held", "gaps": ["the container of this run is exited"]}, {"state": "waiting", "gaps": ["not known just now: Docker"]}):
            self.gives = told
            with self.assertRaises(self.J.Stuck):
                self.J.step(job)
            self.assertIn(told["gaps"][0], job.state()["reason"])
            self.assertEqual(job.state()["state"], "waiting")
        sent = []
        self.J.alarm = lambda broken, *more: sent.append(dict(broken))
        self.J.work()
        self.assertIn(job.run, sent[-1])
        self.allow(phase="handed-over")
        self.gives = None
        self.assertEqual(self.J.step(job)["state"], "running")

    def test_a_start_that_was_not_written_down_is_found_again(self):
        job = self.go()
        with mock.patch.object(self.J.Job, "note", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.J.step(job)
        self.assertEqual(job.state()["state"], "waiting")
        self.assertIn("refused", self.J.extend(job, minutes=6))
        self.assertEqual(self.J.cancel(job)["state"], "running")
        self.assertEqual(self.asked, ["submit", "status"])

    def test_an_unknown_state_leads_to_no_order(self):
        job = self.go()
        with mock.patch.object(self.J, "node", side_effect=self.J.Later("no answer")):
            self.J.step(job)
        self.J.store(job.path / "cancel.json", {"at": 1})
        self.gaps = ["another call is at work here; ask again"]
        self.assertEqual(self.J.step(job)["state"], "waiting")
        self.assertEqual(self.asked, ["status"])
        self.gaps = ["prepared, but not started"]
        self.assertEqual(self.J.step(job)["state"], "cancelled")
        self.assertEqual(self.asked, ["status", "status", "cancel"])

    def test_fetch_and_check_ask_the_runner(self):
        job = self.go("returned")
        job.note("returned", None, outputs=[{"path": "a"}])
        self.assertEqual(job.view()["state"], "returned")
        self.there = "returned"
        with self.assertRaisesRegex(self.J.S.Refused, "as they were"):
            self.J.fetch(job)
        self.assertEqual(self.asked, ["fetch"])
        self.there, self.gaps = None, []
        self.assertTrue(self.J.check(job.raw)["room_now"])
        self.gaps = ["no room"]
        self.assertIs(self.J.check(job.raw)["room_now"], False)

    def test_a_runner_that_cannot_tell_takes_nothing_in(self):
        for gap in ("not known just now: Docker: x", "another call is at work here; ask again"):
            with self.assertRaisesRegex(self.J.S.Refused, "业务键没有用掉.*" + gap):
                self.go(gaps=[gap])
            self.assertEqual(list((self.mac / "jobs/keys").iterdir()), [])

    def test_cancel_before_it_was_handed_over(self):
        job = self.go()
        self.assertEqual(self.J.cancel(job)["state"], "cancelled")
        self.assertEqual(self.asked, [])


class Replaced(Base):
    """同号换签：原票在新票放好、核对通过以前一直算数。真的签发文件、真的入口核对，席位的读法也是真的。"""

    def each(self):
        for lane in ("short", "long"):
            with self.subTest(lane):
                self.setUp()
                self.lane, self.base = lane, self.far / ("nodeb-eval" if lane == "short" else "eval-long")
                self.J.submit(self.spec() if lane == "short" else self.long_spec())
                self.job, now = self.J.Job("example-run-0001"), int(time.time())
                self.J.send_inputs(self.job)
                self.signed = self.base / "authority/approvals"
                self.place, self.old, self.new = (self.signed / name.format(self.job.run) for name in ("{}", ".{}.old", ".{}.new"))
                make = lambda at: self.J.short_papers(self.job, at) if lane == "short" else self.J.long_papers(self.job, at, self.R.survey({"cpus": self.job.s["resources"]["cpus"]}))
                self.first, self.second = make(now), make(now + 5)
                self.assertNotEqual(self.first, self.second)
                self.seal(self.first)
                yield lane

    def seal(self, papers):
        self.J.ask("seal", run=self.job.run, lane=self.lane, papers={name: text.decode("ascii") for name, text in papers.items()})

    def refused_seal(self, word, papers=None):
        with self.assertRaisesRegex(self.J.S.Refused, word):
            self.seal(papers or self.second)

    def rows(self):
        """席位在锁里读到的：还没起跑的票要留多少。"""
        site = RUNTIME_DIR / "dev-slot"
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", [str(site / "site"), str(site / "control"), *self.R.path_of_side, *sys.path]):
            for name in NAMES:
                sys.modules.pop(name, None)
            import authority, long_ticket
            from lf_eval_facts import EvalFacts
            facts = EvalFacts(self.far / "nodeb-eval", self.far / "eval-long", self.top / "stages", lambda run: authority.permit(self.far / "nodeb-eval/authority", run),
                              lambda run: long_ticket.accepted(self.far / "eval-long", run), lambda v: json.loads((self.place / "reservation.json").read_bytes()),
                              lambda cpu: {cpu % 12, cpu % 12 + 12}, lambda run: False, "1:1", lambda path: "1:1")
            coming = facts.rows(int(time.time()))[1]
            return dict(coming, cores=coming["cores"] + len(facts.promised) // 2)       # a long ticket names its cores, a short one only how many

    def counts(self, papers):
        """正式路径上就是这一份，没有残留，入口认它，席位给它留着。"""
        self.assertEqual({path.name: path.read_bytes() for path in self.place.iterdir()}, papers)
        self.assertEqual([path.name for path in self.signed.iterdir()], [self.place.name])
        self.assertEqual(self.rows()["cores"], self.job.s["resources"]["cpus"])

    def renames(self, broken):
        real = os.rename

        def rename(src, dst, **more):
            if broken(Path(src), Path(dst)):
                raise OSError(5, "Input/output error")
            return real(src, dst, **more)
        return mock.patch.object(os, "rename", rename)

    def busy(self):
        raise ValueError("site transaction still busy")

    def test_a_replacement_leaves_only_the_new_one(self):
        for _ in self.each():
            self.counts(self.first)
            self.seal(self.second)
            self.counts(self.second)
            self.seal(self.second)
            self.counts(self.second)

    def test_every_rename_that_fails_leaves_the_original(self):
        for _ in self.each():
            for step in ((self.place, self.old), (self.new, self.place), (self.old, self.new)):
                with self.renames(lambda src, dst: (src, dst) == step):
                    self.refused_seal("Input/output error")
                self.counts(self.first)
                self.at_lock = [self.busy]                     # the round after it does not even get the lock
                self.refused_seal("still busy")
                self.counts(self.first)
                self.at_lock = []
            self.seal(self.second)
            self.counts(self.second)

    def test_new_papers_that_the_entry_refuses(self):
        for lane in self.each():
            wrong = {**self.second, "request.json": self.second["request.json"].replace(b'"team":"', b'"team":"X')} if lane == "short" else {**self.second, "prerequisite.json": b"{}\n"}
            self.assertNotEqual(wrong, self.second)
            self.refused_seal("", wrong)
            self.counts(self.first)

    def test_cut_short_between_the_two_renames(self):
        for _ in self.each():
            self.place.rename(self.old)                     # killed here: no way back was run
            with self.assertRaisesRegex(RuntimeError, "cut short"):
                self.rows()
            self.at_lock = [self.busy]
            self.refused_seal("still busy")
            self.assertEqual([path.name for path in self.signed.iterdir()], [self.old.name])
            with self.assertRaisesRegex(RuntimeError, "cut short"):
                self.rows()
            self.at_lock = []
            with mock.patch.object(self.R, "refusal", lambda *_: "no room now"):
                self.refused_seal("no room now")
            self.counts(self.first)                         # put back first, and then looked at
            self.place.rename(self.old)
            self.seal(self.second)
            self.counts(self.second)

    # ---- 定时恢复，和四个读者

    @contextlib.contextmanager
    def on_nodeb(self, ahead=0):
        """NODEB 上的一个进程：模块、site.lock、票和预约表都是真的，量机器的几处是替身。钟快 ahead 秒，或者停在 ahead() 上。"""
        site, home, real = RUNTIME_DIR / "dev-slot", self.top / "nodeb", time.time
        entrance = home / "agent-infra/work/commitments"
        entrance.mkdir(parents=True, exist_ok=True)
        for path in (entrance / ".admission.lock", self.far / "eval-long/site.lock"):
            path.touch(mode=0o600)
        with mock.patch.dict(sys.modules), mock.patch.dict(os.environ, {"HOME": str(home)}), mock.patch.object(time, "time", ahead if callable(ahead) else lambda: real() + ahead), \
                mock.patch.object(sys, "path", [*self.R.path_of_side, str(site / "site"), str(site / "control"), *sys.path]):
            for name in [name for name, module in sys.modules.items() if name in NAMES or str(getattr(module, "__file__", None)).startswith(str(self.top))]:
                sys.modules.pop(name, None)
            sys.modules["spec"] = self.R.S
            import bookings, given_back, long_resources, site_pool
            me = os.getuid()
            with mock.patch.multiple(bookings, facts=lambda _: {"idle_cores": list(range(12))}, device=lambda path: str(path), UID=me), mock.patch.object(given_back, "HEAVY", 1), \
                    mock.patch.object(long_resources, "UID", me), mock.patch.object(site_pool, "UID", me):
                yield

    def table(self, number="msg_" + "c" * 12):
        """现场的旧表：早过期了，写着这个编号。"""
        path = self.far / "nodeb-eval/authority/site.json"
        path.unlink(missing_ok=True)
        if number:
            at = int(time.time()) - 1000
            self.put(path, {"schema": "agentinfra.eval-bookings/1", "observed_at": at, "until": at + 600, "io_ceiling_pct": 80, "peer_clearance": number,
                            **{"unrealized_" + name: 0 for name in ("memory", "root", "data", "cores")}})
        return path

    def four(self, ahead):
        """席位、预约表换号、装前检查、人工出表，各怎么说。"""
        def told(ask):
            try:
                return ask()
            except (RuntimeError, ValueError) as why:
                return "wait: " + str(why)
        with self.on_nodeb(ahead):
            import bookings, given_back
            hand = runpy.run_path(str(RUNTIME_DIR / "recovery/remote_bookings.py"))
            now = int(time.time())
            seat = told(self.rows)
            self.table()
            by_hand = hand["look"](bookings, now).why
            unasked = list(hand["unasked"](bookings, now))
            return [seat, told(lambda: bookings.refresh()["state"]), list(given_back.rows(self.far, now)), (by_hand, unasked)]

    def command(self, ahead=0):
        """receive.py bookings 在 NODEB 上那一轮。"""
        with self.on_nodeb(ahead):
            return self.R.bookings({})

    def edit(self, name, *change):
        path = self.place / name
        self.put(path, path.read_bytes().replace(*change)) if change else path.unlink()

    def test_all_readers_wait_until_the_command_has_put_it_back(self):
        """票好的坏的都一样：在 .old 里，四个读者都拦；改回去以后，和它一直在正式路径时说的一样。"""
        kinds = {"完整有效": lambda: None, "真过期": lambda: None, "request 坏了": lambda: self.edit("request.json", b'"limits"', b'"limit"'), "缺 approval": lambda: self.edit("approval.json")}
        kinds_of = {"short": {"有 share.json": lambda: self.put(self.place / "share.json", {"peer_clearance": "msg_" + "c" * 12}),
                              "share.json 是别的号": lambda: self.put(self.place / "share.json", {"peer_clearance": "msg_" + "d" * 12}),
                              "share.json 编号截断": lambda: self.put(self.place / "share.json", {"peer_clearance": "msg_cccc"})},
                    "long": {"term 是 false": lambda: self.edit("long-grant.json", b'"term":%d' % json.loads(self.first["long-grant.json"])["term"], b'"term":false'),
                             "协调编号截断": lambda: self.edit("reservation.json", b"msg_" + b"c" * 12, b"msg_cccc"), "缺 input.json": lambda: self.edit("input.json"),
                             "有效的别号": lambda: self.seal(self.other_number())}}
        seen = {}
        for lane in self.each():
            for kind, spoil in {**kinds, **kinds_of[lane]}.items():
                with self.subTest(lane, kind=kind):
                    subprocess.run(["/bin/rm", "-rf", str(self.place)], check=True)
                    self.seal(self.first)
                    spoil()
                    ahead = 200000 if kind == "真过期" else 0
                    papers, before = {path.name: path.read_bytes() for path in self.place.iterdir()}, self.four(ahead)
                    seen[lane, kind] = before
                    self.place.rename(self.old)
                    seat, table, check, (by_hand, _) = self.four(ahead)
                    self.assertIn("cut short", seat)
                    self.assertIn("换签没做完", table)
                    self.assertEqual([(holds, self.old.name in line) for holds, line in check], [(True, True)])
                    self.assertIn(self.old.name, "".join(by_hand))
                    self.table()
                    self.assertNotIn("ok", self.command(ahead) if kind != "有 share.json" and (lane, kind) != ("long", "完整有效") else {})
                    if self.old.exists():                       # 改回去以后，旧编号还有人要用，表照规矩不换
                        with self.assertRaisesRegex(ValueError, "^有已签、还没起跑的票"):
                            self.command()
                    self.assertEqual({path.name: path.read_bytes() for path in self.place.iterdir()}, papers)
                    self.assertEqual([path.name for path in self.signed.iterdir()], [self.place.name])
                    self.assertEqual(self.four(ahead), before)
        for lane, kind in (("short", "有 share.json"), ("long", "完整有效")):
            self.assertIn("有已签、还没起跑的票", seen[lane, kind][1])
        for lane, kind in (("short", "完整有效"), ("short", "share.json 是别的号"), ("long", "有效的别号"), ("long", "真过期")):
            self.assertEqual(seen[lane, kind][1], "written")

    def other_number(self):
        survey = {**self.R.survey({"cpus": self.job.s["resources"]["cpus"]}), "peer_clearance": "msg_" + "d" * 12}
        return self.J.long_papers(self.job, int(time.time()), survey)

    def test_put_back_also_when_no_table_is_due(self):
        for _ in self.each():
            self.table(None)
            self.assertEqual(self.command()["state"], "written")
            self.place.rename(self.old)
            answer = self.command()
            self.assertEqual((answer["state"], "ok" in answer), ("kept", False))
            self.counts(self.first)

    def everything(self):
        return {str(path.relative_to(self.signed)): path.is_file() and path.read_bytes() for path in self.signed.rglob("*")}

    def reported(self, ahead=0):
        """那条命令按号报出来的话。表写没写成都一样要报。"""
        row = self.command(ahead)
        self.assertIs(row["ok"], False)
        said, = row["leftovers"]
        self.assertIn(self.old.name + " 没有改回去：", said)
        return said

    def all_wait(self, ahead=0):
        seat, table, check, (by_hand, _) = self.four(ahead)
        self.assertIn("cut short: " + self.job.run, seat)
        self.assertIn("换签没做完", table)
        self.assertIn((True, True), [(holds, self.old.name in line) for holds, line in check])
        self.assertIn(self.old.name, "".join(by_hand))
        self.table("e20001")

    def test_both_there(self):
        """换签断在两份都在：新票好不好都不看，两份一字不动，按号报，四个读者都拦，同号再签也不替人选。人移走一份，下一轮就好。"""
        for lane in self.each():
            until = json.loads(self.second["approval.json" if lane == "short" else "long-grant.json"])["not_after" if lane == "short" else "cutoff"]
            kinds = {"有效": ({}, 0), "已过期": ({}, lambda: until + 1), "恰到截止线": ({}, lambda: until), "核对会抛错": ({"request.json": b"[]"}, 0),
                     **{"缺 " + name: ({name: None}, 0) for name in self.second}, **({"environment.json 换过": ({"environment.json": b"{}"}, 0)} if lane == "long" else {})}
            for kind, (spoiled, ahead) in kinds.items():
                for gone, stays in ((self.place, self.first), (self.old, {name: raw for name, raw in {**self.second, **spoiled}.items() if raw is not None})):
                    with self.subTest(lane, kind=kind, gone=gone.name):
                        self.place.rename(self.old)
                        for name, raw in {**self.second, **spoiled}.items():
                            if raw is not None:
                                self.put(self.place / name, raw)
                        before = self.everything()
                        self.all_wait(ahead)
                        self.assertIn("两份都在，要由人看哪份算数", self.reported(ahead))
                        self.refused_seal("两份都在，要由人看哪份算数", self.make_third())
                        self.assertEqual(self.everything(), before)
                        gone.rename(self.top / "aside")
                        self.assertNotIn("ok", self.command(ahead))
                        self.assertEqual({path.name: path.read_bytes() for path in self.place.iterdir()}, stays)
                        self.assertEqual([path.name for path in self.signed.iterdir()], [self.place.name])
                        subprocess.run(["/bin/rm", "-rf", str(self.top / "aside"), str(self.place)], check=True)
                        self.seal(self.first)

    def test_one_that_cannot_be_put_back(self):
        """它留着、按号报出来，别的照样改回去；没有旧表就不写新编号。经 Mac 那一头，健康记录是不好。"""
        for lane in self.each():
            others = [self.far / base / "authority/approvals" / run for base in ("nodeb-eval", "eval-long") for run in ("another-run-0001", "zother-run-0001")]
            for path in others:
                path.with_name(f".{path.name}.old").mkdir(mode=0o700)
            self.place.rename(self.old)
            stuck = lambda: self.assertEqual((self.old.exists(), self.place.exists(), [path.exists() for path in others]), (True, False, [True] * 4))
            with self.renames(lambda src, dst: src == self.old):
                self.table(None)
                self.assertRegex(self.command()["reason"], "换签没做完.*example-run-0001")
                self.assertRegex(self.reported(), "Input/output error")
                self.assertFalse(self.table(None).exists())
                stuck()
                self.table("e20001")                            # 编号没变：表照写，记录照样是不好
                row = self.on_the_mac(self.command)
                self.assertEqual((row["ok"], row["state"]), (False, "written"))
                self.assertIn(self.old.name, "".join(row["leftovers"]))
                stuck()
            if lane == "short":                                 # 运行目录在，里面说不清：归属不明，不动，读者照样拦
                (self.base / "runs" / self.job.run).mkdir()
                self.assertIn("has begun here", self.reported())
                stuck()
                (self.base / "runs" / self.job.run).rmdir()
            self.assertNotIn("ok", self.command())
            self.assertTrue(self.place.exists())

    def test_what_has_begun_is_not_touched(self):
        """runs/<run> 里有东西，不管写的什么：两份签发文件都不动，按号报，四个读者都拦。"""
        for lane in self.each():
            self.place.rename(self.old)
            subprocess.run(["/bin/rm", "-rf", str(self.base / "runs" / self.job.run)], check=True)     # 签长票时先建的空目录
            for runs in papers_of_the_lanes.records(self.base, self.job.run, int(time.time())):
                with self.subTest(lane, runs=runs):
                    before = self.everything()
                    self.assertEqual(self.place.exists(), runs.startswith("真的"))
                    self.all_wait()
                    if (lane, runs) != ("long", "空目录"):          # 本来就有的，照常改回去，见上面几条
                        self.assertIn("两份都在" if self.place.exists() else "has begun here", self.reported())
                    self.assertEqual(self.everything(), before)

    def test_a_short_run_that_left_no_more_than_a_trace(self):
        """短票没有运行目录，只有 cutoff 回条或移开的旧目录，也算用过：不自动改回去，同号再签也拒绝。空的运行目录见上一条。"""
        for lane in self.each():
            for trace in (".cutoff.json", ".unused-1") if lane == "short" else ():
                with self.subTest(trace):
                    path = self.base / "runs" / (self.job.run + trace)
                    self.put(path, {}) if trace.endswith("json") else path.mkdir(mode=0o700)
                    self.place.rename(self.old)
                    before = self.everything()
                    self.table("e20001")
                    self.assertIn("has begun here", self.reported())
                    self.refused_seal("has begun here")
                    self.assertEqual(self.everything(), before)
                    path.unlink() if path.is_file() else path.rmdir()
                    self.assertNotIn("ok", self.command())
                    self.counts(self.first)

    def test_a_failed_count_as_the_command_says_it(self):
        """真的起一次 receive.py bookings，重算抛 RuntimeError。没有残留：一行 refused。有残留：照样是回话，里面有号。主机名和固定的账号号码是替身。"""
        program = "import os, runpy, socket, sys\nsys.path[:0] = sys.argv[2:]\nimport bookings, long_resources, site_pool\n" \
                  "socket.gethostname = lambda: 'nodeb'\nbookings.UID = long_resources.UID = site_pool.UID = os.getuid()\n" \
                  "def refresh():\n    raise RuntimeError('odd')\nbookings.refresh = refresh\nsys.argv = [sys.argv[1], 'bookings']\nrunpy.run_path(sys.argv[0], run_name='__main__')\n"

        def said():
            done = subprocess.run([sys.executable, "-IBS", "-c", program, str(self.far / "jobs/code/receive.py"), *self.R.path_of_side], input=b"{}\n", capture_output=True,
                                  env={"HOME": str(self.top / "nodeb")}, timeout=60)
            return done.returncode, done.stdout.decode(), done.stderr.decode()
        (self.far / "eval-long/site.lock").touch(mode=0o600)
        self.assertEqual(said(), (1, "", "refused: odd\n"))
        old = self.far / "nodeb-eval/authority/approvals/.left-run-00001.old"
        for path in (old, old.with_name("left-run-00001")):
            path.mkdir(mode=0o700)
        code, out, wrong = said()
        row = json.loads(out)
        self.assertEqual((code, wrong, row["ok"], row["reason"], row["leftovers"]), (0, "", False, "odd", [old.name + " 没有改回去：换签断在两份都在，要由人看哪份算数"]))

    def on_the_mac(self, command):
        """Mac 问过这一轮以后，实际写下的健康记录。"""
        path = self.mac / "jobs/bookings.json"
        path.unlink(missing_ok=True)
        self.R.VERBS["bookings"] = lambda q: command()
        self.J.bookings()
        return json.loads(path.read_bytes())

    def test_every_number_reaches_the_record_on_the_mac(self):
        """短票、长票各留两份，重算又报很长的错：每个号都在 Mac 的记录里，不被截掉。没有残留时，失败照旧。"""
        def fails():
            with self.on_nodeb():
                import bookings
                with mock.patch.object(bookings, "refresh", mock.Mock(side_effect=RuntimeError("错" * 420))):
                    return self.R.bookings({})
        self.table("e20001")
        with self.assertRaisesRegex(ValueError, "^错{420}$"):
            fails()
        left = [self.far / base / "authority/approvals" / f".left-run-{n}.old" for base, n in (("nodeb-eval", "00001"), ("nodeb-eval", "00002"), ("eval-long", "00003"), ("eval-long", "00004"))]
        for old in left:
            old.mkdir(mode=0o700)
            old.with_name(old.name[1:-4]).mkdir(mode=0o700)
        for command, words in ((fails, "错" * 420), (self.command, "换签没做完，见 leftovers")):
            row = self.on_the_mac(command)
            self.assertEqual((row["ok"], row["reason"], row["leftovers"]), (False, words, [old.name + " 没有改回去：换签断在两份都在，要由人看哪份算数" for old in left]))
            self.assertAlmostEqual(row["again_at"] - row["at"], 30 if command is fails else 180, delta=2)

    def test_bookings_persists_and_clears_closing_state(self):
        since = int(time.time()) - 1200
        first = self.on_the_mac(lambda: {"state": "written", "again_at": int(time.time()) + 180, "closing": {"job-a": since}})
        self.assertEqual((first["ok"], first["closing"]), (True, {"job-a": since}))

        path = self.mac / "jobs/bookings.json"
        def broken(_q):
            raise OSError("ssh down")
        self.R.VERBS["bookings"] = broken
        with mock.patch.object(self.J.time, "time", lambda: first["again_at"] + 5):
            self.J.bookings()
        failed = json.loads(path.read_bytes())
        self.assertEqual((failed["ok"], "ssh down" in failed["reason"], failed["closing"]), (False, True, {"job-a": since}))

        self.R.VERBS["bookings"] = lambda _q: {"state": "written", "again_at": int(time.time()) + 180, "closing": {}}
        with mock.patch.object(self.J.time, "time", lambda: failed["again_at"] + 5):
            self.J.bookings()
        cleared = json.loads(path.read_bytes())
        self.assertEqual((cleared["ok"], cleared["closing"]), (True, {}))

    def test_left_as_it_is_while_somebody_has_stopped_it(self):
        """停令在：有残留，定时恢复和同号签票都不动；没有残留，签票和没有停令时一样。撤掉以后，两条路都照常。"""
        for _ in self.each():
            for stop in ("nodeb-eval/authority/bookings.hold", "nodeb-eval/STOP", "eval-long/STOP", "nodeb/STOP", "transport/STOP"):
                for signing in (False, True):
                    with self.subTest(self.lane, stop=stop, signing=signing):
                        path = self.far / stop
                        self.put(path, {})
                        self.seal(self.second)
                        self.counts(self.second)
                        self.seal(self.first)
                        self.counts(self.first)
                        self.place.rename(self.old)
                        before, words = self.everything(), f"有停令 {stop}，{self.old.name} 原样留着"
                        self.table("e20001")
                        self.assertIn(words, self.reported())
                        self.refused_seal(words)
                        self.assertEqual(self.everything(), before)
                        self.assertIn("cut short", self.four(0)[0])
                        path.unlink()
                        self.table("e20001")
                        if signing:
                            self.seal(self.second)
                        else:
                            self.assertNotIn("ok", self.command())
                        self.counts(self.second if signing else self.first)
                        self.seal(self.first)

    def test_signing_and_the_command_at_the_same_time(self):
        """锁外正在准备 .new 时跑那条命令：只改回 .old。拿着 site.lock 换到一半时跑它：它等着，什么也不碰。"""
        for _ in self.each():
            self.place.rename(self.old)
            real, seen = self.R.publish, []

            def publish(*words):
                self.assertNotIn("ok", self.command())
                seen.append(({path.name for path in self.signed.iterdir()}, {path.name: path.read_bytes() for path in self.new.iterdir()}))
                return real(*words)
            self.table("e20001")
            with mock.patch.object(self.R, "publish", publish):
                self.seal(self.second)
            self.assertEqual(seen, [({self.place.name, self.new.name}, self.second)])
            self.counts(self.second)

            second = []

            def halfway(src, dst):
                if (src, dst) != (self.old, self.new):
                    return
                begun = threading.Event()

                def round_of_its_own():
                    begun.set()
                    second.append(self.R.mend())
                second.append(threading.Thread(target=round_of_its_own))
                second[0].start()
                begun.wait()
                time.sleep(.3)
                self.assertEqual({path.name for path in self.signed.iterdir()}, {self.place.name, self.old.name})
                self.assertEqual(len(second), 1)
            with self.on_nodeb():
                import site_pool
                taken = types.SimpleNamespace(transaction=site_pool.transaction, seat_now=set,
                                              sibling_set=lambda n: {n, n + 12}, exclusive_short_gap=lambda: None)
                with mock.patch.object(self.R, "site_pool", lambda: taken), self.renames(halfway):
                    self.R.seal(dict(run=self.job.run, lane=self.lane, papers={name: text.decode("ascii") for name, text in self.first.items()}))
                    second[0].join(20)
            self.assertEqual(second[1:], [[]])
            self.counts(self.first)

    def make_third(self):
        at = int(time.time()) + 9
        return self.J.short_papers(self.job, at) if self.lane == "short" else self.J.long_papers(self.job, at, self.R.survey({"cpus": self.job.s["resources"]["cpus"]}))


class Budget(Base):
    """测试期总量：NODEB 上那一份程序，用真的目录样子试。"""

    def setUp(self):
        super().setUp()
        for one in (self.far / "lf-site", self.far / "trial-budget.json"):
            subprocess.run(["/bin/rm", "-rf", str(one)], check=True)
        self.addCleanup(lambda: subprocess.run(["/bin/rm", "-rf", str(self.far / "lf-site"), str(self.far / "trial-budget.json")], check=True))
        for one in NAMES:
            sys.modules.pop(one, None)
        code = str(self.far / "eval-long/code")
        path = mock.patch.object(sys, "path", [code, *sys.path])
        path.start()
        self.addCleanup(path.stop)
        self.B = importlib.import_module("trial_budget")

    def ticket(self, run, lane="short", cpus=2, memory_mib=8192, begun=True, over=False):
        self.put(self.far / "jobs/runs" / run / "lane", lane.encode() + b"\n")
        self.put(self.far / "jobs/runs" / run / "spec.json", {"resources": {"cpus": cpus, "memory_mib": memory_mib}})
        base = self.far / ("nodeb-eval" if lane == "short" else "eval-long") / "runs" / run
        base.mkdir()
        if begun:
            self.put(base / "armed.json", {})
        if over:
            self.put(base / "terminal.json", {})

    def seat(self, jobs, at=None):
        self.put(self.far / "lf-site/ledger/dev-occupancy.json", {"schema": "agentinfra.lf-dev-occupancy/1", "generation": GEN, "at": int(time.time()) if at is None else at, "revision": 1, "jobs": jobs})

    def lift(self, until, cpus=8, memory_mib=28672):
        return self.B.main(["lift", "--until", str(until), "--cpus", str(cpus), "--memory-mib", str(memory_mib)])

    def test_temporary_lift_expires_even_if_the_timer_is_lost(self):
        with mock.patch.object(self.B.time, "time", return_value=1000) as clock:
            self.assertEqual(self.lift(999), 2)
            self.assertEqual(self.lift(1000), 2)
            self.assertEqual(self.lift(1090), 0)
            row = self.B.state()
            self.assertEqual((row["limited"], row["ceiling"]), (True, {"cpus": 8, "memory_mib": 28672}))
            self.assertEqual(self.B.main(["lifted"]), 1)                    # no hand-over: that question still gets a no
            self.ticket("first-run-00001", cpus=4, memory_mib=16384)
            self.assertIsNone(self.B.refusal(4, 12288))
            self.assertIn("占着 4 核", self.B.refusal(5, 1024))
            self.assertIn("占着 4 核", self.B.refusal(1, 12289))
            with self.assertRaises(FileExistsError):
                self.lift(1190)
            clock.return_value = 1089.9
            self.assertIsNone(self.B.refusal(4, 12288))
            clock.return_value = 1090                                       # this very moment
            self.assertEqual(self.B.state()["ceiling"], {"cpus": 4, "memory_mib": 16384})
            self.assertIsNotNone(self.B.refusal(1, 256))
            self.assertEqual((self.B.main(["restore"]), self.B.main(["restore"])), (0, 0))
            self.assertEqual(self.B.state()["ceiling"], {"cpus": 4, "memory_mib": 16384})

    def test_a_temporary_lift_without_two_good_numbers_is_none(self):
        """两个数字缺了、读不出、不是正整数、超过这台机器，或记录是旧格式：命令不收；文件里已经这样写着的，一律按 4 核、16 GiB。"""
        path, end = self.far / "trial-budget.json", str(int(time.time()) + 600)
        most = self.B.MOST
        for words in (["--until", end], ["--until", end, "--cpus", "8"], ["--until", end, "--memory-mib", "28672"], ["--cpus", "8", "--memory-mib", "28672"],
                      ["--until", end, "--memory-mib", "28672", "--cpus", "8"], ["--until", end, "--cpus", "8", "--memory-mib", "28672", "more"]):
            self.assertEqual(self.B.main(["lift", *words]), 2, words)
        for cpus, memory in ((0, 28672), (8, 0), (-8, 28672), ("8.0", 28672), ("８", 28672), ("", 28672), ("x", 28672), (8, "28g"), (most[0] + 1, 28672), (8, most[1] + 1)):
            self.assertEqual(self.lift(end, cpus, memory), 2, (cpus, memory))
        self.assertFalse(path.exists())
        good = {"schema": "agent-infra.trial-budget/1", "limited": False, "at": int(time.time()), "until": int(end), "cpus": 8, "memory_mib": 28672}
        self.put(path, good)
        self.assertEqual(self.B.ceiling(), (8, 28672))
        bad = [{**good, name: value} for name in ("cpus", "memory_mib") for value in (None, 0, -1, 8.0, True, "8", [8], 10 ** 9)]
        bad += [{**good, "until": value} for value in (None, True, "soon", 1.5, good["at"])]
        bad += [{**good, "at": value} for value in (good["at"] + 3600, None, 0)] + [{**good, "more": 1}, {**good, "schema": "x"}, {**good, "limited": True}]
        bad += [{name: value for name, value in good.items() if name not in gone} for gone in (("cpus",), ("memory_mib",), ("cpus", "memory_mib"), ("until",), ("at",), ("until", "cpus"))]
        for row in (*bad, [], 7, None, "x"):                                 # the third of the six is how the last version wrote it
            with self.subTest(row):
                self.put(path, row)
                self.assertEqual((self.B.ceiling(), self.B.limited(), self.B.main(["lifted"])), ((4, 16384), True, 1))
                self.assertIsNotNone(self.B.refusal(5, 1024))
                self.assertIsNone(self.B.refusal(4, 16384))
        for raw in (b"", b"{", b"\xff", b"[" * 100000):
            self.put(path, raw)
            self.assertEqual(self.B.ceiling(), (4, 16384))
        self.put(path, good)
        path.chmod(0o666)                                                    # anybody could have written it
        self.assertEqual(self.B.ceiling(), (4, 16384))
        path.chmod(0)
        self.addCleanup(path.chmod, 0o600)
        self.assertEqual(self.B.ceiling(), (4, 16384))

    def test_the_seat_counts_against_the_temporary_ceiling(self):
        light = importlib.import_module("lf_eval_light")
        there = mock.patch.object(light, "GROUP", str(self.far / light.UNIT))
        there.start()
        self.addCleanup(there.stop)
        self.assertEqual(self.lift(int(time.time()) + 600), 0)
        self.seat([{"run": "seat-run-000001", "threads": light.threads(light.CORES)}])
        self.ticket("first-run-00001", cpus=2, memory_mib=6144)
        self.assertIsNone(self.B.refusal(2, 6144))                           # 4 + 2 + 2 cores, 16 + 6 + 6 GiB
        self.assertIn("开发位 占着 4 核、16384 MiB", self.B.refusal(3, 1024))
        self.assertIsNotNone(self.B.refusal(1, 6145))
        self.assertIsNone(self.B.refusal(4, 16384, seat_run="seat-run-000001"))
        self.put(self.far / "lf-site/ledger/dev-occupancy.json", b"{")       # the unit's folder is there, nothing says it is empty: a whole seat
        (self.far / light.UNIT).mkdir()
        self.addCleanup((self.far / light.UNIT).rmdir)
        self.addCleanup((self.far / light.UNIT / "cgroup.events").unlink)
        (self.far / light.UNIT / "cgroup.events").write_text("populated 1\n")
        self.assertIsNotNone(self.B.refusal(3, 1024))

    def test_temporary_lift_applies_to_mac_without_changing_the_allowlist(self):
        self.allow("ALPHA#829")
        big = self.spec(resources={"cpus":1,"memory_mib":17000,"disk_mib":1024,"minutes":10})
        self.assertEqual(self.J.check(big)["state"], "unsupported")
        self.B.main(["lift"])
        self.assertEqual(self.J.check(big)["state"], "supported")
        self.assertIn("测试期，请走原入口", self.J.check(big)["gaps"])
        self.B.main(["restore"])
        self.assertEqual(self.J.check(big)["state"], "unsupported")
        self.assertEqual(self.lift(int(time.time()) + 600, 8, 16999), 0)
        self.assertIn("NODEB 8 cpus and 16999 MiB together", str(self.J.check(big)["gaps"]))
        self.B.main(["restore"])
        self.assertEqual(self.lift(int(time.time()) + 600, 8, 17000), 0)
        self.assertEqual(self.J.check(big)["state"], "supported")
        self.assertIn("测试期，请走原入口", self.J.check(big)["gaps"])

    def test_what_is_open_counts_and_what_has_ended_does_not(self):
        self.ticket("first-run-00001", over=True)
        self.ticket("second-run-0001", "long", begun=False)
        self.assertEqual((self.B.state()["used"], self.B.refusal(4, 16384)), ([], None))
        self.ticket("third-run-00001", "long")
        self.assertIsNone(self.B.refusal(2, 8192))
        self.assertIn("third-run-00001 占着 2 核", self.B.refusal(3, 1024))
        self.assertIn("等待归还", self.B.refusal(1, 8193))
        self.assertIsNone(self.B.refusal(2, 8192, run="third-run-00001"))
        self.assertIsNotNone(self.B.refusal(4, 16384))

    def test_an_open_seat_leaves_no_room(self):
        light = importlib.import_module("lf_eval_light")
        there = mock.patch.object(light, "GROUP", str(self.far / light.UNIT))       # no unit there: nothing is alive
        there.start()
        self.addCleanup(there.stop)
        self.seat([])
        self.assertIsNone(self.B.refusal(4, 16384))
        self.seat([{"run": "seat-run-000001", "threads": light.threads(light.CORES)}])
        self.assertEqual([(row["cpus"], row["memory_mib"]) for row in self.B.state()["used"]], [(4, 16384)])
        self.ticket("first-run-00001", begun=False)
        self.assertIn("开发位 占着 4 核、16384 MiB", self.B.refusal(1, 256, run="first-run-00001"))
        self.assertIsNone(self.B.refusal(1, 256, run="named-eval-0001"))
        self.assertIsNone(self.B.refusal(4, 16384, seat_run="seat-run-000001"))
        self.assertIsNotNone(self.B.refusal(4, 16384, seat_run="different-seat"))
        self.ticket("other-eval-run1", cpus=1)
        self.assertIsNotNone(self.B.refusal(4, 16384, seat_run="seat-run-000001"))
        self.ticket("seat-run-000001", begun=False)
        self.assertIn("开发位", self.B.refusal(1, 256, run="seat-run-000001"))

    def test_named_eval_tickets_are_neither_limited_nor_counted(self):
        run = self.far / "eval-long/runs/item-of-eval-01"
        self.put(run / "armed.json", {})
        self.assertIsNone(self.B.refusal(4, 16384))
        self.put(self.far / "jobs/runs/broken-run-0001/lane", b"short\n")
        self.put(self.far / "nodeb-eval/runs/broken-run-0001/armed.json", {})
        self.assertIn("读不出", self.B.refusal(1, 256))
        self.assertIsNone(self.B.refusal(4, 16384, run="item-of-eval-01"))
        self.put(self.far / "jobs/runs/broken-run-0001/spec.json", {"resources": {"cpus": 1, "memory_mib": 256}})
        self.assertIsNone(self.B.refusal(1, 256))
        (self.far / "jobs/runs/broken-run-0001/lane").unlink()
        self.assertIn("读不出", self.B.refusal(1, 256))

    def test_a_folder_that_cannot_be_looked_into_is_not_an_empty_one(self):
        self.ticket("first-run-00001")
        self.assertIsNone(self.B.refusal(4, 16384, run="item-of-eval-01"))
        for folder in (self.far / "jobs/runs", self.far / "jobs", self.far / "nodeb-eval/runs/first-run-00001"):
            with self.subTest(folder.name):
                mode = folder.stat().st_mode & 0o777
                self.addCleanup(folder.chmod, mode)
                folder.chmod(0)
                self.assertIn("读不出", self.B.refusal(1, 256))
                self.assertIn("读不出", self.B.refusal(1, 256, run="other-run-00001" if folder.name == "jobs" else "first-run-00001"))
                folder.chmod(mode)

    def test_whether_a_run_was_used_is_read_or_refused(self):
        sys.path.insert(0, str(self.far / "jobs/code"))         # setUp puts the old path back
        receive = importlib.import_module("receive")
        for lane, folder, left in (("short", "nodeb-eval/runs", "first-run-00001.unused-1"), ("long", "eval-long/runs", "first-run-00001/armed.json")):
            with self.subTest(lane):
                runs = self.far / folder
                self.assertFalse(receive.used("first-run-00001", lane))
                self.put(runs / left, {})
                self.assertTrue(receive.used("first-run-00001", lane))
                mode = runs.stat().st_mode & 0o777
                self.addCleanup(runs.chmod, mode)
                runs.chmod(0o300)
                self.assertRaises(OSError, receive.used, "first-run-00001", lane)
                runs.chmod(mode)

    def test_after_the_hand_over_there_is_no_limit(self):
        self.ticket("first-run-00001", cpus=4)
        self.assertEqual(self.B.main(["lifted"]), 1)
        self.assertEqual((self.B.main(["lift"]), self.B.main(["lift"]), self.B.main(["lifted"])), (0, 0, 0))
        self.assertIsNone(self.B.refusal(4, 16384))
        self.assertEqual((self.B.main(["restore"]), self.B.main(["restore"]), self.B.main(["lifted"])), (0, 0, 1))
        self.put(self.far / "trial-budget.json", {"limited": False})
        self.assertIsNotNone(self.B.refusal(4, 16384))


class Together(Base):
    def test_temporary_lift_also_reaches_the_combined_mac_check(self):
        self.allow(KEY, "ALPHA#829")
        self.J.submit(self.spec(resources={"cpus":3,"memory_mib":2048,"disk_mib":1024,"minutes":10}))
        self.J.submit(self.long_spec(key="ALPHA#829", run="example-run-0002"))
        first, second = self.J.Job("example-run-0001"), self.J.Job("example-run-0002")
        self.assertEqual(self.J.step(first)["state"], "held")
        with self.assertRaises(self.J.Later):
            self.J.beside(second)
        path = self.far / "trial-budget.json"
        now, both = int(time.time()), [sum(one.s["resources"][name] for one in (first, second)) for name in ("cpus", "memory_mib")]
        row = {"schema":"agent-infra.trial-budget/1","limited":False,"at":now}
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        for more, passes in ((dict(until=now + 600, cpus=both[0], memory_mib=both[1]), True), (dict(until=now + 600, cpus=both[0] - 1, memory_mib=both[1]), False),
                             (dict(until=now + 600), False), ({}, True)):
            with self.subTest(more):
                self.put(path, {**row, **more})
                if passes:
                    self.J.beside(second)
                else:
                    self.assertRaises(self.J.Later, self.J.beside, second)

    def test_a_second_ticket_waits_until_the_first_is_back(self):
        self.allow(KEY, "ALPHA#829")
        self.J.submit(self.spec(resources={"cpus": 3, "memory_mib": 2048, "disk_mib": 1024, "minutes": 10}))
        self.J.submit(self.long_spec(key="ALPHA#829", run="example-run-0002"))
        first, second = self.J.Job("example-run-0001"), self.J.Job("example-run-0002")
        self.assertEqual(self.J.step(first)["state"], "held", first.state())
        self.assertIn("等待归还：example-run-0001", self.J.step(second)["reason"])
        first.note("returned", None)
        self.assertEqual(self.J.step(second)["state"], "held", second.state())


class LoginWaits(Base):
    """NODEB 的登录在等主人：NODEB 的作业等着，Mac 的作业照常开始和收尾。ssh 是替身程序，真的起进程。"""

    def setUp(self):
        super().setUp()
        self.runs = {name: "example-run-000%d" % number for number, name in enumerate(("short", "long", "mac"), 1)}
        self.allow(*(name + "#1" for name in self.runs))
        folder = tempfile.TemporaryDirectory(dir=os.path.realpath("/tmp"))
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        (self.home / "ssh").write_text(SSH)
        (self.home / "ssh").chmod(0o700)
        self.how("waits")
        self.J.SSH = tuple("-oControlPath=" + str(self.home / "mux") if word.startswith("-oControlPath=") else word for word in self.J.SSH)
        real = subprocess.run
        run = lambda args, *more, **named: real([str(self.home / "ssh"), *args[1:]] if args[0] == "/usr/bin/ssh" else args, *more, **named)
        dial = self.J.dial
        for one in (mock.patch.object(subprocess, "run", run), mock.patch.object(self.J, "dial", lambda ssh, seconds=None: dial(ssh, .6))):
            one.start()
            self.addCleanup(one.stop)
        self.J.far = lambda *words, **named: (self.J.connect(), self.reach(*words, **named))[1]
        self.wait = self.mac / "jobs/login-wait.json"
        self.addCleanup(self.wait.unlink, missing_ok=True)
        self.wait.unlink(missing_ok=True)

    def how(self, word):
        (self.home / "how").write_text(word)

    def logins(self):
        path = self.home / "calls"
        return path.read_text().count('"login"') if path.exists() else 0

    def took(self, name, **changes):
        """登录还好的时候交的单，收下以后登录才卡住。"""
        self.how("passes")
        job = Damaged.take(self, name, **changes)
        self.how("waits")
        for one in (self.home / "mux", self.home / "calls", self.wait):
            one.unlink(missing_ok=True)
        self.calls.clear()
        return job

    def later(self):
        """间隔过去了。"""
        self.wait.unlink(missing_ok=True)
        self.J.store(self.wait, {"at": 1})

    def round(self):
        """后台走一轮。只换这个程序自己的 sleep，起 ssh 的那部分照常计时。"""
        (self.short / "drive.lock").touch()
        own = types.SimpleNamespace(**{name: getattr(time, name) for name in ("time", "monotonic", "strftime", "gmtime")}, sleep=mock.Mock(side_effect=InterruptedError))
        with mock.patch.object(self.J, "time", own), contextlib.suppress(InterruptedError):
            self.J.work()

    def mac_job(self):
        job = Damaged.take(self, "mac", environment="mac-linux-python3", node="Mac", resources={"cpus": 1, "memory_mib": 512, "disk_mib": 512, "minutes": 5})
        self.J.node = lambda verb, raw, *more: self.calls.append("node " + verb) or {"state": "running", "gaps": [], "job": "c1"}
        return job

    def test_the_mac_goes_on_and_nothing_begins_twice(self):
        short, long, mac = self.took("short", resources={"cpus": 1, "memory_mib": 512, "disk_mib": 512, "minutes": 5}), self.took("long"), self.mac_job()
        begun = time.monotonic()
        self.round()
        self.assertLess(time.monotonic() - begun, 10)
        self.assertEqual([job.state()["state"] for job in (short, long, mac)], ["waiting", "waiting", "running"])
        self.assertEqual([job.state()["reason"] for job in (short, long)], [self.J.LOGIN] * 2)
        self.assertEqual((self.calls, self.logins()), (["node submit"], 1))
        for _ in range(3):
            self.J.step(short), self.J.step(long)
        self.assertEqual(self.logins(), 1)          # 间隔没到，不再连
        self.how("passes")
        self.later()
        for job in (short, long, short, long):
            self.J.step(job)
        self.assertEqual([job.state()["state"] for job in (short, long)], ["running", "held"], (short.state(), long.state()))
        self.assertEqual([self.calls.count(one) for one in ("entry submit", "operator submit", "node submit")], [1, 1, 1])
        self.assertFalse(self.wait.exists())

    def test_a_short_job_that_cannot_be_collected_holds_back_no_start_on_the_mac(self):
        self.how("passes")
        short = Damaged.take(self, "short", resources={"cpus": 1, "memory_mib": 512, "disk_mib": 512, "minutes": 5})
        self.J.step(short), self.J.step(short)
        self.assertEqual(short.state()["state"], "running")
        (self.home / "mux").unlink()
        mac, asked, tool = self.mac_job(), [], self.J.tool
        self.J.entry = self.real.entry
        self.J.tool = lambda path, *words, **more: (asked.append(words[0]), (1, None, "TimeoutExpired"))[1] if path.name == "entry.py" else tool(path, *words, **more)
        self.how("waits")
        self.calls.clear()
        self.round()
        self.assertEqual((mac.state()["state"], short.state()["state"], short.state()["reason"]), ("running", "running", self.J.LOGIN))
        self.assertEqual((asked, self.calls), (["drive"], ["node submit"]))
        self.round()
        self.assertEqual(asked, ["drive"])          # 登录没过，不再去等它的 40 秒
        self.how("passes")
        self.later()
        self.J.entry = self.entry
        self.J.step(short)
        self.assertEqual((short.state()["state"], short.state().get("reason"), self.calls.count("entry submit")), ("running", None, 0))

    def test_a_released_job_is_still_started_in_its_45_seconds(self):
        self.how("passes")
        short = Damaged.take(self, "short", resources={"cpus": 1, "memory_mib": 512, "disk_mib": 512, "minutes": 5})
        self.J.step(short)
        folder = self.short / "runs" / short.run
        self.put(folder / "release-intent.json", {"ticket": {"starts_by": int(time.time()) + 45}})
        self.J.store(self.wait, {"at": int(time.time())})
        self.calls.clear()
        self.J.step(short)
        self.assertEqual(self.calls, ["entry drive"])

    def test_a_new_job_is_refused_and_keeps_its_key(self):
        """余量读不到就不收：写明在等登录，业务键没用掉，登录恢复后同一份再交就收。"""
        raw = self.spec(key="short#1", run=self.runs["short"])
        with self.assertRaisesRegex(self.J.S.Refused, "没有收下.*Tailscale 点一次$"):
            self.J.submit(raw)
        self.assertEqual([*(self.mac / "jobs/keys").iterdir(), *(self.mac / "jobs/runs").iterdir()], [])
        seen = self.J.check(raw)
        self.assertEqual((seen["room_now"], seen["gaps"], self.logins()), (None, [self.J.WAITS], 1))
        self.how("passes")
        self.later()
        self.assertEqual(self.J.submit(raw)["state"], "waiting")

    def test_a_real_failure_is_told_as_it_was(self):
        short = self.took("short")
        for word in ("refused", "silent"):
            self.how(word)
            self.assertIn("NODEB cannot be reached", self.J.step(short)["reason"])
            self.assertFalse(self.wait.exists())

    def test_the_question_goes_over_the_connection_that_was_logged_in(self):
        self.how("waits")
        with self.assertRaisesRegex(self.J.Later, "Tailscale"):
            self.real.far(["survey"], b"{}")
        self.how("passes")
        self.later()
        self.assertEqual(self.real.far(["survey"], b"{}"), b"{}")
        self.assertEqual([json.loads(line)[0] for line in (self.home / "calls").read_text().splitlines()], ["login", "login", "login", "asked"])


class Damaged(Base):
    """一张读不出的单子只停新增，旁边在途的都要走完。"""

    def setUp(self):
        super().setUp()
        self.runs = {name: "example-run-000%d" % number for number, name in enumerate(("short", "long", "mac", "bad", "new", "bad-end"), 1)}
        self.allow(*(name + "#1" for name in self.runs))
        self.told = []
        clean = lambda: subprocess.run(["/bin/rm", "-rf", str(self.mac / "usage-receipts-v1"), str(self.mac / "jobs/attention.json")], check=True)
        clean()
        self.addCleanup(clean)

    def take(self, name, **changes):
        raw = self.long_spec(key=name + "#1", run=self.runs[name], **changes) if name == "long" else self.spec(key=name + "#1", run=self.runs[name], **changes)
        with mock.patch.object(self.J, "node", lambda verb, raw, *more: {"state": "waiting", "gaps": []}):
            self.J.submit(raw)
        return self.J.Job(self.runs[name])

    def spoil(self, name, file, raw=b"{"):
        path = self.mac / "jobs/runs" / self.runs[name] / file
        path.unlink(missing_ok=True)
        path.write_bytes(raw)

    def under_way(self):
        small = {"cpus": 1, "memory_mib": 512, "disk_mib": 512, "minutes": 5}
        short, long = self.take("short", resources=small), self.take("long")
        self.J.step(short)
        self.J.step(long)
        self.assertEqual((short.state()["state"], long.state()["state"]), ("held", "held"), long.state())
        Long.end(self, long)
        self.R.VERBS["accept"] = lambda q: self.R.state({"run": q["run"], "lane": "long"})
        mac = self.take("mac", environment="mac-linux-python3", node="Mac", resources=small)
        mac.note("running", None, checked=0)
        self.J.store(mac.path / "handed.json", {"at": 1})
        self.J.node = lambda verb, raw, *more: self.calls.append("node " + verb) or {"state": "returned", "gaps": [], "job": "c1", "outputs": [], "folder": "/example"}
        return short, long, mac

    def rounds(self, count):
        """后台走 count 轮。"""
        (self.short / "drive.lock").touch()
        with mock.patch.object(self.J.time, "sleep", side_effect=[None] * (count - 1) + [InterruptedError]):
            try:
                self.J.work()
            except InterruptedError:
                pass

    def alarms(self):
        self.put(self.mac / "usage-receipts-v1/code/usage_receipt.py", b"")
        real = self.J.tool
        self.J.tool = lambda path, *words, data=b"", **more: (self.told.append(json.loads(data)) if words == ("alert",) else None, (0, None, ""))[1] if path == self.J.RECEIPTS else real(path, *words, data=data, **more)

    def test_the_others_are_carried_to_their_end(self):
        for file, raw in (("job.json", b"{"), ("state.json", b"[]"), ("state.json", b"\xff")):
            with self.subTest(file, raw=raw):
                self.setUp()
                self.alarms()
                short, long, mac = self.under_way()
                self.take("bad")
                self.spoil("bad", file, raw)
                new = self.take("new")
                self.rounds(1)
                self.assertEqual([job.state()["state"] for job in (short, long, mac)], ["running", "returned", "returned"], long.state())
                Short.finish(self, short)
                self.rounds(2)
                self.assertEqual(short.state()["state"], "returned", short.state())
                self.assertEqual((new.state()["state"], self.calls.count("entry submit")), ("waiting", 1))
                self.assertIn(self.runs["bad"], new.state()["reason"])
                self.assertEqual([(row["name"], row["site"], row["state"]) for row in self.told], [("GenericJobUnreadable", self.runs["bad"], "firing")])
                self.assertTrue(json.loads((self.mac / "jobs/attention.json").read_bytes())[self.runs["bad"]]["stops_new_starts"])

    def test_nothing_new_begins_on_either_side_while_one_is_unknown(self):
        self.take("bad")
        self.spoil("bad", "job.json")
        new, mac = self.take("new"), self.take("mac", environment="mac-linux-python3", node="Mac", resources={"cpus": 1, "memory_mib": 512, "disk_mib": 512, "minutes": 5})
        self.J.node = lambda verb, raw, *more: self.calls.append("node " + verb) or {"state": "waiting", "gaps": ["this run was never submitted here"]}
        self.calls.clear()
        for job in (new, mac):
            self.assertIn("先不开新单", self.J.step(job)["reason"])
        self.J.store(mac.path / "handed.json", {"at": 1})
        self.assertIn("先不开新单", self.J.step(mac)["reason"])
        self.assertEqual(self.calls, ["node status"])
        self.assertEqual(self.J.cancel(new)["state"], "cancelled")

    def test_a_damaged_job_that_has_ended_stops_nothing(self):
        self.take("bad-end").note("returned", None)
        self.spoil("bad-end", "job.json")
        new = self.take("new")
        self.rounds(1)
        self.assertEqual(new.state()["state"], "held", new.state())
        self.assertIn(self.runs["bad-end"], json.loads((self.mac / "jobs/attention.json").read_bytes()))

    def test_an_unexpected_error_in_one_does_not_reach_the_others(self):
        short, long, mac = self.under_way()
        new, real = self.take("new"), self.J.step

        def step(job):
            if job.run == short.run:
                raise AttributeError("unexpected")
            return real(job)
        self.J.step = step
        self.rounds(1)
        self.assertEqual([job.state()["state"] for job in (short, long, mac, new)], ["held", "returned", "returned", "waiting"])

    def test_a_released_job_starts_in_time_beside_slow_work(self):
        """放行后只有 45 秒，旁边的长单取回要 10 分钟，每条告警 10 秒，Mac 每问一次 1 分钟。"""
        self.alarms()
        clock, starts, begun_at, locks = [time.time()], [], [], []
        short, long, mac = self.under_way()
        self.take("bad").note("returned", None)
        self.take("bad-end").note("returned", None)
        for name in ("bad", "bad-end"):
            self.spoil(name, "job.json")
        folder = self.short / "runs" / short.run
        real_back, real_tool, real_node, real_lock = self.J.give_back, self.J.tool, self.J.node, self.J.drive_lock

        def slow(seconds, call):
            def run(*words, **more):
                locks.append(held())
                clock[0] += seconds
                return call(*words, **more)
            return run

        def held():
            fd = real_lock()
            if fd is None:
                return True
            os.close(fd)
            return False

        def drive(verb, run):
            self.assertEqual((verb, run), ("drive", short.run))
            native = {"globaljobid": "submit@submit#90.0#1"}
            if not (folder / "release-intent.json").exists():
                self.put(folder / "release-intent.json", {"ticket": {"starts_by": int(clock[0]) + 45}})
                return {"state": "queued", "native": native}
            clock[0] += 3
            if not (folder / "payload-started.json").exists():
                begun_at.append(clock[0])
                if len(begun_at) == 3:              # the queue needs a few looks until it says Running
                    self.assertLess(clock[0], json.loads((folder / "release-intent.json").read_bytes())["ticket"]["starts_by"])
                    starts.append(run)
                    self.put(folder / "payload-started.json", {"at": 1})
            return {"state": "running" if starts else "idle", "native": native}
        self.J.give_back = lambda job: (slow(600, real_back) if job.run == long.run else real_back)(job)
        self.J.tool, self.J.node, self.J.entry = slow(10, real_tool), slow(60, real_node), drive
        (self.short / "drive.lock").touch()
        turns = []

        def sleep(seconds):
            clock[0] += seconds
            turns.append(seconds)
            if len(turns) >= 12:
                raise InterruptedError
        with mock.patch.object(self.J.time, "time", side_effect=lambda: clock[0]), mock.patch.object(self.J.time, "sleep", side_effect=sleep), self.assertRaises(InterruptedError):
            self.J.work()
        self.assertEqual((starts, short.state()["state"]), ([short.run], "running"))
        self.assertEqual((long.state()["state"], mac.state()["state"], len(self.told)), ("returned", "returned", 2))
        self.assertEqual(set(locks), {False})       # the lock of the short lane was free during everything slow

    def test_a_folder_that_cannot_be_looked_into_holds_back_no_other(self):
        short, long, mac = self.under_way()
        new, native = self.take("new"), self.short / "runs" / short.run
        native.chmod(0)
        self.addCleanup(native.chmod, 0o700)
        self.assertFalse(self.J.starting(short))
        self.rounds(2)
        self.assertEqual([job.state()["state"] for job in (short, long, mac, new)], ["held", "returned", "returned", "waiting"])
        self.assertIn("Permission", json.loads((self.mac / "jobs/attention.json").read_bytes())[short.run]["reason"])

    def test_the_time_for_the_start_ends(self):
        job = self.take("short")
        folder = self.short / "runs" / job.run
        self.assertFalse(self.J.starting(job))
        self.put(folder / "release-intent.json", {"ticket": {"starts_by": int(time.time()) + 45}})
        self.assertTrue(self.J.starting(job))
        with mock.patch.object(self.J.time, "time", return_value=time.time() + 46):
            self.assertFalse(self.J.starting(job))
        self.put(folder / "release-intent.json", b"{")
        self.assertTrue(self.J.starting(job))
        self.put(folder / "payload-started.json", {})
        self.assertFalse(self.J.starting(job))

    def test_the_steward_hears_of_it_once_and_of_its_end_once(self):
        self.alarms()
        now = time.time()
        for after, broken in ((0, True), (70, True), (140, False), (200, True), (300, False), (1000, False), (1100, False), (1200, True)):
            with mock.patch.object(self.J.time, "time", return_value=now + after):
                self.J.alarm({"example-run-0004": ("why", False)} if broken else {})
        self.assertEqual([row["state"] for row in self.told], ["firing", "resolved", "firing"])
        self.assertEqual(self.told[0]["started_at"], self.told[1]["started_at"])


class SeatAlarms(Base):
    """Mac 开发位那个程序可能自己停了，所以由这一头看它留下的文件来报。"""
    def setUp(self):
        super().setUp()
        self.told = []
        self.state, self.book = self.mac / "dev-slot-mac/state", self.top / "book"
        for folder in (self.state, self.book):
            subprocess.run(["/bin/rm", "-rf", str(folder)], check=True)
            folder.mkdir(parents=True)
        where = self.mac / "jobs/code/mac/settings.json"
        self.put(where, {**json.loads(where.read_bytes()), "state": str(self.book)})
        Damaged.alarms(self)
        self.borrowed(True)

    def borrowed(self, yes):
        self.put(self.book / "ledger.json", {"schema": "agent-infra.mac-ledger/1", "rows": {"ai-job-x": {"kind": "job"}, "team-alpha-local": {"kind": "dev-slot"}} if yes else {}})

    def said(self):
        """跑一轮后台，返回新送出去的告警。"""
        self.told.clear()
        self.J.work()
        return [(row["name"], row["site"], row["state"]) for row in self.told]

    def test_a_gate_that_is_not_renewed_any_more(self):
        now = int(time.time())
        for text, busy, alarm in ((str(now - 50), True, False), (str(now - 300), False, False), ("0", True, False), (str(now - 70), True, True)):
            (self.state / "shut").write_text(text)
            self.borrowed(busy)
            self.assertEqual(self.said(), [("MacGateNotRenewed", "Mac", "firing")] if alarm else [], text)
        self.assertEqual(self.said(), [])                       # 说一次就够
        path = self.mac / "jobs/seat-attention.json"
        rows = json.loads(path.read_bytes())
        self.assertIn("60 seconds", rows["MacGateNotRenewed"]["reason"])
        (self.state / "shut").unlink()
        self.put(path, {"MacGateNotRenewed": {**rows["MacGateNotRenewed"], "seen": now - 700, "tried": 0}})
        self.assertEqual(self.said(), [("MacGateNotRenewed", "Mac", "resolved")])

    def test_what_cannot_be_read_is_told_as_well(self):
        now = int(time.time())
        (self.state / "shut").write_text("odd")
        self.assertEqual(self.said(), [("MacGateNotRenewed", "Mac", "firing")])
        (self.state / "shut").write_text(str(now))
        (self.state / "unclear").write_text("%d words" % (now - 100))
        self.assertEqual(self.said(), [])
        (self.state / "unclear").write_text("%d words" % (now - 200))
        self.assertEqual(self.said(), [("MacGeneralJobsCannotBeSeen", "Mac", "firing")])

    def test_a_gate_that_somebody_else_has_shut(self):
        now = int(time.time())
        for text, alarm in ((str(now - 100), False), (str(now - 200), True), ("odd", True)):
            (self.mac / "jobs/seat-attention.json").unlink(missing_ok=True)
            (self.state / "foreign").write_text(text)
            self.assertEqual(self.said(), [("MacGateShutByAnother", "Mac", "firing")] if alarm else [], text)

    def test_an_odd_record_is_told_and_never_stops_the_jobs(self):
        now = int(time.time())
        good = {"phase": "handed-over", "version": 3, "written_at": now, "taken": True, "since": now}
        listed, rounds = self.J.listed, []
        with mock.patch.object(self.J, "listed", lambda: rounds.append(1) or listed()):
            for odd in ({**good, "written_at": None}, {**good, "since": None, "taken": False}, {**good, "taken": "yes"}, {**good, "phase": ["x"]}, [], None, {}):
                with self.subTest(odd=odd):
                    (self.mac / "jobs/seat-attention.json").unlink(missing_ok=True)
                    self.put(self.state / "copied.json", odd)
                    self.assertEqual(self.said(), [("NODEBDidNotHearOfTheWayBack", "NODEB", "firing")])
            self.assertEqual(len(rounds), 7)
            (self.mac / "jobs/seat-attention.json").unlink(missing_ok=True)
            with mock.patch.object(self.J, "seat_troubles", side_effect=RuntimeError("odd")):
                self.assertEqual(self.said(), [("MacSeatCannotBeSeen", "Mac", "firing")])
            self.assertEqual(len(rounds), 8)

    def test_a_copy_that_does_not_arrive(self):
        now = int(time.time())
        row = {"schema": "agent-infra.phase-copy/1", "phase": "handed-over", "version": 3, "written_at": now - 800, "taken": True, "since": now - 800}
        for change, name in (({}, None), ({"written_at": now - 950}, "NODEBSeatWaitsForSwitchCopy"), ({"taken": False, "since": now - 500}, None),
                             ({"taken": False, "since": now - 700}, "NODEBSeatWaitsForSwitchCopy"), ({"phase": "returning", "written_at": now - 9000}, None),
                             ({"phase": "returning", "taken": False, "since": now - 700}, "NODEBDidNotHearOfTheWayBack")):
            (self.mac / "jobs/seat-attention.json").unlink(missing_ok=True)
            self.put(self.state / "copied.json", {**row, **change})
            self.assertEqual(self.said(), [(name, "NODEB", "firing")] if name else [], change)


class Setup(Base):
    def test_policy_goes_in_and_out_and_keeps_what_others_added(self):
        for side, module in self.setups.items():
            path, pin = module.files()[1]
            module.policy(True)
            module.policy_state(True)
            row = json.loads(path.read_bytes())
            row["grants"]["a-later-run-001"] = "1" * 64
            self.put(path, row, pin)
            module.policy_state(True)
            module.policy(False)
            module.policy(False)
            module.policy_state(False)
            left = json.loads(path.read_bytes())
            self.assertEqual((sorted(left["grants"]), left["workflows"], left["eval_identities"]), (["a-later-run-001", "some-older-run-1"], {}, ["eval-desk"]), side)

    def test_original_bytes_come_back(self):
        module = self.setups["mac"]
        path, pin = module.files()[0]
        before = path.with_name(path.name + ".before-generic").read_bytes()
        module.policy(False)
        self.assertEqual((path.read_bytes(), pin.read_text().strip()), (before, hashlib.sha256(before).hexdigest()))

    def test_a_policy_that_does_not_match_its_digest_is_left_alone(self):
        module = self.setups["nodeb"]
        path, pin = module.files()[0]
        self.put(pin, b"2" * 64)
        raw = path.read_bytes()
        with self.assertRaises(SystemExit):
            module.policy(True)
        self.assertEqual(path.read_bytes(), raw)

    def test_a_change_broken_off_between_its_renames_is_finished(self):
        module = self.setups["mac"]
        path, pin = module.files()[1]
        self.put(pin, hashlib.sha256(path.with_name(path.name + ".before-generic").read_bytes()).hexdigest().encode())
        module.policy(True)
        module.policy_state(True)

    def test_nothing_is_taken_away_under_a_running_job(self):
        self.J.submit(self.spec())
        job = self.J.Job("example-run-0001")
        self.setups["mac"].idle()
        self.J.step(job)
        (self.far / "nodeb-eval/runs" / job.run).mkdir()
        self.put(self.far / "nodeb-eval/runs" / job.run / "job.json", {})
        for module in self.setups.values():
            with self.assertRaises(SystemExit) as seen:
                module.policy(False)
            self.assertIn(job.run, str(seen.exception))
            module.policy_state(True)


class Dropped(Base):
    """integration.phase drop 和真的提交程序：同一把 submit.lock，同一份登记。开发位的票账是替身，没有席位。"""

    def setUp(self):
        super().setUp()
        self.allow(KEY, "ALPHA#304")
        for name, value in (("STATE", self.mac / "phase.json"), ("seat_ctl", lambda word: subprocess.CompletedProcess([], 0, '{"open": [], "prepared": null}', ""))):
            patch = mock.patch.object(switch, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def drop(self, key=KEY):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as said:
            code = switch.main(["drop", key])
        return code, said.getvalue()

    def stays(self, run="example-run-0001", word=""):
        code, said = self.drop()
        self.assertEqual((code, said.count(run), word in said), (2, 1, True), said)
        self.assertIn(KEY, switch.stored()["allow"])

    def test_the_dropped_key_is_refused_and_the_other_one_is_not(self):
        self.assertEqual(self.drop(), (0, ""))
        with self.assertRaises(self.J.S.Refused) as seen:
            self.J.submit(self.spec())
        self.assertIn("请走原入口", str(seen.exception))
        self.assertEqual((list((self.mac / "jobs/keys").iterdir()), list((self.mac / "jobs/runs").iterdir())), ([], []))
        self.assertEqual(self.J.submit(self.spec("ALPHA#304"))["state"], "waiting")

    def test_a_submission_that_comes_first(self):
        """它核过名单、还没登记，这时来撤：撤不成。它登记完了再撤：看得到它。"""
        real, seen = self.J.room, []
        with mock.patch.object(self.J, "room", lambda *words: seen.append(self.drop()) or real(*words)):
            self.assertEqual(self.J.submit(self.spec())["state"], "waiting")
        self.assertEqual((seen[0][0], "正有一张单在交" in seen[0][1]), (2, True))
        self.stays(word="waiting")

    def test_a_submission_that_comes_while_the_key_is_dropped(self):
        """在途已经核过、名单还没改，这时来交：等名单改完再核，被拒，什么都不留下。"""
        real, told = switch.under_way, []

        def submit():
            try:
                told.append(self.J.submit(self.spec()))
            except self.J.S.Refused as why:
                told.append(str(why))
        one = threading.Thread(target=submit)

        def under_way(key):
            found = real(key)
            one.start()
            one.join(1)
            self.assertEqual((one.is_alive(), told), (True, []))
            return found
        with mock.patch.object(switch, "under_way", under_way):
            self.assertEqual(self.drop(), (0, ""))
        one.join(20)
        self.assertIn("请走原入口", told[0])
        self.assertEqual((list((self.mac / "jobs/keys").iterdir()), list((self.mac / "jobs/runs").iterdir())), ([], []))

    def test_a_short_job_from_its_key_to_its_end(self):
        with mock.patch.object(self.J, "take_in", side_effect=OSError("power")), self.assertRaises(OSError):
            self.J.submit(self.spec())
        self.stays(word="还没收完")
        self.J.submit(self.spec())
        job = self.J.Job("example-run-0001")
        for state in ("held", "running"):
            self.assertEqual(self.J.step(job)["state"], state)
            self.stays(word=state)
        Short.finish(self, job)
        self.stays(word="running")                  # NODEB 收了，文件还没取回
        self.assertEqual(self.J.step(job)["state"], "returned", job.state())
        self.assertEqual(self.drop(), (0, ""))

    def test_a_long_job_from_its_key_to_its_end(self):
        job = Long.go(self)
        self.stays(word="held")
        Long.end(self, job, "failed")
        self.stays()
        self.assertEqual(self.J.step(job)["state"], "failed")
        self.assertEqual(self.drop(), (0, ""))

    def test_a_job_that_was_cancelled_before_its_start(self):
        self.J.submit(self.spec())
        self.assertEqual(self.J.cancel(self.J.Job("example-run-0001"))["state"], "cancelled")
        self.assertEqual(self.drop(), (0, ""))


class Manifest(unittest.TestCase):
    def test_the_switch_and_steps_are_registered_in_example_site(self):
        steps = json.loads((SITE_DIR / "install-steps.json").read_text(encoding="utf-8"))["steps"]
        ids = [step["id"] for step in steps]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("item05-files", ids)
        self.assertIn("item05-mac-ready", ids)
        for step in steps:
            if step["phase"] != "files":
                self.assertTrue(all(step[name] and all(type(word) is str and word for word in step[name]) for name in ("before", "apply", "verify", "undo", "restored")), step["id"])

    def test_the_example_is_a_valid_specification(self):
        spec_path = RUNTIME_DIR / "resident/jobs/spec.py"
        if not spec_path.exists():
            self.skipTest("runtime/resident/jobs/spec.py is not in this branch yet")
        loader = importlib.util.spec_from_file_location("spec_of_example", spec_path)
        spec = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(spec)
        spec.parse((SITE_DIR / "resident/jobs/example.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
