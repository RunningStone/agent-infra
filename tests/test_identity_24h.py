"""24 小时凭据：什么时候换、换不成怎么办、各处的上限是不是同一个数。用真的续期循环和真的时刻表，签发、切换、登录和时钟是替身，不连任何机器。"""
import ast
from tests.runtime_fixture import CONSTANTS, RUNTIME
import json
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

RESIDENT = RUNTIME / "resident"
IDENTITY = RUNTIME / "identity"
DAY = 1798502400                                    # 2026-12-29 00:00 UTC
GO, OTHER = "msg_" + "a" * 12, "msg_" + "b" * 12
FAKED = ("contract", "renewal_clock", "carry_hooks", "admission_fence", "cut_adapter", "rebind_callback", "resident_hot", "stage_probe",
         "long_notices", "long_carry", "dev_hooks", "relay_binding", "coexist", "joint", "protected_io", "renewal_reads", "relay_pin")


class Clock:
    def __init__(self, at):
        self.at = at

    def time(self):
        return self.at

    def time_ns(self):
        return int(self.at * 10**9)

    def monotonic(self):
        return self.at

    def sleep(self, seconds):
        self.at += max(seconds, .5)


class World:
    """One controller with its folder of batches. `login`, `sign` and `busy` say by the time of day what works."""

    def __init__(self, folder, at, began, end):
        self.root, self.clock = Path(folder), Clock(at)
        self.log, self.frozen = [], []
        self.login = self.sign = lambda now: True
        self.busy, self.taken_back = lambda now: False, False
        self.order = {"go": GO, "mode": "resident-continuity-a2-hot", "anchor_batch": "b000001", "not_before": at,
                                        "not_after": 2**40, "business_until": 2**40, "ep_containers": {}}
        self.batch("b000001", None, began, end)
        self.load()

    def put(self, path, row):
        path.parent.mkdir(mode=0o700, exist_ok=True)
        path.write_text(json.dumps(row)); path.chmod(0o600)

    def batch(self, name, previous, began, end):
        c = {"generation": "resident-example-v1", "change_ref": "@@MSG_CHANGE@@", "batch": name, "go": GO}
        claims = {site: {"claims": {"issued_at": began, "expires_at": end}} for site in ("mac", "nodeb")}
        self.put(self.root/name/"native-ready.json", {**c, "result": {"sites": claims}})
        self.put(self.root/name/"tls-pair.json", {**c, "not_after": end})
        self.put(self.root/name/"activation.json", {**c, "common_not_after": end, "renew_at": end-1200, "transport_stop": end-60, "activated_at": began+30})

    def load(self):
        for name in FAKED:
            sys.modules.pop(name, None)
        def module(name, **values):
            sys.modules[name] = made = types.ModuleType(name)
            made.__dict__.update(values)
            return made
        def source(name, path, **values):
            made = module(name, __file__=str(path), **values)
            exec(compile(path.read_text(), str(path), "exec"), made.__dict__)
            if "time" in made.__dict__:
                made.time = self.clock
            return made
        contract = source("contract", RESIDENT/"renewal-base/contract.py")
        contract.ROOT, contract.STOP_FILE = self.root, self.root/"REVOKED.json"
        self.contract, self.times = contract, source("renewal_clock", RESIDENT/"renewal/renewal_clock.py")
        module("long_notices", notice=lambda path, kind, **row: self.log.append((kind, self.clock.at)))
        module("admission_fence", NativeGate=None, entry_stop=None, managed_file=None, fsync_parent=lambda path: None, preserve=lambda *more: None)
        module("cut_adapter", controller=lambda: {})
        module("rebind_callback", Lifecycle=None, MANIFEST="", callback_sources=dict)
        module("resident_hot", settle_unfinished=lambda window: None, check_anchor=lambda window, name: {"at": 0}, retain_failed=lambda *more: None,
               cut=self.cut)
        module("long_carry"), module("dev_hooks"), module("relay_binding"), module("renewal_reads", Budget=None), module("protected_io", save=None)
        need = lambda good, words: None if good else (_ for _ in ()).throw(ValueError(words))
        module("coexist", GEN=contract.GENERATION, LONG=None, SHORT=None, need=need, matches=lambda row, want: all(row.get(k) == v for k, v in want.items()))
        module("joint", ADMIN=None, decode=json.loads, pinned=lambda path, *more: path.read_bytes())
        probe = source("stage_probe", RESIDENT/"renewal/stage_probe.py", available=self.available)
        probe.available = self.available
        probe.subprocess = types.SimpleNamespace(run=self.ask, DEVNULL=None, PIPE=None, SubprocessError=subprocess.SubprocessError)
        source("carry_hooks", RESIDENT/"renewal/carry_hooks.py")
        self.w = source("window_rotation_under_test", RESIDENT/"renewal/continuity/window-rotation.py")
        self.w.CANDIDATE = self.root
        self.w.stage = self.stage
        self.window = self.w.Window(self.order)
        self.window.freeze = lambda batch, cause: self.frozen.append((self.clock.at, cause))

    def ask(self, *command, **options):
        """The early question whether NODEB lets us in."""
        self.log.append(("asked", self.clock.at))
        good = self.login(self.clock.at)
        return types.SimpleNamespace(returncode=0 if good else 255, stdout=(CONSTANTS["REMOTE_OPERATOR_UID"] + "\n").encode() if good else b"")

    def available(self, scope, where, trigger, until, stop, cancelled):
        if (where/"CANCEL-STAGE").exists():
            raise ValueError("stage cancelled, started or revoked")
        if self.login(self.clock.at):
            return True
        self.clock.sleep(10)
        if self.clock.at >= trigger+300:
            raise ValueError("NODEB login unavailable at stage deadline")
        return False

    def stage(self, where, order, previous, trigger):
        now = int(self.clock.at)
        assert trigger <= now < trigger+300 and not where.joinpath("stage-attempt.json").exists()
        self.put(where/"stage-attempt.json", {"started": now})
        self.log.append(("stage", now))
        self.clock.sleep(40)
        works = self.sign(now)
        if works is None:
            raise KeyboardInterrupt                 # the process is killed here
        if not works:
            raise OSError("helper failed")
        self.put(where/"stage-ready.json", {"previous_batch": previous, "authority": order["go"], "end": now+self.contract.ISSUE_FOR, "began": now})

    def cut(self, window, previous, old_end, batch):
        self.clock.sleep(5)
        if self.busy(self.clock.at):
            return False
        if self.taken_back:
            self.put(self.root/batch/"a2-hot-rollback-verified.json", {"generation": self.contract.GENERATION, "batch": batch, "previous": previous,
                     "previous_common_not_after": old_end, "go": window.order["go"], "at": int(self.clock.at)})
            self.log.append(("rolled-back", self.clock.at))
            return "rolled-back"
        ready = json.loads((self.root/batch/"stage-ready.json").read_text())
        self.batch(batch, previous, ready["began"], ready["end"])
        row = json.loads((self.root/batch/"activation.json").read_text())
        self.put(self.root/batch/"activation.json", {**row, "activated_at": int(self.clock.at), "go": window.order["go"]})
        self.put(self.root/batch/"a2-hot-cut-complete.json", {})
        self.log.append(("cut", int(self.clock.at)))
        return True

    def run(self, until):
        """Until that time, or until the controller ends by itself."""
        settle = sys.modules["resident_hot"]
        def watch(window):
            self.w.END_RUN = self.clock.at >= until
        settle.settle_unfinished = watch
        self.w.END_RUN = False
        self.window.maintain()
        return self

    def at(self, kind):
        return [when for name, when in self.log if name == kind]

    def failed(self):
        return (self.window.scope/"FAILED.json").exists()


class Case(unittest.TestCase):
    def world(self, at, began, end):
        folder = tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        kept = {name: sys.modules.get(name) for name in FAKED}
        def back():
            for name, module in kept.items():
                sys.modules.pop(name, None)
                if module is not None:
                    sys.modules[name] = module
        self.addCleanup(back)
        place = Path(folder.name).resolve(); place.chmod(0o700)
        return World(place, at, began, end)


class Attempts(Case):
    def setUp(self):
        self.t = self.world(DAY, DAY, DAY+3590).times

    def test_one_hour_is_as_before(self):
        self.assertEqual(self.t.attempts(DAY+30, DAY+3590), (DAY+2390,))

    def test_one_day(self):
        end = DAY+86390
        times = self.t.attempts(DAY+60, end)
        self.assertEqual((times[0], times[-1]), (end-14400, end-1200))
        self.assertTrue(all(b-a >= 600 for a, b in zip(times, times[1:])))
        self.assertFalse([at for at in times[:-1] if self.t.quiet(at)])

    def test_never_begins_in_a_quiet_time(self):
        for hour in range(0, 86400, 700):
            end = DAY+86390+hour
            times = self.t.attempts(end-86330, end)
            self.assertGreaterEqual(len(times), 9)
            self.assertFalse([at for at in times[:-1] if self.t.quiet(at)])
            self.assertEqual(len({self.w_name(at) for at in times}), len(times))

    @staticmethod
    def w_name(at):
        return 400000+at-(DAY-2*86400)


class Renewals(Case):
    began, end = DAY, DAY+86390                     # ends at midnight: the first attempt is about 20:00

    def day(self):
        return self.world(self.end-15000, self.began, self.end)

    def test_hourly_identity_moves_to_one_day_and_then_stays_there(self):
        w = self.world(DAY+100, DAY, DAY+3590).run(DAY+3*86400)
        first, *later = w.at("cut")
        self.assertTrue(DAY+2390 <= first < DAY+2490)
        self.assertTrue(all(19*3600 < b-a < 21*3600 for a, b in zip([first, *later], later)))
        self.assertEqual((w.failed(), w.frozen, len(w.at("stage"))), (False, [], len(later)+1))

    def test_hourly_identity_without_login_fails_as_before(self):
        w = self.world(DAY+100, DAY, DAY+3590); w.login = lambda now: False
        w.run(DAY+7200)
        self.assertTrue(w.failed() and len(w.frozen) == 1 and w.at("stage") == [])
        self.assertTrue(DAY+2690 <= w.frozen[0][0] < DAY+2710)

    def test_login_missing_for_two_hours(self):
        w = self.day(); back = self.end-7000; w.login = lambda now: now >= back
        w.run(self.end)
        self.assertEqual((w.failed(), w.frozen, len(w.at("cut"))), (False, [], 1))
        self.assertTrue(back <= w.at("stage")[0] < back+900)

    def test_signing_fails_twice(self):
        w = self.day(); w.sign = lambda now: len(w.at("stage")) > 2
        w.run(self.end)
        spent = sorted(path.parent.name for path in w.root.glob("b*/stage-failed.json"))
        self.assertEqual((w.failed(), len(w.at("stage")), len(w.at("cut")), len(spent)), (False, 3, 1, 2))
        row = json.loads((w.root/spent[0]/"stage-failed.json").read_text())
        self.assertEqual(set(row), {"at", "batch", "previous", "reason"})

    def test_killed_while_signing(self):
        w = self.day(); w.sign = lambda now: True if len(w.at("stage")) > 1 else None
        with self.assertRaises(KeyboardInterrupt):
            w.run(self.end)
        w.run(self.end)
        self.assertEqual((w.failed(), w.frozen, len(w.at("stage")), len(w.at("cut"))), (False, [], 2, 1))

    def test_nothing_works_until_the_last_attempt(self):
        w = self.day(); w.sign = lambda now: False
        w.run(self.end+100)
        self.assertTrue(w.failed() and len(w.frozen) == 1)
        self.assertTrue(self.end-1200 <= w.frozen[0][0] < self.end-900)
        self.assertGreaterEqual(len(w.at("stage")), 10)

    def test_signed_once_and_then_waits_for_the_running_job(self):
        w = self.day(); free = self.end-5000; w.busy = lambda now: now < free
        w.run(self.end)
        self.assertEqual((w.failed(), len(w.at("stage")), len(w.at("cut"))), (False, 1, 1))
        self.assertTrue(free <= w.at("cut")[0] < free+60 or w.times.quiet(free))

    def test_no_switch_in_a_quiet_time(self):
        end = DAY+86400+3*3600                      # the attempts begin at 23:00 the day before
        w = self.world(end-15000, end-86390, end)
        w.times.QUIET = ((0, 1440),)
        w.run(end)
        self.assertEqual((w.failed(), len(w.at("cut"))), (False, 1))
        self.assertGreaterEqual(w.at("cut")[0], end-1200)

    def test_taken_back_switch_ends_the_controller_and_is_not_repeated(self):
        w = self.day(); w.taken_back = True
        w.run(self.end)
        self.assertEqual((w.failed(), len(w.at("stage")), len(w.at("rolled-back"))), (False, 1, 1))
        w.run(self.end)
        self.assertEqual((len(w.at("stage")), len(w.at("cut"))), (1, 0))

    def test_restart_from_the_old_anchor_signs_nothing_again(self):
        w = self.world(DAY+100, DAY, DAY+3590).run(DAY+2*86400)
        signed, now = len(w.at("stage")), w.clock.at
        w.run(now+60)
        self.assertEqual((len(w.at("stage")), w.failed()), (signed, False))

    def test_cancelled_stage_and_revocation_close_as_before(self):
        for name in ("CANCEL-STAGE", "REVOKED"):
            w = self.day()
            due = w.times.attempts(self.began+30, self.end)[0]
            if name == "REVOKED":
                w.put(w.root/"REVOKED.json", {})
            else:
                w.put(w.root/w.w.batch_name(due)/name, {})
            w.run(self.end)
            self.assertTrue(w.failed() and len(w.frozen) == 1 and not w.at("stage"), name)

    def test_status_for_monitoring(self):
        w = self.day().run(self.end-14900)
        path = w.window.scope/"status.json"; row = json.loads(path.read_text())
        self.assertEqual(set(row), {"at", "batch", "common_not_after", "next_attempt", "staged", "login_ok", "failed", "last_error"})
        self.assertEqual((row["common_not_after"], row["next_attempt"], row["failed"], path.stat().st_mode & 0o777), (self.end, self.end-14400, False, 0o600))

    def test_early_login_answer_reaches_the_status(self):
        """Asked once a minute in the ten minutes before an attempt, and what is said is the last answer."""
        for opens, said in ((0, True), (self.end-14400-150, True), (self.end, False)):
            w = self.day(); w.login = lambda now, opens=opens: now >= opens
            w.run(self.end-14400-40)
            self.assertIs(json.loads((w.window.scope/"status.json").read_text())["login_ok"], said, opens)
            self.assertTrue(9 <= len(w.at("asked")) <= 11, w.at("asked"))


class ShortJobs(Case):
    def test_opened_for_at_most_an_hour_and_the_same_twice(self):
        text = (RESIDENT/"short-lane/lane.py").read_text()
        body = text[text.index("    def hour(self, now):"):text.index("    def a2_gone(self, job):")]
        space = {"sealed": types.SimpleNamespace(wall=lambda order: order)}
        exec("class Run:\n"+body, space)
        run = space["Run"](); run.o = 1420
        first = run.hour(DAY)
        self.assertTrue(DAY+1420 < first <= DAY+3600)
        self.assertEqual({run.hour(DAY+n) for n in range(0, 600, 7)}, {first})
        self.assertGreater(run.hour(DAY+3000), DAY+3000+1420)

        coordinator = next(node for node in ast.parse(text).body if isinstance(node, ast.ClassDef) and node.name == "Coordinator")
        timebox = next(node for node in coordinator.body if isinstance(node, ast.FunctionDef) and node.name == "timebox")
        writes = [node for node in ast.walk(timebox) if isinstance(node, ast.Attribute) and node.attr == "end"
                  and isinstance(node.value, ast.Name) and node.value.id == "self" and isinstance(node.ctx, (ast.Store, ast.Del))]
        self.assertEqual(len(writes), 1, "timebox must set self.end once")
        formula, = [node for node in timebox.body if isinstance(node, ast.Assign) and writes[0] in node.targets]
        self.assertEqual(ast.unparse(formula.value), "min(end, self.hour(now), renewal_end)")
        result = timebox.body[-1]
        self.assertIsInstance(result, ast.Return)
        self.assertEqual(ast.unparse(result.value), "(self.end, active, plan)")


class OneNumber(Case):
    """Programs that run alone on a host cannot import the constant. They must carry the same number."""
    ALONE = {"renewal-base/native-inside.py": 2, "remote/nodeb/code/profile.py": 1, "renewal/continuity/broker-rebind-host.py": 1,
             "renewal/continuity/lease-rebind/mac-broker-lease.py": 1, "renewal/continuity/lease-rebind/nodeb-broker-lease.py": 1,
             "renewal/continuity/lease-rebind/supervisor-lease.py": 1, "shared/mac-broker.py": 2, "shared/broker.py": 2,
             "renewal/short_lease.py": 1, "renewal/supervisor.py": 1, "supervisor/supervisor.py": 1, "shared/hot-epochs.py": 1, "shared/phase-pointer.py": 1}

    def test_same_limit_everywhere(self):
        limit = str(self.world(DAY, DAY, DAY+3590).contract.MAX_TTL)
        for name, times in self.ALONE.items():
            text = (RESIDENT/name).read_text()
            self.assertEqual(len(re.findall(r"(?<!\d)"+limit+r"(?!\d)", text)), times, name)
            self.assertNotRegex(text, r"(?<!\d)3600(?!\d)", name)

    def test_an_order_for_a_day_is_accepted_and_a_longer_one_is_not(self):
        w = self.world(DAY, DAY, DAY+3590); c = w.contract
        c.control_file = lambda path, name: self.release
        for life, good in ((c.ISSUE_FOR, True), (c.MAX_TTL+1, False)):
            self.release = {"generation": c.GENERATION, "change_ref": c.CHANGE, "go": GO, "batch": "b486400", "not_before": DAY, "not_after": DAY+life,
                            "stop_actions": DAY+life-120, "actions": ["tls-enroll"]}
            if good:
                self.assertEqual(c.grant(None, "tls-enroll"), self.release)
            else:
                self.assertRaises(ValueError, c.grant, None, "tls-enroll")


@unittest.skipUnless((IDENTITY / "way_back.py").exists(), "way_back.py is not in this branch yet")
class Which(unittest.TestCase):
    """Batch duration selector for rollback compatibility (1-hour vs 24-hour identity window)."""
    NOW = 1798550000

    def setUp(self):
        import runpy
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.which = runpy.run_path(str(IDENTITY / "way_back.py"), run_name="way_back")["which"]

    def put(self, batch, name, row):
        (self.root / batch).mkdir(exist_ok=True)
        (self.root / batch / (name + ".json")).write_text(json.dumps(row))

    def active(self, batch, at, life):
        claims = {"claims": {"issued_at": at - 20, "expires_at": at - 20 + life}}
        self.signed(batch, at - 10)
        self.put(batch, "native-ready", {"result": {"sites": {"mac": claims, "nodeb": claims}}})
        self.put(batch, "activation", {"batch": batch, "activated_at": at, "common_not_after": at - 20 + life, "renew_at": at - 20 + life - 1200})

    def signed(self, batch, at):
        self.put(batch, "stage-ready", {"batch": batch, "reviewed_at": at})

    def test_an_hour_takes_the_original_and_a_day_the_second(self):
        self.active("b1", self.NOW - 600, 3590)
        self.assertEqual(self.which(self.root, self.NOW)["use"], "original")
        self.active("b2", self.NOW - 300, 86390)
        row = self.which(self.root, self.NOW)
        self.assertEqual((row["use"], row["batch"], row["life"]), ("with-24h", "b2", 86390))

    def test_signed_and_not_active(self):
        self.active("b1", self.NOW - 600, 3590)
        self.signed("b2", self.NOW - 100)
        with self.assertRaisesRegex(ValueError, "已签未激活：b2"):
            self.which(self.root, self.NOW)
        self.active("b3", self.NOW - 90, 86390)
        self.signed("b4", self.NOW - 50)
        self.assertEqual((self.which(self.root, self.NOW)["use"], self.which(self.root, self.NOW)["signed_not_active"]), ("with-24h", ["b4"]))

    def test_halfway(self):
        self.active("b1", self.NOW - 600, 86390)
        self.signed("b2", self.NOW - 100)
        self.put("b2", "a2-hot-attempt", {})
        with self.assertRaisesRegex(ValueError, "换到一半"):
            self.which(self.root, self.NOW)
        self.put("b2", "a2-hot-rollback-verified", {})
        self.assertEqual(self.which(self.root, self.NOW)["batch"], "b1")

    def test_over_or_unclear(self):
        self.active("b1", self.NOW - 4000, 3590)
        with self.assertRaisesRegex(ValueError, "已经到期"):
            self.which(self.root, self.NOW)
        self.active("b2", self.NOW - 10, 86390)
        self.put("b2", "native-ready", {"result": {"sites": {"mac": {"claims": {"issued_at": 1, "expires_at": 2}},
                                                             "nodeb": {"claims": {"issued_at": 1, "expires_at": 3}}}}})
        self.assertRaises(ValueError, self.which, self.root, self.NOW)


if __name__ == "__main__":
    unittest.main()
