"""NODEB 现场的安装和退回：正着装、反着退、重复跑、中途断开。假 docker 和假 systemctl，文件都在临时家目录里。"""
from tests.runtime_fixture import RUNTIME
import fcntl
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SLOT = RUNTIME / "dev-slot"
SITE_EXAMPLE = HERE.parent/"config/dual-host-example"
GEN = "resident-example-v1"
OLD, NEW = "a"*64, "c"*64
OFF = ("ep-old-check", "ep-old-off", "ep-old-off-verify")
FORWARD = (*OFF, "ep-check", "ep", "ep-verify", "site-check", "site", "site-verify")
UNEP = ("ep-new-off", "ep-new-off-verify", "ep-old-on", "ep-old-on-verify")
BACK = ("unsite", "unsite-verify", *UNEP)
DAEMONS = ["/usr/bin/python3 -IBS /opt/agentinfra/ep-boot.py", "/usr/sbin/condor_master -f", "condor_procd -A /state/run/procd_pipe -C 64", "condor_shared_port", "condor_startd"]
FILES = ("nodeb/profile.json", "a2-owner-code/site-binding.json", "eval-long/authority/site-binding.json")


class Place(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.h = Path(self.t.name).resolve()
        self.root = r = self.h/".agent-infra-resident"/GEN
        for d in ("nodeb/admission", "nodeb/ep-state", "nodeb/ep-bridge", "nodeb/lf-dev-admission", "nodeb/empty-docker-config", "a2-ep-admission", "a2-ep-export",
                  "a2-ep-public/etc", "a2-ep-public/code", "a2-ep-public/no-signing", "lf-ep-public/etc", "lf-ep-public/code", "a2-owner-code",
                  "eval-long/authority", "eval-long/code", "nodeb-eval/code", "lf-site/code", "lf-site/authority"):
            (r/d).mkdir(parents=True)
        for n in ("nodeb-eval/gate.lock", "eval-long/site.lock"):
            (r/n).touch()
        for n, v in zip(FILES, (dict(ep_id=OLD, lease_end=5), dict(a="1"*64, nodeb_ep=OLD), dict(nodeb_ep=OLD))):
            (r/n).write_text(json.dumps(v))
            (r/n).chmod(0o400)
        for n in ("etc/ep.conf", "etc/other.conf", "code/starter.py", "code/ep-boot.py"):
            (r/"a2-ep-public"/n).write_text("live "+n)
        for n in ("etc/ep.conf", "code/starter.py", "code/ep-native.py", "code/lf_wait_v1.py", "code/lf_protocol.py", "code/lf_fixed_cores.py", "code/long_wait.py", "code/long_ticket.py"):
            (r/"lf-ep-public"/n).write_text("new "+n)
        (r/"nodeb/lf-dev-admission/98-gate.conf").write_text("closed")
        (r/"nodeb/admission/97-eval-declared.conf").write_text("AGENTINFRAEvalAdmission = FALSE\nAGENTINFRAEvalUntil = 0\n")
        shutil.copy(SLOT/"site/nodeb_place.py", r/"lf-site/code/nodeb_place.py")
        for n in ("lf_site_launch.py", "lf_seat_site.py", "lf_protocol.py"):
            (r/"lf-site/code"/n).write_text("#")
        shutil.copy(SLOT/"site-eval/lf_fixed_cores.py", r/"lf-site/code/lf_fixed_cores.py")
        for n in ("trial_budget.py", "lf_eval_light.py", "original_entrance.py", "given_back.py", "peer_usage.py"):
            (r/"eval-long/code"/n).write_text("#\nFOLLOWS_POOL = True\n")
        pin = (SLOT/"control/lf_eval_pin.py").read_text()       # 和渲染时一样，把每个名字换成那个文件的摘要
        self.pinned = re.findall(r'"(\S+)": "@@PIN_EVAL', pin[:pin.index("mac=")])
        for n in self.pinned:
            if not (r/n).exists():
                (r/n).parent.mkdir(parents=True, exist_ok=True)
                (r/n).write_text("eval "+n)
        for n in self.pinned:
            pin = re.sub(r'("%s": )"@@\w+@@"' % re.escape(n), lambda m: m[1]+'"'+hashlib.sha256((r/n).read_bytes()).hexdigest()+'"', pin)
        (r/"lf-site/code/lf_eval_pin.py").write_text(pin)
        shutil.copy(SITE_EXAMPLE/"dev-slot/site-authority/site-profiles.json", r/"lf-site/authority/site-profiles.json")
        (r/"lf-site/authority/seat-order.json").write_text("{}")
        (self.h/"devslot-runtime").mkdir()
        u = self.h/".config/systemd/user"
        (u/"lf-dev-seat.service.d").mkdir(parents=True)
        for n in ("lf-site.service", "lf-dev-seat.service", "lf-dev-seat.service.d/90-agentinfra-lf-limits.conf"):
            (u/n).write_text("[Service]\n")
        (u/"lf-dev-seat.service").write_text("[Service]\nBindReadOnlyPaths=-/nowhere %h/devslot-runtime/devslot\nBindReadOnlyPaths=%t/agentinfra-lf/box:/run/lf-box\n"
                                              "BindPaths=%h/.agent-infra-resident/"+GEN+"/lf-site/seat/io:/run/lf-seat/io %h/devslot-runtime/workspaces-takt-development\n")
        (self.h/"devslot-runtime/devslot").mkdir()
        g = self.h/"cg/r"
        g.mkdir(parents=True)
        self.runner_limits = {"memory.max": str(12 << 30)+"\n", "memory.swap.max": "0\n", "cpu.max": "400000 100000\n"}
        for k, v in self.runner_limits.items():
            (g/k).write_text(v)
        (self.h/"cg/site").mkdir()
        (self.h/"cg/site/memory.max").write_text("268435456\n")
        self.write("units.json", dict(units={"remote-runner.service": dict(MainPID="4242", ActiveState="active", ControlGroup="/r")}))
        d = self.h/"agent-infra/tools/docker-rootless/bin"
        d.mkdir(parents=True)
        for src, dst in (("fake_docker.py", d/"docker"), ("fake_systemctl.py", self.h/"ctl")):
            _, body = (HERE/"dev_slot"/src).read_text().split("\n", 1)      # 和被测程序用同一个解释器：各版本的单调钟起点可能不同
            dst.write_text("#!"+sys.executable+"\n"+body)
            dst.chmod(0o755)
        py = self.h/"py"                                        # init 和 check 要真机，这里只留痕
        py.write_text("#!"+sys.executable+"\nimport sys, pathlib\np = pathlib.Path(sys.argv[2]).parent.parent\n"
                      "if sys.argv[3] == 'init': (p/'ledger/state.json').write_text('{\"runs\": {}, \"snapshot_v1\": {\"revision\": 2, \"entries\": []}}')\nprint(sys.argv[3], 'ok')\n")
        py.chmod(0o755)

        def bind(src, dst, rw=False):
            return dict(Type="bind", Source=str(r/src), Destination=dst, RW=rw)
        old = dict(Id=OLD, Name="/live-ep", Image="sha256:"+"b"*64, State=dict(Status="running", Running=True),
                   Config=dict(User="64:64", Hostname="test-ep", Env=["PATH=/x"], Entrypoint=["/usr/bin/python3"], Cmd=["-IBS", "/opt/agentinfra/ep-boot.py"], Labels=dict(role="ep")),
                   HostConfig=dict(ReadonlyRootfs=True, Privileged=False, Memory=1 << 28, MemorySwap=1 << 28, NanoCpus=250000000, PidsLimit=96, CapDrop=["ALL"],
                                   SecurityOpt=["no-new-privileges:true"], OomScoreAdj=200, IpcMode="private", RestartPolicy=dict(Name="no"),
                                   LogConfig=dict(Type="local", Config={"max-size": "2m"}), Tmpfs={"/tmp": "size=8m", "/var/lib/condor/a2-control": "size=17g"}),
                   Mounts=[bind("nodeb/ep-state", "/state", True), bind("a2-ep-public/etc", "/etc/agentinfra"), bind("a2-ep-public/code", "/opt/agentinfra"),
                           bind("a2-ep-export", "/run/agent-infra/a2-results"), dict(Type="volume", Name="managed", Source="/volumes/managed", Destination="/run/agent-infra/managed", RW=False)],
                   NetworkSettings=dict(Networks=dict(pool=dict(IPAMConfig=dict(IPv4Address="192.0.2.5")))))
        self.write("docker.json", dict(old=OLD, log=[], c={OLD: old}, image=dict(Config=dict(Env=["PATH=/x"]))))
        for path in [r/"nodeb/lf-dev-admission/98-gate.conf", *(r/"lf-ep-public").glob("*/*")]:
            path.parent.chmod(0o755)
            path.chmod(0o644)
        self.before = self.live()

    def tearDown(self):
        self.t.cleanup()

    def write(self, name, value):
        (self.h/name).write_text(json.dumps(value))

    def change(self, name, **v):
        self.write(name, dict(json.loads((self.h/name).read_text()), **v))

    def live(self):
        """退回以后必须一字不差的东西。"""
        return {str(p): (p.stat().st_mode & 0o777, p.read_bytes()) for top in ("eval-long", "nodeb-eval", "a2-ep-public", "a2-owner-code", "nodeb") for p in (self.root/top).rglob("*") if p.is_file()}

    def go(self, verb, *args, ok=True):
        env = dict(HOME=str(self.h), PATH="/usr/bin:/bin", LANG="C.UTF-8", PLACE_FAKE_CTL=str(self.h/"ctl"), PLACE_FAKE_CG=str(self.h/"cg"), PLACE_FAKE_PY=str(self.h/"py"))
        piped = verb.startswith("ep-old-")                      # 安装程序从 Mac 送过来跑，那时 NODEB 上没有这个文件
        with open(SLOT/"site/nodeb_place.py") as text:
            p = subprocess.run([sys.executable, "-IBS", "-" if piped else str(self.root/"lf-site/code/nodeb_place.py"), verb, *args], env=env, stdin=text if piped else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        self.assertEqual(p.returncode == 0, ok, verb+": "+p.stdout)
        self.assertEqual({k: (self.h/"cg/r"/k).read_text() for k in self.runner_limits}, self.runner_limits, verb+" touched the Runner")
        return p.stdout

    def test_no_word_that_reloads(self):
        text = (SLOT/"site/nodeb_place.py").read_text()
        for word in ("daemon-reload", '"enable"', '"disable"', '"mask"', '"edit"', "set-property", '"revert"', "reexec"):
            self.assertNotIn(word, text)

    def test_hotfix_rewrites_the_order_and_starts_the_site_with_the_seat_reload_pending(self):
        unit = self.h/".config/systemd/user/lf-dev-seat.service"
        new = unit.read_bytes()
        unit.write_bytes(new+b"CPUAffinity=7 8\n")
        for verb in FORWARD:                                    # neither unit was loaded when first installed
            self.go(verb)
        order = self.root/"lf-site/authority/order.json"
        old = json.loads(order.read_bytes())
        self.go("unsite")
        unit.write_bytes(new)
        units = json.loads((self.h/"units.json").read_text())["units"]
        units["lf-dev-seat.service"] = dict(NeedDaemonReload="yes")
        self.change("units.json", units=units)
        self.assertIn("lf-dev-seat.service needs a reload", self.go("site-check", ok=False))
        self.assertIn("lf-dev-seat.service needs a reload", self.go("site", ok=False))

        self.go("site", "--allow-seat-reload")
        self.go("site-verify")
        self.assertEqual(json.loads(order.read_bytes())["box_unit_sha256"], hashlib.sha256(new).hexdigest())
        self.assertNotEqual(json.loads(order.read_bytes())["box_unit_sha256"], old["box_unit_sha256"])
        self.assertEqual(json.loads((self.h/"units.json").read_text())["units"]["lf-dev-seat.service"]["NeedDaemonReload"], "yes")

    def test_seat_reload_exception_refuses_a_running_seat_or_a_pending_site_unit(self):
        units = json.loads((self.h/"units.json").read_text())["units"]
        units["lf-dev-seat.service"] = dict(NeedDaemonReload="yes", ActiveState="active")
        self.change("units.json", units=units)
        self.assertIn("development seat is still open", self.go("site", "--allow-seat-reload", ok=False))
        units["lf-dev-seat.service"]["ActiveState"] = "inactive"
        units["lf-site.service"] = dict(NeedDaemonReload="yes")
        self.change("units.json", units=units)
        self.assertIn("lf-site.service needs a reload", self.go("site", "--allow-seat-reload", ok=False))
        self.assertFalse((self.root/"lf-site/authority/order.json").exists())

    def running(self):
        return [k for k, c in json.loads((self.h/"docker.json").read_text())["c"].items() if c["State"]["Running"]]

    def bound(self):
        return {v for n in FILES for k, v in json.loads((self.root/n).read_text()).items() if k in ("ep_id", "nodeb_ep")}

    def test_forward_and_back_every_verb_twice(self):
        for v in FORWARD:
            self.go(v)
            self.go(v)
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))
        self.assertEqual((self.root/"lf-ep-public/etc/other.conf").read_text(), "live etc/other.conf")
        self.assertEqual((self.root/"lf-ep-public/etc/ep.conf").read_text(), "new etc/ep.conf")
        say = json.loads(self.go("container"))
        self.assertEqual((say["container"], say["slots"], say["running"]), (NEW, 3, True))
        for v in BACK:
            self.go(v)
            self.go(v)
        self.assertEqual((self.running(), self.bound(), self.live()), ([OLD], {OLD}, self.before))
        self.assertEqual(json.loads(self.go("container"))["slots"], 2)
        for v in FORWARD:                                       # 退回以后还能再装
            self.go(v)
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))

    def new_files(self, away):
        """新文件还没放上来，或者已经撤走。"""
        for name in ("lf-ep-public", "lf-site/code", "nodeb/lf-dev-admission"):
            here, aside = self.root/name, self.h/("aside-"+name.replace("/", "-"))
            here.rename(aside) if away else aside.rename(here)

    def test_old_verbs_need_no_new_file(self):
        self.new_files(away=True)
        for v in OFF:
            self.go(v)
            self.go(v)
        self.assertEqual((self.running(), self.bound()), ([], {OLD}))
        self.new_files(away=False)
        for v in ("ep-check", "ep", "ep-verify", "ep-new-off", "ep-new-off-verify"):
            self.go(v)
        self.assertEqual((self.running(), self.bound()), ([], {OLD}))
        self.new_files(away=True)
        for v in ("ep-old-on", "ep-old-on-verify"):
            self.go(v)
            self.go(v)
        self.assertEqual((self.running(), self.live()), ([OLD], {k: v for k, v in self.before.items() if "lf-dev-admission" not in k}))

    def test_wrong_order_is_refused(self):
        self.assertIn("run ep-old-off first", self.go("ep", ok=False))
        self.assertIn("run ep-old-off first", self.go("ep-check", ok=False))
        self.go("ep-old-off")
        self.go("ep")
        self.assertIn("run ep-new-off first", self.go("ep-old-on", ok=False))
        self.go("ep-old-off")                                   # 再跑一次不碰已经换上的新容器
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))

    def test_turning_back_half_way(self):
        """停了旧的就退；退到一半又往前。"""
        for v in ("ep-old-off", *UNEP):
            self.go(v)
        self.assertEqual((self.running(), self.live()), ([OLD], self.before))
        for v in ("ep-old-off", "ep", "ep-new-off", "ep", "ep-verify"):
            self.go(v)
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))

    def test_broken_off_between_the_three_files(self):
        self.go("ep-old-off")
        self.go("ep")
        for p, k in ((self.root/FILES[1], "nodeb_ep"), (self.root/FILES[2], "nodeb_ep")):
            p.chmod(0o600)
            p.write_text(p.read_text().replace(NEW, OLD))
        (self.root/"lf-place/ep-swapped.json").unlink()
        self.go("ep")
        self.go("ep-verify")
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))

    def test_stop_or_start_that_fails_can_be_repeated(self):
        fault = self.h/"docker-fault"
        for verb, word in (("ep-old-off", "stop"), ("ep", "create"), ("ep", "start"), ("ep-new-off", "stop"), ("ep-old-on", "start")):
            fault.write_text(word)
            self.go(verb, ok=False)
            fault.unlink()
            if (verb, word) != ("ep", "create"):
                self.go(verb)
        self.go("ep-old-on-verify")
        self.assertEqual((self.running(), self.live()), ([OLD], self.before))

    def test_install_waits_only_for_starting_slots(self):
        ns=runpy.run_path(str(SLOT/"site/nodeb_place.py"))
        wait=ns["wait"]
        def answers(state,activity="Idle",gate="FALSE"):
            return [dict(State=state,Activity=activity,DaemonStartTime=10)]*3,[gate]*3
        with patch.dict(wait.__globals__,closed=lambda gates:None),patch.object(ns["time"],"sleep") as sleep:
            from unittest.mock import Mock
            ask=Mock(side_effect=[ns["Unread"](), answers("Owner"),answers("Unclaimed","Benchmarking"),
                                  answers("Unclaimed",gate=None),answers("Unclaimed")])
            with patch.dict(wait.__globals__,ask=ask):
                self.assertEqual(len(wait(NEW,3)),3)
                self.assertEqual(sleep.call_count,4)
            old,_=answers("Unclaimed")
            ask=Mock(side_effect=[(old,["FALSE"]*3),([dict(ad,DaemonStartTime=11) for ad in old],["FALSE"]*3)])
            with patch.dict(wait.__globals__,ask=ask):
                self.assertEqual(wait(NEW,3,after=10)[0]["DaemonStartTime"],11)
                self.assertEqual(ask.call_count,2)
            for args in (("Matched",),("Claimed","Busy"),("Owner","Idle","TRUE")):
                ask=Mock(return_value=answers(*args))
                with patch.dict(wait.__globals__,ask=ask), self.assertRaisesRegex(ns["Stop"],"State=.*Activity="):
                    wait(NEW,3)
                ask.assert_called_once()

    def test_repeat_with_a_job_in_the_new_container(self):
        self.go("ep-old-off")
        self.go("ep")
        self.go("ep-idle-verify")
        self.change("docker.json", activity="Busy")
        self.assertIn("slot busy", self.go("ep-idle-verify", ok=False))
        self.assertIn("in place already", self.go("ep"))
        self.go("ep-verify")

    def mute(self, *looks):
        self.change("docker.json", mute=NEW, top=list(looks))

    def test_new_container_runs_but_does_not_answer(self):
        self.go("ep-old-off")
        self.go("ep")
        job = DAEMONS+["condor_starter -f -a slot1 submit"]
        for looks, why in (((job,), "condor_starter"), ((DAEMONS, job), "condor_starter"), ((DAEMONS+["/usr/bin/python3 /work/job.py"],), "python3"), (([],), "none seen")):
            self.mute(*looks)
            self.assertIn(why, self.go("ep-new-off", ok=False))
            self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))
        gate = self.root/"nodeb/admission/97-eval-declared.conf"
        closed = gate.read_text()
        self.mute(DAEMONS)
        gate.write_text(closed.replace("FALSE", "TRUE"))
        self.assertIn("a gate is open", self.go("ep-new-off", ok=False))
        gate.write_text(closed)
        (self.h/"docker-fault").write_text("top")
        self.go("ep-new-off", ok=False)
        (self.h/"docker-fault").unlink()
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))
        for v in UNEP:
            self.go(v)
        self.assertEqual((self.running(), self.live()), ([OLD], self.before))
        self.assertEqual(json.loads((self.h/"docker.json").read_text())["log"].count("top pid,args"), 8)

    def test_old_container_that_does_not_answer_is_left_alone(self):
        """只有新容器有这条退路。"""
        self.change("docker.json", mute=OLD, top=[DAEMONS])
        self.assertIn("could not be read", self.go("ep-old-off", ok=False))
        self.assertEqual((self.running(), self.live()), ([OLD], self.before))

    def test_shared_file_left_by_an_earlier_install(self):
        """共用文件以现役目录为准；清单自己装的不碰；新容器在跑就不换。"""
        left, own = self.root/"lf-ep-public/code/ep-boot.py", self.root/"lf-ep-public/code/starter.py"
        left.write_text("version of the last install")
        left.chmod(0o444)
        self.go("ep-old-off")
        self.go("ep")
        self.assertEqual((left.read_text(), own.read_text()), ("live code/ep-boot.py", "new code/starter.py"))
        live = self.root/"a2-ep-public/code/ep-boot.py"
        live.write_text("changed since")
        self.assertIn("ep-boot.py is not the live version", self.go("ep", ok=False))
        self.assertEqual((left.read_text(), self.running(), self.bound()), ("live code/ep-boot.py", [NEW], {NEW}))
        self.go("ep-new-off")
        self.go("ep")
        self.go("ep-verify")
        self.assertEqual(left.read_text(), "changed since")

    def test_renewal_between_install_and_undo_is_kept(self):
        self.go("ep-old-off")
        self.go("ep")
        p = self.root/"nodeb/profile.json"
        p.chmod(0o600)
        p.write_text(json.dumps(dict(ep_id=NEW, lease_end=99)))
        self.go("ep-new-off")
        self.go("ep-old-on")
        self.assertEqual(json.loads(p.read_text()), dict(ep_id=OLD, lease_end=99))

    def test_running_job_stops_everything_before_a_change(self):
        self.change("docker.json", activity="Busy")
        for v in ("ep-old-check", "ep-old-off"):
            self.assertIn("a job is running", self.go(v, ok=False))
        self.assertEqual((self.running(), self.bound()), ([OLD], {OLD}))
        self.change("docker.json", activity="Idle")
        self.go("ep-old-off")
        self.go("ep")
        self.change("docker.json", activity="Busy")
        self.assertIn("a job is running", self.go("ep-new-off", ok=False))
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))

    def test_released_ticket_on_its_way_counts_as_running(self):
        """槽还空着，门已经开了：作业随时会到，容器不能停。"""
        gate = self.root/"nodeb/admission/97-eval-declared.conf"
        closed = gate.read_text()
        gate.write_text(closed.replace("FALSE", "TRUE"))
        for v in ("ep-old-check", "ep-old-off"):
            self.assertIn("a gate is open", self.go(v, ok=False))
        gate.write_text(closed)
        self.change("docker.json", a2_gate="TRUE")
        self.assertIn("a gate is open", self.go("ep-old-off", ok=False))
        self.change("docker.json", a2_gate="FALSE")
        self.assertEqual((self.running(), self.bound(), self.live()), ([OLD], {OLD}, self.before))
        self.go("ep-old-off")
        self.go("ep")
        self.change("docker.json", dev_gate="TRUE")
        self.assertIn("a gate is open", self.go("ep-new-off", ok=False))
        self.assertEqual((self.running(), self.bound()), ([NEW], {NEW}))

    def test_checks_write_nothing(self):
        """每个 before 只看不写。ep-old-check 和 runner 预检时就能跑。"""
        def all_of():
            return {str(p): p.stat().st_mtime_ns for top in (".agent-infra-resident", ".config", "devslot-runtime") for p in (self.h/top).rglob("*")}
        first = all_of()
        self.go("ep-old-check")
        self.go("runner")
        self.assertEqual(all_of(), first)
        self.go("ep-old-off")
        first = all_of()
        self.go("ep-check")
        self.go("ep-old-off-verify")
        self.assertEqual(all_of(), first)
        self.go("ep")
        first = all_of()
        self.go("site-check")
        self.assertEqual(all_of(), first)

    def test_folder_the_container_could_not_enter(self):
        """安装器新建目录默认 0700，容器里是另一个用户，进不去。要在起新容器之前发现。"""
        self.go("ep-old-off")
        for name in ("nodeb/lf-dev-admission", "lf-ep-public/etc", "lf-ep-public/code"):
            (self.root/name).chmod(0o700)
            for v in ("ep-check", "ep"):
                self.assertIn("could not read "+name, self.go(v, ok=False))
            (self.root/name).chmod(0o755)
        self.assertEqual((self.running(), self.bound(), self.live()), ([], {OLD}, self.before))

    def test_new_container_does_not_start(self):
        self.go("ep-old-off")
        (self.h/"docker-fault").write_text("start")
        self.go("ep", ok=False)
        self.assertEqual((self.running(), self.bound()), ([], {OLD}))
        (self.h/"docker-fault").unlink()
        for v in UNEP:
            self.go(v)
        self.assertEqual((self.running(), self.live()), ([OLD], self.before))

    def test_other_container_bound(self):
        p = self.root/FILES[1]
        p.chmod(0o600)
        p.write_text(json.dumps(dict(nodeb_ep="d"*64)))
        self.assertIn("different containers", self.go("ep-old-off", ok=False))
        self.assertEqual(self.running(), [OLD])

    def test_undo_without_install(self):
        for v in BACK:
            self.go(v)
        self.assertEqual((self.running(), self.live()), ([OLD], self.before))

    def test_site_without_a_job_is_judged_by_its_watchdog(self):
        """没有开发作业，占用文件会一直旧着，重启过也一样：看门狗在喂、内容和账对得上就过。有作业照旧要新鲜。"""
        for v in FORWARD:
            self.go(v)
        book, file = self.root/"lf-site/ledger/state.json", self.root/"lf-site/ledger/dev-occupancy.json"
        file.write_text(json.dumps(dict(json.loads(file.read_text()), at=1)))
        kept = book.read_bytes(), file.read_bytes()
        self.go("site-verify")
        self.assertEqual((book.read_bytes(), file.read_bytes()), kept)      # 只看不写

        ns = runpy.run_path(str(SLOT/"site/nodeb_place.py"))
        unsettled, now = ns["unsettled"], int(time.time())

        def why(starting=False, age=600, up=600, fed=1, pid="7", told=(), revision=1, runs=(), entries=()):
            file.write_text(json.dumps(dict(at=now-age, revision=revision, jobs=[dict(run=r) for r in told])))
            book.write_text(json.dumps(dict(runs={r: dict(state=s) for r, s in runs}, snapshot_v1=dict(
                revision=2, entries=[dict(kind="runner_base", phase="ACTIVE"), *(dict(kind="lf_dev", phase=p) for p in entries)]))))
            at = time.monotonic()
            row = dict(ActiveState="active", MainPID=pid, ActiveEnterTimestampMonotonic=str(int((at-up)*1e6)), WatchdogTimestampMonotonic=str(int((at-fed)*1e6)))
            with patch.dict(unsettled.__globals__, LANE=self.root/"lf-site", show=lambda *a: row):
                return unsettled(starting)
        gone, live = ("lf-seat-000001", "FREED"), ("lf-seat-000002", "CONSUMED")
        for case in ({}, dict(up=3), dict(runs=[gone], entries=["RETAINED"]), dict(runs=[gone], told=[gone[0]]),      # 归还的那张，下次写才拿掉
                     dict(age=5, runs=[live], entries=["ACTIVE"], told=[live[0]]), dict(starting=True, age=5, up=0, fed=0)):
            with self.subTest(case=case):
                self.assertEqual(why(**case), "")
        for want, cases in (("not being refreshed", (dict(runs=[live]), dict(runs=[gone, live]), dict(entries=["RESERVED"]), dict(starting=True, up=0), dict(starting=True))),
                            ("does not feed", (dict(fed=11), dict(fed=11, age=1), dict(up=1.1), dict(up=1.1, age=1))),     # 启动时系统自己记的那一下不算
                            ("does not agree", (dict(revision=3), dict(told=["lf-seat-000009"])))):
            for case in cases:
                with self.subTest(case=case):
                    self.assertIn(want, why(**case))
        with self.assertRaisesRegex(ns["Stop"], "not active"):
            why(pid="0")
        file.unlink()
        with patch.dict(unsettled.__globals__, LANE=self.root/"lf-site", show=lambda *a: dict(ActiveState="active", MainPID="7")):
            self.assertIn("no occupancy file", unsettled(True))

    def test_installing_start_keeps_the_strict_rule(self):
        """安装时的那次启动不放宽：文件不新鲜，等满 15 秒就停下，并把服务停掉。"""
        ns = runpy.run_path(str(SLOT/"site/nodeb_place.py"))
        verify, asked, ticks = ns["site_verify"], [], iter(range(100, 200, 4))

        def stale(starting):
            asked.append(starting)
            return "stale"
        with patch.dict(verify.__globals__, show=lambda *a: dict(ActiveState="active"), loaded=lambda: None, unsettled=stale), \
                patch.object(ns["time"], "monotonic", side_effect=lambda: next(ticks)), patch.object(ns["time"], "sleep"):
            with self.assertRaisesRegex(ns["Stop"], "stale"):
                verify(starting=True)
        self.assertEqual(asked, [True]*4)
        self.assertIn("site_verify(starting=True)", (SLOT/"site/nodeb_place.py").read_text())

    def test_open_seat_blocks_the_undo(self):
        for v in FORWARD:
            self.go(v)
        (self.root/"lf-site/ledger/state.json").write_text(json.dumps(dict(runs={"lf-seat-000001": dict(state="CONSUMED")})))
        self.assertIn("still open", self.go("unsite", ok=False))
        self.assertIn("stop the site service first", self.go("ep-new-off", ok=False))
        self.assertEqual(self.running(), [NEW])

    def test_check_says_which_eval_program_keeps_the_seat_on_its_first_cores(self):
        self.assertIn("any four of the eight", self.go("site-check"))
        self.assertGreaterEqual(len(self.pinned), 10)
        late = self.root/"eval-long/code/site_pool.py"
        for undo in (lambda: late.write_text("the version before"), late.unlink):
            undo()
            said = self.go("site-check")
            self.assertIn("none (waiting until aligned)", said)
            self.assertIn("not of this release: eval-long/code/site_pool.py", said)
        late.write_text("#")                                    # 同版，但这一版带的还是只认四个核的旧程序
        light, pin = self.root/"eval-long/code/lf_eval_light.py", self.root/"lf-site/code/lf_eval_pin.py"
        light.write_text("# the older one\n")
        text = re.sub(r'(lf_eval_light.py": )"\w+"', lambda m: m[1]+'"'+hashlib.sha256(light.read_bytes()).hexdigest()+'"', pin.read_text())
        pin.write_text(re.sub(r'(site_pool.py": )"\w+"', lambda m: m[1]+'"'+hashlib.sha256(b"#").hexdigest()+'"', text))
        self.assertIn("or are not of this release: eval-long/code/lf_eval_light.py", self.go("site-check"))

    def test_both_ways_a_command_can_go_are_read_from_the_kernel(self):
        self.assertIn("no seat is open", self.go("seat-limits", ok=False))
        units = json.loads((self.h/"units.json").read_text())["units"]
        self.write("units.json", dict(units={**units, "lf-dev-seat.service": dict(MainPID="77", ActiveState="active", ControlGroup="/seat")}))
        seat = self.h/"cg/seat"
        (seat/"work").mkdir(parents=True)
        for name, text in (("memory.max", 16384 << 20), ("memory.swap.max", 0), ("work/memory.max", 16256 << 20)):
            (seat/name).write_text("%d\n" % text)
        self.assertIn("not made its branches yet", self.go("seat-limits", ok=False))
        for name, text in (("jobs", 14208 << 20), ("agents", 14208 << 20), ("jobs/takt-1-r1.scope", 6144 << 20)):
            (seat/"work"/name).mkdir()
            (seat/"work"/name/"memory.max").write_text("%d\n" % text)
        before = {p: p.read_bytes() for p in self.h.rglob("*") if p.is_file()}
        said = json.loads(self.go("seat-limits"))
        self.assertEqual((said["memory_max"]["work/jobs"], said["memory_max"]["work/agents"], said["trials"]), (str(14208 << 20),)*2+({"takt-1-r1.scope": str(6144 << 20)},))
        self.assertEqual({p: p.read_bytes() for p in self.h.rglob("*") if p.is_file()}, before)
        for name in ("work/jobs", "work/agents"):
            for text in ("max", str(16 << 30)):
                (seat/name/"memory.max").write_text(text+"\n")
                self.assertIn("could reach 16 GiB here: "+name, self.go("seat-limits", ok=False))
            (seat/name/"memory.max").write_text("%d\n" % (14208 << 20))
        (seat/"memory.swap.max").write_text("max\n")
        self.assertIn("could reach 16 GiB here: swap", self.go("seat-limits", ok=False))

    def test_changed_runner_is_reported(self):
        for v in FORWARD:
            self.go(v)
        for v in BACK:
            self.go(v)
        self.write("units.json", dict(units={"remote-runner.service": dict(MainPID="4243", ActiveState="active", ControlGroup="/r")}))
        self.assertIn("tell Home now", self.go("ep-old-on-verify", ok=False))

    def test_a_runner_that_was_restarted_since_the_first_install_stops_no_later_one(self):
        """30 December: The site gave its Runner a new process and new limits. Only a change while the site is being placed is reported."""
        for v in FORWARD:
            self.go(v)
        self.go("unsite")
        units = json.loads((self.h/"units.json").read_text())["units"]
        units["remote-runner.service"]["MainPID"] = "4243"
        self.change("units.json", units=units)
        self.go("site")
        self.go("site-verify")

    def test_folder_of_the_seat_missing(self):
        self.go("ep-old-off")
        self.go("ep")
        (self.h/"devslot-runtime/devslot").rmdir()
        self.assertIn("devslot-runtime/devslot", self.go("site-check", ok=False))
        self.go("site", ok=False)
        self.assertFalse((self.root/"lf-site/ledger").exists())

    def test_ledger_is_never_written_twice(self):
        for v in FORWARD:
            self.go(v)
        p = self.root/"lf-site/ledger/state.json"
        p.write_text(json.dumps(dict(json.loads(p.read_text()), runs={"lf-seat-000001": dict(state="FREED")})))
        for v in (*BACK, *FORWARD):
            self.go(v)
        self.assertIn("lf-seat-000001", p.read_text())

    def test_site_reseals_after_runner_resize_with_unchanged_legacy_row(self):
        for v in FORWARD:
            self.go(v)
        p = self.root/"lf-site/authority/order.json"
        base = json.loads(p.read_bytes())["runner_base"]
        self.assertEqual(base["memory_peak_bytes"], 6442450944)
        ledger = self.root/"lf-site/ledger/state.json"
        state = json.loads(ledger.read_bytes())
        state["snapshot_v1"]["entries"] = [dict(base, memory_seen_bytes=None)]
        ledger.write_text(json.dumps(state))
        prior = ledger.read_bytes()

        self.go("unsite")
        self.runner_limits.update({"memory.max": str(16 << 30)+"\n", "cpu.max": "max 100000\n"})
        for k, v in self.runner_limits.items():
            (self.h/"cg/r"/k).write_text(v)
        self.go("site")
        self.assertEqual(json.loads(p.read_bytes())["runner_base"], base)
        self.assertEqual(ledger.read_bytes(), prior)

    def test_eval_action_running(self):
        """锁被占着：等 20 秒，还占着就什么都不动。"""
        with open(self.root/"eval-long/site.lock", "r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertIn("nothing was changed", self.go("ep-old-off", ok=False))
        self.assertEqual((self.running(), self.bound()), ([OLD], {OLD}))


class Listed(unittest.TestCase):
    """清单装到哪，程序就到哪找。拿真清单算目标，不装。"""
    def test_every_file_the_container_needs_is_listed_there(self):
        from integration import resident
        from integration.render import ROOT, read_env
        with tempfile.TemporaryDirectory() as t:
            private = Path(t)/"private.env"
            places = (SITE_EXAMPLE/"resident/manifest.json").read_text()
            names = {n: "/x" if '"@@%s@@' % n in places else "x" for n in read_env(SITE_EXAMPLE/"resident/private.env.example")}
            names.update(NODE_A_HOME="/m", MAC_HOME="/m", NODE_B_HOME="/p", NODEB_HOME="/p", REMOTE_HOME="/p")
            private.write_text("".join("%s=%s\n" % x for x in names.items()))
            private.chmod(0o600)
            rows = {r["target"]: r for r in resident.Plan(private, {}).rows if r["host"] in ("nodeb", "node-b")}
        space = {"__name__": "place", "__file__": "nodeb_place.py"}
        exec(compile((SLOT/"site/nodeb_place.py").read_text(), "nodeb_place.py", "exec"), space)
        for name in ("lf-site/code/lf_site_launch.py", "lf-site/code/lf_seat_site.py", "lf-site/code/lf_seat_cli.py", "lf-site/code/lf_protocol.py", "lf-site/code/lf_fixed_cores.py", "lf-site/code/lf_eval_pin.py", "lf-site/authority/site-profiles.json",
                     "lf-site/authority/seat-order.json", "eval-long/code/lf_eval_light.py", "eval-long/code/trial_budget.py", "eval-long/code/lf_fixed_cores.py", "eval-long/code/original_entrance.py", "eval-long/code/given_back.py"):
            self.assertIn("/p/.agent-infra-resident/"+GEN+"/"+name, rows)
        for name in ("lf-site.service", "lf-dev-seat.service", "lf-dev-seat.service.d/90-agentinfra-lf-limits.conf"):
            self.assertIn("/p/.config/systemd/user/"+name, rows)
        for name in space["EP_FILES"]:
            row = rows.get("/p/.agent-infra-resident/"+GEN+"/"+name)
            self.assertIsNotNone(row, "清单没有把它装到程序要找的地方："+name)
            self.assertEqual((int(row["dir_mode"] or "0700", 8) & 5, int(row["mode"], 8) & 4), (5, 4), "容器里读不到："+name)


if __name__ == "__main__":
    unittest.main()
