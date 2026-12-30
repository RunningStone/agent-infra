"""try_reboot.py [part/parts]   The whole recovery with a made-up pair of machines: once for each kind of restart, then broken off at every step and done again.
Real: the order of the steps, cold_renewal.py's locks, writes, copy of the renewal program and its order; the live program's own plan, admission and activation writers. Made up: Docker, launchd, SSH, the schedd, the stations, signing.
Only on the machine that has the live renewal program: it reads that program and a few records. Writes only a temporary folder. Ends with ALL PASS."""
import fcntl, json, os, re, runpy, shutil, sys, tempfile, time, types
from contextlib import contextmanager
from pathlib import Path
HERE = Path(__file__).resolve().parent; g = runpy.run_path(str(HERE/"reboot_watch.py"), run_name="try")["main"].__globals__; m = g["COLD"]; m["locate"](); order, w, hot, rebind, contract, _ = m["program"]()
REAL = dict(OLD=m["OLD"], SUP=m["SUP"], PLIST=m["PLIST"], law=m["read"](m["RUNTIME"]), plan=m["read"](m["SUP"]/"plan.json"), policy=m["read"](hot.LEGACY/"live-policy.json"), act=m["newest"]()); NAME = REAL["OLD"].name
top = Path(tempfile.mkdtemp(prefix="reboot-run.", dir=Path.home()/"Library/Caches")); GO = "msg_"+"0"*11; real = {k: m[k] for k in ("patiently", "successor")}; real_put, SITES = hot.put, ("mac", "nodeb"); g["START"] = 0
NEW = "<@@POOL_IPV4_PREFIX@@.%s?addrs=@@POOL_IPV4_PREFIX@@.%s&alias=%s&noUDP&sock=%s_9_%s>"
class World:
    def __init__(self, restarted=("mac", "nodeb"), stops=True, opened=True, work=False):
        t = Path(tempfile.mkdtemp(prefix="w.", dir=top)); now = int(time.time()); self.t, self.log, self.fail, self.restarted = t, [], None, set(restarted); self.home, self.retry, self.batches, self.legacy = t/"home", t/"retry", t/"batches", t/"legacy"; self.sup, self.state = self.home/"sup", self.home/"reboot"
        [p.mkdir(parents=True, mode=0o700) for p in (self.sup/"eval-declared/runs/r1", self.sup/"a2", self.sup/"journal", self.sup/"ready", self.home/"supervisor", self.retry, self.batches/REAL["act"]["batch"], self.legacy, self.state)]
        for p in (self.home/"supervisor/queue-mutation.lock", self.sup/"eval-declared/drive.lock"): p.touch()
        shutil.copytree(REAL["OLD"], self.retry/NAME, ignore=shutil.ignore_patterns("*.log", "window-msg_*")); put = lambda p, v: (p.write_bytes(v if isinstance(v, bytes) else (json.dumps(v)+"\n").encode()), p.chmod(0o400))
        put(self.batches/REAL["act"]["batch"]/"activation.json", {**REAL["act"], "common_not_after": now-60, "renew_at": now-1260, "activated_at": now-3650}); put(self.sup/"a2/hot-runtime.json", REAL["law"]); put(self.sup/"plan.json", REAL["plan"]); put(self.legacy/"live-policy.json", REAL["policy"]); put(self.sup/"OPEN.json", dict(generation=contract.GENERATION, not_after=now-660))
        if stops: put(self.sup/"STOP", dict(reason="native command failed", utc=now-300, generation="x")); put(self.legacy/"STOP", dict(generation="x", authority=order["go"], closed_at=now-300, reason="r"))
        self.plist = t/"agent.plist"; self.plist.write_bytes(REAL["PLIST"].read_bytes().replace(str(REAL["OLD"]).encode(), str(self.retry/NAME).encode())); self.agent = (7, NAME); self.sv = 0 if "mac" in restarted or stops else 55; self.gate = opened; self.opened = opened
        law = json.loads(REAL["law"]); self.pid = {s: {r: (0 if s in restarted else law[r+"_pids"][s]) for r in ("gateway", "tls")} for s in SITES}; self.bpid = dict(law["short_broker_pids"]); self.next, self.identity, self.pointer = 9000, REAL["act"]["batch"], {s: REAL["act"]["batch"] for s in SITES}
        self.ad = dict(json.loads(REAL["plan"])); self.sites = json.loads(REAL["plan"])["sites"]
        if "mac" in restarted: self.ad = {**self.ad, "schedd_address": NEW % ("3:19619", "3-19619", "submit", "schedd", "abcd"), "schedd_start": now-200}
        for s, (n, a) in dict(mac=("4", "@@LOCAL_MACHINE@@"), nodeb=("5", "@@REMOTE_MACHINE@@")).items():
            if s in restarted: self.sites[s] = {**self.sites[s], "address": NEW % (n+":19620", n+"-19620", a, "startd", "ef01"), "daemon_start": now-100}
        self.long, self.short, self.up, self.busy, self.held = False, None, True, set(), []; self.case = dict(what={{"mac": "mac", "nodeb": "nodeb"}[k]: dict(id="new-"+k, at=now-350) for k in restarted}, since=now, tries=1, state="waiting", why=""); self.jobs = [["submit@submit#40.0#1", "5", "0"]] if work else []; self.hist = [["j1", "4", "1", "0"]]; self.good = dict(at=now-400, boots={}, nodeb_at=now, open=opened, ledger=self.ledger()); self.wire()
    def step(self, name):
        self.log.append(name); assert name in ("health",) or os.path.lexists(self.sup/"ROTATION-PAUSE"), "without the pause: "+name
        if self.fail == name: self.fail = None; raise m["Stop"]("made up: "+name)
    def plan(self): return json.loads(m["read"](self.sup/"plan.json"))
    def law(self): return json.loads(m["read"](self.sup/"a2/hot-runtime.json"))
    def ledger(self): return dict(queue=self.jobs, history=self.hist, journal=[], ready=[], runs={"eval-declared/r1": []})
    def program(self): self.order, self.w, self.hot, self.rebind, self.contract, self.fence = order, self.W, hot, rebind, contract, types.SimpleNamespace(NativeGate=self.Gate)
    def marks(self): return {n: (p, p.read_bytes()) for n, p in dict(supervisor=self.sup/"STOP", entry=self.legacy/"STOP", pause=self.sup/"ROTATION-PAUSE").items() if os.path.lexists(p)}
    def supervisor_pid(self): return self.sv
    def supervisor_label(self): return "sv"
    def supervisor_on(self): self.step("supervisor"); assert not os.path.lexists(self.sup/"STOP") and not os.path.lexists(self.legacy/"STOP"); self.sv = self.new()
    def inside(self, which, *a):
        if "-schedd" in a: return json.dumps([dict(Name="submit@submit", MyAddress=self.ad["schedd_address"], DaemonStartTime=self.ad["schedd_start"], AuthenticatedIdentity=self.ad["schedd_subject"])])
        if a[0].endswith("condor_config_val"): return "/x/.schedd_address\n"
        if self.identity == REAL["act"]["batch"]: return "[]"
        return json.dumps([{"Name": "slot1@"+v[0], "Machine": v[0], "State": "Unclaimed", "Activity": "Idle", "@@NAMESPACE_UPPER@@Admission": False, "AuthenticatedIdentity": v[1], "LastHeardFrom": int(time.time()), "DaemonStartTime": self.sites[s]["daemon_start"], "MyAddress": self.sites[s]["address"]} for s, v in g["STATIONS"].items()])
    docker = ["docker"]
    def run(self, argv, seconds=0): assert argv[-1] == "/x/.schedd_address"; return self.ad["schedd_address"]+"\nmore\n"
    def view(self, site): return dict(gateway=dict(pid=self.pid[site]["gateway"], state=""), tls=dict(pid=self.pid[site]["tls"], state=""), broker=dict(pid=self.bpid[site], state=""), engine=True, busy=False, stop=False, gates={"nodeb/admission/99-gate.conf": True} if site == "nodeb" else {}, long_empty=[], boxes=dict(ep=dict(running=self.up, status="running" if self.up else "exited", dev=False)))
    def new(self): self.next += 1; return self.next
    def host_do(self, site, action, extra=None, seconds=0):
        if action == "look": return self.view(site)
        self.step(action+"-"+site); assert not self.gate, "the native gate is closed before anything is started"; did = []
        if action == "up" and not self.pid[site]["gateway"]: self.pid[site]["gateway"] = self.new(); did = ["gateway"]
        if action == "tls": assert not self.pid[site]["tls"] and self.pid[site]["gateway"] and extra["batch"] == self.batch; assert site == "nodeb" or self.pid["nodeb"]["tls"]; self.pid[site]["tls"] = self.new(); self.pointer[site] = extra["batch"]; did = ["tls"]
        return {**self.view(site), "started": did}
    def guest_broker(self): return self.bpid["mac"]
    def reading(self): return dict(observed_at=int(time.time())+1, sites={s: dict(lease_end=v["lease_end"]) for s, v in self.plan()["sites"].items()})
    def green(self, opened): self.step("health"); assert opened == self.opened; need = [self.sv, self.agent and self.agent[1] != NAME, self.gate == opened]; assert all(need), need; return {str(n): True for n in range(7)}
    def wire(self):
        me = self
        class Gate:
            def __init__(s, prod, limit): assert prod.pins == {k: me.ad[k] for k in ("schedd_address", "schedd_start")}, "the gate asks the queue at the address in the plan"; s.entry = dict(N=types.SimpleNamespace(OPEN=b"OPEN"))
            def close(s, where): me.log.append("gate-close"); me.gate = False
        self.Gate = Gate
        @contextmanager
        def one(name):
            if name in me.busy or name in me.held: raise BlockingIOError(35, name)
            me.held.append(name)
            try: yield
            finally: me.held.remove(name)
        def free(path):
            with open(path) as f: fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB); return True
        def stage(where, o, previous, due):
            with one("native"): pass
            with one("tls"): pass
            me.step("stage"); assert me.held == ["rotation-window"]; where.mkdir(); me.batch = where.name; me.until = int(time.time())+3590; assert o["go"] == GO
        self.W = dict(batch_name=lambda due: "b%06d" % (900000+me.new()), stage=stage, INFRASTRUCTURE_CEILING=9e9, single_operator=one, controller=lambda: dict(staged=lambda b: (me.batches/b, dict(not_before=int(time.time())), {}, {}, dict(common_not_after=me.until), "")))
        def production(w_, request, batch, release, where, lease): p = me.plan(); return {}, types.SimpleNamespace(pins={k: p[k] for k in ("schedd_address", "schedd_start")}, supervisor=types.SimpleNamespace(p=p, pending=lambda: me.short))
        def select(action, q, contract_):
            if action == "look": return {s: {} for s in SITES}
            me.step("select"); assert q["tls_pids"] == {s: me.pid[s]["tls"] for s in SITES} and q["gateway_pids"] == {s: me.pid[s]["gateway"] for s in SITES} and all(me.pid[s]["tls"] for s in SITES); me.pointer = {s: me.batch for s in SITES}; return {s: {} for s in SITES}
        def native(*a): me.step("native"); assert set(me.pointer.values()) == {me.batch}; me.identity = me.batch
        def idle(sup): me.step("idle"); assert all(sup.p["sites"][s][k] == me.sites[s][k] for s in SITES for k in ("address", "daemon_start"))
        def broker(site, batch, lease, law, look, rb, ct):
            assert law["short_broker_pids"][site] == me.bpid[site]
            if look: me.log.append("look"); m["need"](me.folder or site == "mac", "made up: an empty folder where the third slot is"); return {}
            me.step("broker-"+site); assert law["short_broker_pids"][site] == me.bpid[site] and batch == me.batch == me.identity and lease == me.until-600; me.bpid[site] = me.new(); return dict(pid=me.bpid[site])
        def agent_on(text): me.step("agent_on"); assert not me.held and free(me.home/"supervisor/queue-mutation.lock"); name, = {x for x in re.findall("a2-controller-r[0-9]+", text.decode())}; assert me.sv and name != NAME; me.agent = (8, name); d = me.retry/name/("release/continuity/window-"+GO); d.mkdir(); (d/"resident-controller-started.json").write_text("{}")
        def put(p, v, replace=False): assert p.name != "plan.json" or not me.sv, "the supervisor stops for good if its plan moves under it"; return real_put(p, v, replace=replace)
        def reopen(gate, raw): me.step("reopen"); assert me.sv and raw == b"OPEN" and not me.gate; me.gate = True
        def launch(argv, **k):
            if argv[1] == "kill": me.log.append("supervisor-term"); me.sv = 0; me.meanwhile()
            elif argv[1] == "bootout": me.log.append("agent-away"); me.agent = None
            else: raise AssertionError(argv)
        hot.ADMIN, hot.LEGACY, hot.put, hot.reopen_native, hot.deliver_native, hot.native_permissions, hot.check_native_recovery = self.sup, self.legacy, put, reopen, native, lambda p: me.step("ping") or {"ok": 1}, lambda p: None; hot.await_contexts = lambda q, b, a: me.step("contexts")
        g.update(subprocess=types.SimpleNamespace(run=launch, DEVNULL=0, PIPE=0, SubprocessError=OSError))
        m.update(RETRY=self.retry, BATCHES=self.batches, SUP=self.sup, RUNTIME=self.sup/"a2/hot-runtime.json", PAUSE=self.sup/"ROTATION-PAUSE", OLD=self.retry/NAME, PLIST=self.plist, production=production, ends=select, idle=idle, broker=broker, agent_on=agent_on, agent=lambda: me.agent, quiet=lambda p, sites=SITES: me.log.append("quiet") or (me.inner or me.starting()) and (_ for _ in ()).throw(m["Later"]("里面还有别的进程")), shut=lambda p, sites=SITES: me.log.append("shut"), tickets=lambda *a: me.long and (_ for _ in ()).throw(m["Later"]("有一张长票没收尾")), whole=lambda *a: me.log.append("whole"), patiently=lambda sec, words, probe: real["patiently"](min(sec, 2.2), words, probe),
                 successor=lambda *a: me.step("successor") or real["successor"](*a), LOCKS=[]); self.cold = m
    inner, folder, meanwhile, young = False, True, staticmethod(lambda: None), 0
    def starting(self): self.young -= 1; return self.young >= 0
    def go(self): self.log.clear(); return g["attempt"](self, GO, self.good, self.case, lambda words: None, lambda: None)
    def state_of(self): return {str(p.relative_to(self.t)): p.read_bytes() for p in self.t.rglob("*") if p.is_file() and p.name != "last-stack.json"}, self.gate, self.agent, self.sv, dict(self.bpid)
    def untouched(self, want, words):
        """A refusal: not a byte, not a process, no gate, and nothing closed after it either."""
        was = self.state_of(); state, said = self.go(); assert state == want and words in said, (state, said); assert self.state_of() == was and not [x for x in self.log if x not in ("quiet", "shut", "look")], self.log; return said
    def closed(self): return os.path.lexists(self.sup/"ROTATION-PAUSE") and not self.gate and self.agent is None
    def right(self):
        p, law, act = self.plan(), self.law(), json.loads((self.batches/self.batch/"activation.json").read_bytes()); lease = act["common_not_after"]-600
        assert not self.marks() and self.gate == self.opened and self.sv and {k: p[k] for k in ("schedd_address", "schedd_start")} == {k: self.ad[k] for k in ("schedd_address", "schedd_start")}
        assert all(p["sites"][s] == {**self.sites[s], "lease_end": lease} for s in SITES) and set(p) == set(json.loads(REAL["plan"])) and set(act) == set(REAL["act"]) and law["short_broker_pids"] == self.bpid and {r: law[r+"_pids"] for r in ("gateway", "tls")} == {r: {s: self.pid[s][r] for s in SITES} for r in ("gateway", "tls")} and set(law) == set(json.loads(REAL["law"]))
        pol = json.loads(m["read"](self.legacy/"live-policy.json")); was = json.loads(REAL["policy"]); assert {k for k in pol if pol[k] != was[k]} <= {"not_after", "schedd_address_sha256"} and pol["schedd_address_sha256"] == m["digest"]((self.ad["schedd_address"]+"\nmore\n").encode()); assert (pol["not_after"] == lease) == self.opened == (json.loads(m["read"](self.sup/"OPEN.json"))["not_after"] == lease)
        a = json.loads((self.retry/self.agent[1]/"release/continuity/authority.json").read_bytes()); assert {k for k in a if a[k] != order[k]} <= {"go", "not_before", "anchor_batch", "anchor_activation_sha256", "a2_hot_runtime_sha256"} and a["anchor_batch"] == self.batch and a["a2_hot_runtime_sha256"] == m["digest"](m["read"](self.sup/"a2/hot-runtime.json")); return True
STEPS = ["up-mac", "up-nodeb", "stage", "tls-nodeb", "tls-mac", "select", "contexts", "native", "ping", "idle", "broker-nodeb", "broker-mac", "successor", "supervisor", "reopen", "agent_on", "health"]
part, parts = (int(x) for x in (sys.argv[1] if len(sys.argv) > 1 else "0/1").split("/"))
def ok(*a): print("ok ", *a, flush=True)
if part == 0:
    for kind in (("mac",), ("nodeb",), ("mac", "nodeb")):
        s = World(kind); state, words = s.go(); assert state == "done" and s.right(), (state, words); assert [x for x in s.log if x.startswith("tls-")] == ["tls-"+x for x in ("nodeb", "mac") if x in kind]; ok("restart of", "+".join(kind), "|", " ".join(s.log))
    s = World(("nodeb",), stops=False); assert s.go()[0] == "done" and s.right() and s.log.index("agent-away") < s.log.index("supervisor-term") < s.log.index("gate-close"); ok("a supervisor that still runs leaves before its plan changes")
    s = World(("nodeb",), stops=False); s.sv = 0; s.agent = None; assert s.go()[0] == "done" and s.right() and "supervisor-term" not in s.log; ok("supervisor and renewal program taken away before: the same")
    s = World(); s.up = False; assert s.go()[0] == "done" and "quiet" not in s.log[:s.log.index("up-mac")]; ok("an execution container that the restart took away runs nothing, so it is not asked")
    s = World(); (s.batches/"b899999").mkdir(); (s.batches/"b899999/a2-hot-attempt.json").write_text(json.dumps(dict(at=int(time.time())))); ok("a renewal cut in half: for a person, nothing is touched |", s.untouched("person", "换批的半路"))
    s = World(); (s.batches/REAL["act"]["batch"]/"a2-hot-attempt.json").write_text(json.dumps(dict(at=0))); s.untouched("person", "换批的半路"); ok("the batch in force was never finished: for a person too")
    for name in ("native", "tls"):
        s = World(("nodeb",), stops=False); s.busy = {name}; s.untouched("busy", "正在签发或换批"); s.busy = set(); assert s.go()[0] == "done" and s.right()
    ok("the renewal program is signing or switching over: not a byte and no process is touched; once it is through, the recovery runs")
    s = World(("nodeb",), stops=False); held = open(s.home/"supervisor/queue-mutation.lock"); fcntl.flock(held, fcntl.LOCK_EX); real_lock = m["lock"]; m["lock"] = lambda path, until: real_lock(path, time.monotonic()+.1); s.untouched("busy", "拿着锁"); held.close(); m["lock"] = real_lock; ok("the queue is being written to: the same")
    for theirs in (dict(phase="whole-install", go="msg_"+"1"*12, seal="s"), dict(reason="reboot", go=GO, at=1, boots={}), dict(generation="x", batch="b1", go="msg_1", at=1, stage_sha256="s")):
        s = World(("nodeb",), stops=False); m["swap"](s.sup/"ROTATION-PAUSE", m["encode"](theirs)); s.untouched("person", "不是这次恢复立的")
    ok("a pause of the installer, one that only looks like ours, one of the renewal program itself: nothing is touched")
    s = World(opened=False); assert s.go()[0] == "done" and s.right() and "reopen" not in s.log; ok("closed before the restart: stays closed")
    s = World(work=True); ok("work in the queue: nothing is touched, not a try |", s.untouched("under", "1 个作业"))
    g["START"] = 90; s = World(); s.up = False; s.young = 2; assert s.go()[0] == "done" and s.right(); g["START"] = 0; ok("the stations that it has started still run their own benchmark: it waits for them")
    s = World(); s.inner = True; ok("a job inside a station: the same |", s.untouched("under", "别的进程"))
    s = World(); s.short = "j"; ok("a short ticket that was not closed: for a person, and the supervisor that holds it goes on |", s.untouched("person", "短票"))
    s = World(); s.long = True; ok("a long ticket that was not closed: for a person |", s.untouched("person", "长票"))
    s = World(); s.good["ledger"] = {**s.good["ledger"], "history": [["j2", "4", "1", "0"]]+s.hist}; s.untouched("person", "少了东西"); ok("a finished job is missing from the history: for a person")
    s = World(); s.good["at"] = int(time.time()); s.untouched("person", "STOP"); ok("a stop from before the restart: nothing is touched")
    s = World(("nodeb",), stops=False); s.meanwhile = lambda: s.jobs.append(["submit@submit#41.0#1", "1", "0"]); state, words = s.go(); assert state == "under" and s.closed() and "stage" not in s.log; ok("a job that came in while the supervisor stopped: closed, nothing signed |", words)
    # what is put aside is what was judged
    s = World(); path = s.sup/"STOP"; new = m["encode"](dict(reason="maintenance", utc=int(time.time()), generation="x")); real_succ = m["successor"]; m["successor"] = lambda *a: (real_succ(*a), m["swap"](path, new)); state, words = s.go(); assert state == "person" and path.read_bytes() == new and os.path.lexists(s.legacy/"STOP") and s.closed(), (state, words); ok("somebody sets another STOP on the way: it stays, and so does the entry's |", words[:60])
    s = World(); real_on = m["agent_on"]; theirs = m["encode"](dict(reason="manual")); m["agent_on"] = lambda text: (real_on(text), m["swap"](s.sup/"ROTATION-PAUSE", theirs)); state, words = s.go(); assert state == "person" and (s.sup/"ROTATION-PAUSE").read_bytes() == theirs and s.closed(), (state, words); state, words = s.go(); assert state == "person" and (s.sup/"ROTATION-PAUSE").read_bytes() == theirs; ok("somebody exchanges the pause on the way: it stays, the gate is shut again, and no later try takes it for ours")
    s = World(); x = s.t/"x"; x.write_bytes(b"one"); before = x.read_bytes()
    try: g["put_aside"](x, b"two", "y"); raise SystemExit("NOT REFUSED")
    except g["Person"]: assert x.read_bytes() == b"one" and not (s.t/"y").exists()
    g["put_aside"](x, b"one", "y"); assert (s.t/"y").read_bytes() == b"one" and not x.exists(); ok("a stop is moved only if its bytes are the ones that were judged")
    s = World(); s.ad = {**s.ad, "schedd_subject": "someone@else"}; ok("another queue answers: not taken, and nothing is touched |", s.untouched("failed", "应答的队列不是登记的那个")[:80])
    s = World(); s.folder = False; ok("the gate files of a station are not the approved ones: seen before anything is touched |", s.untouched("failed", "made up: an empty folder"))
    s = World(); s.sites["nodeb"]["address"] = s.sites["nodeb"]["address"].replace("89.5", "89.6"); state, words = s.go(); assert state == "failed" and s.closed(); ok("a station from another place: not taken |", words[:90])
if part == 0:
    live = (REAL["SUP"]/"a2-v2/supervisor.py").read_text(); missing = [w for w in g["OWN"] if " " in w and '"'+w+'"' not in live]; assert not missing, missing; ok("the reasons are those that the live supervisor writes")
for n, name in enumerate(STEPS):
    if n % parts == part:
        s = World(); s.fail = name; state, words = s.go(); assert state == "failed" and "made up: "+name in words or name in ("ping", "idle", "health"), (state, words)
        if state == "failed": assert s.closed(), (name, s.gate, s.agent, s.marks()); time.sleep(1.1); state, words = s.go(); assert state == "done", (name, words)
        assert s.right(); ok("broken off at %-12s closed, then done" % name if s.log.count(name) < 2 or name not in ("ping", "idle", "health") else "one bad answer at %s is asked again" % name)
shutil.rmtree(top); print("ALL PASS")
