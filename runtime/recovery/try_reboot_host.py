"""try_reboot_host.py    reboot_host.py against real files in a temporary folder. Real: hot-epochs.py, phase-pointer.py, relay-data-route.py with its gateway. Stand-ins: Docker, launchctl, systemctl, ps, the certificates.
Only on the machine that has the live relay code: it copies three program files from there. Nothing live is touched. Ends with ALL PASS."""
import io, asyncio, contextlib, hashlib, json, os, pwd, runpy, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time, types
from pathlib import Path
HERE = Path(__file__).resolve().parent; UID = os.getuid(); HOME = Path(pwd.getpwuid(UID).pw_dir)
GEN = "@@GENERATION@@"; LIVE = HOME/"@@RESIDENT_DOTDIR@@"/GEN/"transport"
top = Path(os.path.realpath(tempfile.mkdtemp(prefix="rb.", dir="/private/tmp"))); sha = lambda b: hashlib.sha256(b).hexdigest()
h = runpy.run_path(str(HERE/"reboot_host.py"), run_name="try")["main"].__globals__
def put(p, v, mode=0o400):
    p.parent.mkdir(parents=True, exist_ok=True); p.unlink(missing_ok=True); p.write_bytes(v if isinstance(v, bytes) else (json.dumps(v)+"\n").encode()); p.chmod(mode)
def refused(words, call, part=""):
    try: call()
    except Exception as e:
        assert part in str(e), (part, str(e)); print("ok  refused:", words, "|", str(e)[:100]); return
    raise SystemExit("NOT REFUSED: "+words)
CLOSED = b"@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n@@NAMESPACE_UPPER@@RunId = UNDEFINED\n"; real_sleep = time.sleep; h["time"] = types.SimpleNamespace(**{k: getattr(time, k) for k in ("time", "monotonic")}, sleep=lambda s: real_sleep(min(s, .02)))
subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", top/"k.pem", "-out", top/"c.pem", "-subj", "/CN=try", "-days", "2"], check=True, stderr=subprocess.DEVNULL)
class World:
    """One end: its files, its containers, its two services."""
    def __init__(self, site="nodeb", stale=True):
        self.top = Path(tempfile.mkdtemp(prefix="w.", dir=top)); self.site, self.log, self.leaves, self.unit = site, [], set(), dict(gateway=("not-found" if site == "nodeb" else "inactive", 0), tls=("not-found" if site == "nodeb" else "inactive", 0)); self.listeners = []; self.dead = False
        root = self.top/"@@RESIDENT_DOTDIR@@"/GEN; base = root/"transport"; (base/"hot-code").mkdir(parents=True); base.chmod(0o700); (base/"empty").mkdir(); self.root, self.base = root, base
        for n in ("phase-pointer.py", "hot-epochs.py", "hot-relay.py"): put(base/"hot-code"/n, (LIVE/"hot-code"/n).read_bytes())
        put(base/"relay-data-route.py", (LIVE/"relay-data-route.py").read_bytes(), 0o444); route = sha((base/"relay-data-route.py").read_bytes()); self.now = int(time.time())
        self.ids = dict(cm="a"*64, submit="b"*64) if site == "nodeb" else dict(mac="d"*64); self.ep = "e"*64; self.image = runpy.run_path(str(base/"relay-data-route.py"))["IMAGE"][site]
        put(base/"gateway.json", dict(site=site, generation=GEN, relay_ids=self.ids, script_sha256=route, docker_config=str(base/"empty"), not_after=self.now+99999)); put(base/"locator-envelope.json", dict(site=site, generation=GEN, not_before=1, not_after=self.now+99999))
        self.sock = self.top/"s/gateway.sock"; self.engine = self.top/"docker.sock"; self.keep = socket.socket(socket.AF_UNIX); self.keep.bind(str(self.engine))
        if stale: self.sock.parent.mkdir(mode=0o700); one = socket.socket(socket.AF_UNIX); one.bind(str(self.sock)); one.close()
        for n in ("nodeb/admission/99-gate.conf", "nodeb/admission/97-eval-declared.conf", "a2-ep-admission/99-gate.conf"): put(root/n, CLOSED, 0o444)
        put(root/"nodeb/profile.json", {"ep_id": self.ep})
        self.box = {i: dict(run=False, started="old", image=self.image, policy="no", count=0) for i in (*self.ids.values(), self.ep)}; put(base/"hot-epochs.json", self.pointer("b500001", self.now-7000)); (self.top/"Library/LaunchAgents").mkdir(parents=True)
    def pointer(self, name, issued):
        return dict(generation=GEN, site=self.site, active=name, epochs=[dict(batch=name, profile=str(self.base/"gateway.json"), issued_at=issued, expires_at=issued+3590, transport_not_after=issued+3530, pair="y", pair_sha256="0"*64)])
    def q(self, **more): return {"ep": self.ep, "code": {}, "wait": 1, **more}
    def ask(self, *argv, ok=True, seconds=0, env=None):
        a = list(map(str, argv)); end = self.end()
        def no(words):
            if ok: raise h["Refused"](words)
            return None
        if "--host" in a:
            b = a[a.index("--host")+2:]
            if self.dead: return no("no engine")
            if b[0] == "version": return "29\n"
            if b[1] == "inspect":
                x = self.box[b[2]]; return json.dumps([dict(Id=x.get("id", b[2]), Image=x["image"], Name="/"+b[2][:3], RestartCount=x["count"], HostConfig=dict(RestartPolicy=dict(Name=x["policy"])), State=dict(Running=x["run"], StartedAt=x["started"], ExitCode=1, Status="running" if x["run"] else "exited"), Mounts=[])])
            if b[1] == "start":
                self.log.append("start "+b[2][0]); x = self.box[b[2]]; x.update(run=True, started=str(time.time()))
                if b[2][0] in self.leaves: threading.Timer(.01, lambda: x.update(run=False)).start(); 
                return ""
            if b[1] == "logs": return "refused closed bootstrap\n"
        if a[0].endswith("launchctl"):
            role = a[-1].rsplit("-", 1)[1]
            if a[1] == "print":
                s, p = self.unit[role]; return "x\n\targuments = {\n\t\t"+"\n\t\t".join(end.argv(role))+"\n\t}\n"+("\tpid = %d\n" % p if p else "")
            self.run_role(role); return ""
        if a[0].endswith("systemctl"):
            role = "gateway" if "gateway" in " ".join(a) else "tls"; s, p = self.unit[role]
            if a[2] == "reset-failed": self.log.append("reset "+role); self.unit[role] = ("not-found", 0); return ""
            return "LoadState=%s\nActiveState=%s\nMainPID=%d\nExecStart={ argv[]=%s ; }\n" % ("not-found" if s == "not-found" else "loaded", "inactive" if s == "not-found" else s, p, " ".join(end.argv(role)))
        if a[0].endswith("systemd-run"):
            role = "gateway" if "gateway" in a[2] else "tls"; assert self.unit[role][0] == "not-found"; self.args = a; self.run_role(role); return ""
        if a[0].endswith("ps"): return "%d %s\n" % (UID, " ".join(["/x/python3"]+end.argv("gateway" if a[3] == "4001" else "tls")[1:]))
        raise AssertionError(a)
    def end(self):
        if not hasattr(self, "_end"): self._end = h["End"](self.site); self._end.socket, self._end.exe, self._end.engine = self.sock, "docker", str(self.engine)
        return self._end
    def run_role(self, role):
        self.log.append("run "+role)
        if role == "gateway":
            assert not os.path.lexists(self.sock), "the real gateway refuses a socket that is there"
            s = socket.socket(socket.AF_UNIX); s.bind(str(self.sock)); self.sock.chmod(0o600); s.listen(8); self.listeners.append(s); self.unit[role] = ("active", 4001)
        else:
            self.unit[role] = ("active", 4002); self.relay()
    def relay(self):
        """The real reader of the pointer, as the TLS relay makes it at its start."""
        ep = runpy.run_path(str(self.base/"hot-code/hot-epochs.py")); route = types.SimpleNamespace(UNDERLAY=dict(mac="1", nodeb="2"), HOST_PORT=19641, profile=lambda p, g: json.loads(p.read_bytes()), contexts=lambda p: tuple(ssl.create_default_context() for _ in "ab"))
        keep = os.getpid; os.getpid = lambda: 4002
        try: self.got = ep["EpochFile"](self.base/"hot-epochs.json", route, self.now+99999).current()
        finally: os.getpid = keep
    def use(self):
        make = h["End"].__init__ if not hasattr(World, "init") else World.init; World.init = make; me = self
        def init(e, site, code=None): make(e, site, code); e.socket, e.exe, e.engine = me.sock, "docker", str(me.engine); e.route = {**e.route, "UNDERLAY": dict(mac="127.0.0.1", nodeb="127.0.0.1"), "HOST_PORT": 19641}
        h["End"].__init__ = init; h.update(ROOT=self.root, BASE=self.base, ask=self.ask, boot_of=lambda site: {"id": BOOT % 1, "at": 5}); h["pwd"] = types.SimpleNamespace(getpwuid=lambda u: types.SimpleNamespace(pw_dir=str(self.top)))
        if self.site == "mac":
            import plistlib
            for role in ("gateway", "tls"): put(self.top/("Library/LaunchAgents/%s%s.plist" % (h["AGENT"] % "synthetic", role)), plistlib.dumps(dict(ProgramArguments=h["End"]("mac").argv(role))), 0o644)
        return self
BOOT = "0000000%d-0000-4000-8000-000000000000"
def proof(w, name, issued, life=3590):
    d = w.base/"@@CERT_PREFIX@@"/name; put(d/"ca.pem", (top/"c.pem").read_bytes()); p = dict(cert_file=str(d/name/"leaf.pem"), key_file=str(w.base/name/"keys/leaf.key"), ca_file=str(d/"ca.pem"), peer_name="peer", peer_sha256=sha(name.encode()))
    return dict(generation=GEN, batch=name, port=19641, lanes=["C", "S", "E"], not_after=issued+life, profiles=dict(mac=p, nodeb=p))
def fresh(w, name="b500009"): t = int(time.time()); p = proof(w, name, t); return w.q(batch=name, pair=p, issued_at=t, transport_end=p["not_after"]-60)
# ---- the gate rule on the live texts
for text, ok in ((b"@@NAMESPACE_UPPER@@LongAdmission = FALSE\n@@NAMESPACE_UPPER@@LongUntil = 0\n@@NAMESPACE_UPPER@@LongRun = UNDEFINED\n", True), (b"@@NAMESPACE_UPPER@@EvalAdmission = TRUE\n@@NAMESPACE_UPPER@@EvalUntil = 9\n", False), (b"@@NAMESPACE_UPPER@@EvalAdmission = FALSE\n@@NAMESPACE_UPPER@@EvalUntil = 9\n", False), (b"@@NAMESPACE_UPPER@@Run = UNDEFINED\n", False), (b"", False)): assert h["shut"](text.decode()) is ok
print("ok  a gate counts as closed only with every admission FALSE and every end 0")
# ---- up
for site, order in (("nodeb", ["start a", "start b", "start e", "run gateway"]), ("mac", ["start d", "start e", "run gateway"])):
    w = World(site).use(); r = h["main"](site, "up", w.q()); assert w.log == order, w.log; assert r["gateway"] == {"state": "active", "pid": 4001} and r["tls"]["pid"] == 0 and (w.sock.parent/"gateway.sock.left").exists(); print("ok ", site, "from nothing:", w.log)
    w.log.clear(); again = h["main"](site, "up", w.q()); assert w.log == [] and again["started"] == []; print("ok ", site, "a second time starts nothing")
w = World().use(); h["main"]("nodeb", "up", w.q()); want = {"--property=Type=exec", "--property=Restart=no", "--property=KillSignal=SIGTERM", "--property=SendSIGKILL=no", "--property=CPUQuota=10%", "--property=MemoryMax=96M", "--property=TasksMax=112"}; assert want <= set(w.args) and "--unit=@@NAMESPACE@@-prod-gateway-v1.service" in w.args; print("ok  the NODEB gateway gets the name and limits it has today")
w = World(stale=False).use(); h["main"]("nodeb", "up", w.q()); assert w.log[-1] == "run gateway"; print("ok  no socket folder at all")
w = World().use(); w.unit["gateway"] = ("failed", 0); h["main"]("nodeb", "up", w.q()); assert w.log[-2:] == ["reset gateway", "run gateway"]; print("ok  a unit that failed is reset once")
for name in ("nodeb/admission/99-gate.conf", "nodeb/admission/97-eval-declared.conf", "a2-ep-admission/99-gate.conf"):
    w = World().use(); put(w.root/name, CLOSED.replace(b"FALSE", b"TRUE").replace(b"= 0", b"= 9"), 0o444); refused("open gate "+name, lambda: h["main"]("nodeb", "up", w.q()), "没关"); assert w.log == []
w = World().use(); w.leaves = {"e"}; refused("the execution container leaves again", lambda: h["main"]("nodeb", "up", w.q()), "又退了"); assert "run gateway" not in w.log and w.log.count("start e") == 1
w = World().use(); w.box[w.ep]["id"] = "f"*64; refused("another container than on record", lambda: h["main"]("nodeb", "up", w.q()), "登记的那个"); assert "start e" not in w.log
w = World().use(); put(w.base/"STOP", {}); refused("a stop on the relays", lambda: h["main"]("nodeb", "up", w.q()), "停止标记"); assert w.log == []
w = World().use(); w.dead = True; refused("no Docker", lambda: h["main"]("nodeb", "up", w.q()), "Docker"); assert w.log == [] and h["main"]("nodeb", "look", w.q())["engine"] is False
w = World(stale=False).use(); w.sock.parent.mkdir(mode=0o700); s = socket.socket(socket.AF_UNIX); s.bind(str(w.sock)); s.listen(1); refused("a stranger listens there", lambda: h["main"]("nodeb", "up", w.q()), "还有人在听"); assert os.path.lexists(w.sock); s.close()
w = World(stale=False).use(); put(w.sock, b"x"); w.sock.parent.chmod(0o700); refused("no socket in its place", lambda: h["main"]("nodeb", "up", w.q()), "别的东西"); assert w.sock.read_bytes() == b"x"
w = World().use(); refused("other relay code", lambda: h["main"]("nodeb", "up", w.q(code={"hot-relay.py": "0"*64})), "登记的不一样")
# ---- a batch that is still in force
for site in ("nodeb", "mac"):
    w = World(site, stale=False).use(); d = w.base/"hot-b500001"; pair = proof(w, "b500001", w.now-600); put(d/"tls-pair.json", pair); prof = w.base/"hot-b500001.json"; put(prof, {**pair["profiles"][site], "generation": GEN, "site": site, "tls_uid": UID, "gateway_uid": UID, "stop_file": str(w.base/"STOP"), "not_after": w.now+2930})
    row = w.pointer("b500001", w.now-600); row["epochs"][0].update(profile=str(prof), expires_at=pair["not_after"], pair=str(d/"tls-pair.json"), pair_sha256=sha((d/"tls-pair.json").read_bytes())); put(w.base/"hot-epochs.json", row); kept = (w.base/"hot-epochs.json").read_bytes()
    r = h["main"](site, "up", w.q()); assert r["started"][-1] == "tls" and r["tls"]["pid"] == 4002 and r["loaded"]["active"] == "b500001" and (w.base/"hot-epochs.json").read_bytes() == kept; print("ok ", site, "a batch still in force: the TLS relay comes back with it, the pointer is not touched")
    w = World(site, stale=False).use(); row["epochs"][0]["pair_sha256"] = "0"*64; put(w.base/"hot-epochs.json", row); r = h["main"](site, "up", w.q()); assert "tls" not in r["started"] and "run tls" not in w.log; print("ok ", site, "its papers are not those on record: left alone, everything else is up")
# ---- what the boot unit needs
w = World().use(); (w.root/"reboot").mkdir(mode=0o700); f = {"ep": "e"*64, "code": {}, "wait": 900}; h["main"]("nodeb", "note", w.q(facts=f)); h["main"]("nodeb", "note", w.q(facts=f)); assert json.loads((w.root/"reboot/facts.json").read_bytes()) == f; print("ok  what the boot unit needs is kept"); refused("on the wrong end", lambda: h["main"]("mac", "note", w.q(facts=f)), "这一端")
# ---- tls
for site in ("nodeb", "mac"):
    w = World(site).use(); q = fresh(w); refused("TLS before the gateway", lambda: h["main"](site, "tls", q), "网关"); before = (w.base/"hot-epochs.json").read_bytes(); h["main"](site, "up", w.q())
    try: w.relay(); raise SystemExit("the real relay took an ended batch")
    except ValueError as e: assert str(e) == "no live selected epoch"; print("ok  the real relay does not start on an ended batch |", e)
    r = h["main"](site, "tls", q); assert r["tls"] == {"state": "active", "pid": 4002} and w.got.epoch.batch == "b500009" == r["pointer"] == r["loaded"]["active"] and (w.base/"hot-b500009-reboot-prior.json").read_bytes() == before; print("ok ", site, "the real reader takes the new batch, the prior pointer is kept")
    refused("a TLS relay that runs", lambda: h["main"](site, "tls", fresh(w, "b500010")), "自己会换批"); w.unit["tls"] = ("failed" if site == "nodeb" else "inactive", 0); h["main"](site, "tls", q); print("ok ", site, "the same batch again after a start that failed")
w = World().use(); h["main"]("nodeb", "up", w.q()); q = fresh(w); q["issued_at"] = w.now-7000; refused("a batch that is not newer", lambda: h["main"]("nodeb", "tls", q), "更新的一批"); q = fresh(w); q["transport_end"] = int(time.time())+60; refused("a batch that is nearly over", lambda: h["main"]("nodeb", "tls", q), "期限不能用")
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.listen(1); w = World().use(); h["main"]("nodeb", "up", w.q()); put_init = h["End"].__init__
def taken(e, site, code=None): put_init(e, site, code); e.route["HOST_PORT"] = port
h["End"].__init__ = taken; quick = h["until"]; h["until"] = lambda sec, *a, **k: quick(min(sec, .3), *a, **k); q = fresh(w); q["pair"]["port"] = port; refused("the port is taken", lambda: h["main"]("nodeb", "tls", q), "还被占着"); assert "run tls" not in w.log; s.close(); h["until"] = quick
# ---- the site service of the developers' slot
w = World().use(); h["WANTS"] = w.top/".config/systemd/user/default.target.wants"; plain, seen, good = h["ask"], [], [True]
def service(*a, ok=True, seconds=0, env=None): seen.append(a); h["need"](good[0] or "site-verify" not in a, "没过"); return ""
h["ask"] = service; assert h["seats"]() == "没有装" and seen == []
put(h["WANTS"].parent/"lf-site.service", b"x", 0o600); h["seats"](); assert seen == [("/usr/bin/systemctl", "--user", "restart", "lf-site.service"), ("/usr/bin/python3", "-IBS", str(w.root/"lf-site/code/nodeb_place.py"), "site-verify")]
good[0] = False; refused("the site service does not hold up", h["seats"], "没过"); h["ask"] = plain; print("ok  the site service: skipped if it is not installed, or else restarted and then checked")
# ---- the boot unit
def facts(w, units=()): put(w.root/"reboot/facts.json", w.q()); put(w.root/"reboot/installed-boot.json", {"id": BOOT % 0}); put(w.root/"reboot/boot-units.json", {"units": list(units)}); return w
w = facts(World().use()); out = open(os.devnull, "w")
with contextlib.redirect_stdout(out): assert h["boot"]() == 0
row = json.loads((w.root/("reboot/boot-%s.json" % (BOOT % 1))).read_bytes()); assert row["ok"] and row["tries"] == 1 and row["started"][-1] == "gateway"; refused("a second run in the same boot after success", h["boot"], "次数用完了")
w = facts(World().use()); put(w.root/"nodeb/profile.json", {"ep_id": "9"*64}); w.box["9"*64] = dict(w.box[w.ep]); refused("the Mac asks for another execution container than the station has on record", lambda: h["main"]("nodeb", "up", w.q()), "不是同一个"); assert w.log == []
with contextlib.redirect_stdout(out): assert h["boot"]() == 0
assert "start 9" in w.log and "start e" not in w.log; print("ok  after an exchange of the execution container a boot starts the new one, not the old one")
w = facts(World().use()); w.leaves = {"e"}
with contextlib.redirect_stdout(out): assert [h["boot"](), h["boot"]()] == [1, 1]
refused("a third run after two failures", h["boot"], "次数用完了"); row = json.loads((w.root/("reboot/boot-%s.json" % (BOOT % 1))).read_bytes()); assert row["tries"] == 2 and not row["ok"] and "又退了" in row["why"]
h["boot_of"] = lambda site: {"id": BOOT % 2, "at": 6}; w.leaves = set()
with contextlib.redirect_stdout(out): assert h["boot"]() == 0
print("ok  the next boot has its own tries")
w = facts(World().use()); h["boot_of"] = lambda site: {"id": BOOT % 0, "at": 5}; there = sorted(os.listdir(w.root/"reboot"))
with contextlib.redirect_stdout(out): assert h["boot"]() == 0
assert w.log == [] and sorted(os.listdir(w.root/"reboot")) == there; print("ok  the user manager starts again without the machine: the boot id is the one of the installation, nothing is done")
for empty in ("", "\n", None): h["boot_of"] = lambda site: {"id": empty or "", "at": 5}; refused("an empty boot id", h["boot"], "开机编号是空的")
h["boot_of"] = lambda site: {"id": BOOT % 1, "at": 5}; (w.root/"reboot/installed-boot.json").unlink(); refused("nobody wrote down the boot of the installation", h["boot"], ""); assert w.log == []
assert h["baseline"](True) == BOOT % 1 == h["baseline"]() and h["baseline"](False) is None and not (w.root/"reboot/installed-boot.json").exists() and h["baseline"](False) is None; print("ok  the installation writes its boot down, and takes it away again")
w = facts(World().use(), ["@@NAMESPACE@@-one.service", "@@NAMESPACE@@-two.service", "@@NAMESPACE@@-gone.service"]); h["WANTS"] = w.top/".config/systemd/user/default.target.wants"; [put(h["WANTS"].parent/n, b"x", 0o600) for n in ("@@NAMESPACE@@-one.service", "@@NAMESPACE@@-two.service")]; plain, up = h["ask"], {"@@NAMESPACE@@-two.service"}
def units(*a, ok=True, seconds=0, env=None):
    n = a[-1] if a[2] in ("is-active", "start") else a[3]
    if not n.startswith("@@NAMESPACE@@-") or "prod" in n: return plain(*a, ok=ok)
    if a[2] == "is-active": return "active" if n in up else None
    if a[2] == "start": w.log.append("unit "+n); up.add(n); return ""
    return "ActiveState=%s\nFragmentPath=%s\n" % ("active" if n in up else "inactive", h["WANTS"].parent/n)
h["ask"] = lambda *a, **k: units(*a, **k) if a[0].endswith("systemctl") else plain(*a, **k)
got = h["companions"](); assert got == {"@@NAMESPACE@@-one.service": "started", "@@NAMESPACE@@-two.service": "started", "@@NAMESPACE@@-gone.service": "单元文件不在"} and [x for x in w.log if x.startswith("unit")] == ["unit @@NAMESPACE@@-one.service"], got
put(w.root/"reboot/boot-units.json", {"units": ["@@REMOTE_RUNNER_SERVICE@@"]}); refused("a unit of somebody else in the list", h["companions"], "名单"); h["ask"] = plain; print("ok  units of ours are started after a boot, each only if it does not run; one that is missing does not stop the others"); w = facts(World().use()); w.dead = True
with contextlib.redirect_stdout(out): assert h["boot"]() == 1
print("ok  Docker does not come: waits, writes down why, ends"); 
# ---- the links of the boot units
w = World().use(); (w.root/"reboot").mkdir(mode=0o700); shared = dict(pid="77", start="1234"); plain = h["ask"]
def only_asked(*a, ok=True, seconds=0, env=None): assert a[:4] == ("/usr/bin/systemctl", "--user", "show", "@@REMOTE_DOCKER_SERVICE@@"), a; return "MainPID=%(pid)s\nExecMainStartTimestampMonotonic=%(start)s\n" % shared
h["WANTS"] = w.top/".config/systemd/user/default.target.wants"; refused("no unit file yet", lambda: h["links"](True), "没放好"); [put(h["WANTS"].parent/n, b"x", 0o600) for n in h["UNITS"]]
assert not any(h["links"](None).values()) and all(h["links"](True).values()) and all(h["links"](True).values()) and not any(h["links"](False).values()) and not any(h["links"](False).values()); (h["WANTS"]/h["UNITS"][0]).write_bytes(b"theirs"); refused("somebody else's file in the place of the link", lambda: h["links"](False), "另一个"); (h["WANTS"]/h["UNITS"][0]).unlink(); print("ok  the boot units are linked and unlinked, twice as well as once")
told = io.StringIO()
def step(name):
    """The part of the program that the installer calls, word for word, with everything around it made up."""
    text = (HERE/"reboot_host.py").read_text(); i = text.index('if __name__ == "__main__" and sys.argv[1:] in (["link"]'); part = text[i:text.index('if __name__ == "__main__"', i+1)]; ended = []
    def leave(code=0): ended.append(code); raise SystemExit(code)
    space = {**h, "__name__": "__main__", "sys": types.SimpleNamespace(argv=["x", name], exit=leave, stderr=told)}
    with contextlib.redirect_stdout(open(os.devnull, "w")), contextlib.suppress(SystemExit): exec(part, space)
    return ended[0]
h["ask"] = only_asked; assert [step(n) for n in ("unlinked", "link", "linked", "link", "linked")] == [0]*5 and step("unlinked") == 1
shared["pid"] = "78"; assert "不是安装时" in step("linked") and "不是安装时" in step("link"); print("ok  putting the links there and checking them wants the very Docker of the installation")
assert not told.getvalue() and step("unlink") == 0 and step("unlinked") == 0 and told.getvalue().count("不挡退回：Docker 不是安装时那个进程") == 2; print("ok  somebody has restarted Docker since: that is told, and the links are taken away and seen to be gone all the same")
def silent(*a, **k): raise subprocess.TimeoutExpired("systemctl", 1)
h["ask"] = silent; assert step("unlink") == 0 and step("unlinked") == 0 and told.getvalue().count("说不出 Docker") == 2; print("ok  systemctl does not answer: the same")
h["ask"] = only_asked; h["boot_of"] = lambda site: {"id": BOOT % 9, "at": 9}; assert step("link") == 0 and step("linked") == 0 and step("unlink") == 0; print("ok  after another boot the Docker of that boot counts"); h["ask"] = plain
# ---- the real gateway and a socket that was left behind
w = World("mac").use(); r = runpy.run_path(str(w.base/"relay-data-route.py"), run_name="real")["gateway"].__globals__; r["GATEWAY_SOCKETS"] = dict(mac=str(w.sock)); p = {**json.loads((w.base/"gateway.json").read_bytes()), "tls_uid": UID, "stop_file": str(w.base/"STOP")}
async def fine(p): return None
r["verify_gateway"] = fine; refused("the real gateway on a left socket", lambda: asyncio.run(r["gateway"](p)), "already exists"); assert w.end().clear_socket() is True
async def once():
    task = asyncio.ensure_future(r["gateway"](p)); await asyncio.sleep(.2); assert await asyncio.get_running_loop().run_in_executor(None, w.end().answers); os.kill(os.getpid(), signal.SIGTERM); await asyncio.wait_for(task, 10)
asyncio.run(once()); print("ok  after it was put aside the real gateway starts and answers; after an orderly end its socket is", "still there" if os.path.lexists(w.sock) else "gone")
shutil.rmtree(top); print("ALL PASS")
