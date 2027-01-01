"""try_ends.py    Both halves that run on an end, against real files in a temporary folder. Only on the machine that has the live renewal program: it reads that program's code.
Real code: cold_host.py, hot-host.py, phase-pointer.py, hot-epochs.py, broker-rebind-host.py and its callbacks, for both ends.
Stand-ins: ps, systemctl, systemd-run, /proc and the certificate route. Nothing live is touched, NODEB is not asked and no signal is sent. Ends with ALL PASS."""
import contextlib, hashlib, io, json, os, pwd, re, runpy, ssl, subprocess, sys, tempfile, time, types
from pathlib import Path
HERE = Path(__file__).resolve().parent; UID, HOME = os.getuid(), pwd.getpwuid(os.getuid()).pw_dir
c = runpy.run_path(str(HERE/"cold_renewal.py"), run_name="try"); m = c["main"].__globals__; m["locate"]()
order, w, hot, rebind, contract, fence = m["program"](); LIVE = m["SUP"].parent/"transport"; print("reads", m["OLD"].name)
folder = tempfile.TemporaryDirectory(prefix="cold-try.", dir="/private/tmp"); top = Path(os.path.realpath(folder.name)); now = int(time.time()); GEN = contract.GENERATION
sha = lambda b: hashlib.sha256(b).hexdigest()
def put(p, v, mode=0o400):
    if p.exists(): p.unlink()
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True); p.write_bytes(v if isinstance(v, bytes) else (json.dumps(v)+"\n").encode()); p.chmod(mode)
def refused(words, call):
    try: call()
    except Exception as e: print("ok  refused:", words, "|", str(e)[:150]); return
    raise SystemExit("NOT REFUSED: "+words)
def answer(out, lines, before=0):
    """The same reading of a failure as in the tool."""
    row = json.loads(out.getvalue()); assert "words" not in row
    if "failed" in row: raise ValueError(m["told"](row["failed"], [lines[n-before-1] if f == "sent" and n > before else (Path(f).name, n) for f, n in row["at"]]))
    return row
# ---- the relay side
home = top/"home"; root = home/"@@RESIDENT_DOTDIR@@"/GEN/"transport"; (root/"hot-code").mkdir(parents=True); root.chmod(0o700)
for n in ("phase-pointer.py", "hot-relay.py", "hot-epochs.py"): put(root/"hot-code"/n, (LIVE/"hot-code"/n).read_bytes())
put(root/"relay-data-route.py", (LIVE/"relay-data-route.py").read_bytes())
subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", top/"k.pem", "-out", top/"c.pem", "-subj", "/CN=try", "-days", "2"], check=True, stderr=subprocess.DEVNULL); (top/"k.pem").chmod(0o600); (top/"c.pem").chmod(0o600)
def batch(name, issued, life):
    where = top/name/"@@CERT_PREFIX@@"; where.mkdir(parents=True); put(where/"ca.pem", (top/"c.pem").read_bytes(), 0o600)
    prof = dict(cert_file=str(where/"leaf.pem"), key_file=str(where/"leaf.key"), ca_file=str(where/"ca.pem"), peer_name="peer", peer_sha256=sha(name.encode()))
    return dict(generation=GEN, batch=name, port=19641, lanes=["C", "S", "E"], not_after=issued+life, profiles=dict(mac=prof, nodeb=prof), go="msg_0", change_ref="x")
def leaf_of(name, proof, issued):
    d = root/("hot-"+name); d.mkdir(mode=0o700); put(d/"tls-pair.json", proof); stop = proof["not_after"]-60
    put(root/("hot-"+name+".json"), {**proof["profiles"]["mac"], "generation": GEN, "site": "mac", "tls_uid": UID, "gateway_uid": UID, "stop_file": str(root/"STOP"), "not_after": stop})
    return dict(batch=name, profile=str(root/("hot-"+name+".json")), issued_at=issued, expires_at=proof["not_after"], transport_not_after=stop, pair=str(d/"tls-pair.json"), pair_sha256=sha((d/"tls-pair.json").read_bytes()))
a, b = batch("b500001", now-7000, 3590), batch("b500002", now-3590, 3590+4)              # both ends of the overlap: the newer one is about to end, 60 s before that its relays refuse
b["not_after"] = now+62; put(root/"hot-epochs.json", dict(generation=GEN, site="mac", active="b500002", epochs=[leaf_of("b500001", a, now-7000), leaf_of("b500002", b, now-3500)]))
put(root/"locator-envelope.json", dict(generation=GEN, site="mac", not_before=now-9, not_after=now+99999)); put(root/"gateway.json", dict(site="mac", not_after=now+99999))
ctx = lambda p: tuple(ssl.create_default_context() for _ in "ab")
route = types.SimpleNamespace(UNDERLAY=dict(mac="1", nodeb="2"), HOST_PORT=19641, profile=lambda p, gate: json.loads(p.read_bytes()), contexts=ctx)
ep = runpy.run_path(str(root/"hot-code/hot-epochs.py")); relay = ep["EpochFile"](root/"hot-epochs.json", route, now+99999)
assert relay.current().epoch.batch == "b500002"; time.sleep(3.2)
refused("the relay after its identity ended", relay.current); assert json.loads((root/"hot-epochs.loaded.json").read_bytes())["active"] == "b500002"
text = (m["OLD"]/"release/transport/hot-code/hot-host.py").read_text()
for old, new in (('"mac": (%d, "%s")' % (UID, HOME), '"mac": (%d, %r)' % (UID, str(home))), ('    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=12).stdout', '    return ("%d python "+str(Path(%r)/"hot-code/hot-relay.py")+(" tls " if argv[3] == "%d" else " gateway ")+"x").encode()' % (UID, str(root), os.getpid()))):
    assert text.count(old) == 1; text = text.replace(old, new)
fresh = int(time.time()); n = batch("b500009", fresh, 3590); (top/"runs").mkdir(); (top/"runs/one").mkdir()
Q = dict(end=fresh+300, code={f: sha((root/("" if f[0] == "r" else "hot-code")/f).read_bytes()) for f in ("phase-pointer.py", "hot-relay.py", "hot-epochs.py", "relay-data-route.py")}, return_by=now+99999, gateway_pids=dict(mac=77777), tls_pids=dict(mac=os.getpid()),
         runs=dict(mac=str(top/"runs")), batch="b500009", pair=n, issued_at=fresh, transport_end=n["not_after"]-60)
def act(action, q=None):
    out, body = io.StringIO(), (HERE/"cold_host.py").read_text()
    with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit): exec(compile("SITE, ACTION, Q, HOT_HOST = %r, %r, %r, %r\n" % ("mac", action, q or Q, text)+body, "sent", "exec"), {"__name__": "__main__"})
    return answer(out, m["numbered"]("cold_host.py", body), 1)
before = (root/"hot-epochs.json").read_bytes(); seen = act("look"); assert seen["pointer"]["active"] == "b500002" and seen["runs"] == ["one"] and seen["long_runs"] is None and (root/"hot-epochs.json").read_bytes() == before; print("ok  look changes nothing")
refused("a run folder that is not there", lambda: act("look", {**Q, "runs": dict(mac=str(top/"absent"))}))
refused("other relay code", lambda: act("select", {**Q, "code": {**Q["code"], "hot-relay.py": "0"*64}})); refused("another relay than on record", lambda: act("select", {**Q, "tls_pids": dict(mac=5)}))
refused("a batch that is not newer", lambda: act("select", {**Q, "issued_at": now-3500})); assert (root/"hot-epochs.json").read_bytes() == before
got = act("select"); assert got["pointer"]["active"] == "b500009" and [e["batch"] for e in got["pointer"]["epochs"]] == ["b500009"]
both = lambda: {"mac": act("look")}
refused("the end before the relay has read it", lambda: m["whole"](both(), Q, "b500009", n["not_after"]))
live = relay.current(); mark = json.loads((root/"hot-epochs.loaded.json").read_bytes()); assert live.epoch.batch == "b500009" and mark["accepted"] == ["b500009"] == [mark["active"]] and mark["pid"] == os.getpid()
m["whole"](both(), Q, "b500009", n["not_after"]); print("ok  the same relay object takes the new batch without a restart, and only that one")
assert (root/"hot-b500009-cold-prior.json").read_bytes() == before and act("select")["pointer"] == got["pointer"]; print("ok  the prior pointer is kept, the same again changes nothing")
# ---- the broker side, with the callback of each end, for each state that its unit can be in
P, GATES, LONG = Path, {site: {**m["GATES"][site], **m["THIRD"][site]} for site in m["GATES"]}, "../a2-ep-admission/99-gate.conf"; live = rebind.BROKER_HOST.read_text(); shown = {}; exec(live[live.index("CLOSED = "):live.index("def need")], shown)
assert GATES["mac"]["admission/99-gate.conf"].encode() == shown["CLOSED"] and GATES["nodeb"]["admission/99-gate.conf"].encode() == shown["NODEB_CLOSED"] and GATES["nodeb"][LONG] == sys.modules["coexist"].CLOSED_LONG
rows = (m["OLD"]/"release/ep-public/etc/ep.conf").read_text().splitlines(); known = [name for name in GATES["nodeb"] if not name.startswith("lf-dev-admission/") or any("/run/@@NAMESPACE@@/lf-dev-admission/98-gate.conf" in line for line in rows)]
assert all(line in rows for name in known for line in GATES["nodeb"][name].splitlines()); print("ok  the shut texts are the ones that the live program and its configuration for NODEB carry"+("" if len(known) == len(GATES["nodeb"]) else ", but the live one has no gate yet for the slot of the developers"))
KINDS = dict(mac=("broker-code/broker.py", "state/", "@@NAMESPACE@@-prod-mac-broker-v2.service", "50ms", 100663296, '"/home/[^"]*/@@GUEST_BROKER_DOTDIR@@"'),
             nodeb=("code/broker.py", "", "@@NAMESPACE@@-prod-nodeb-broker-v1.service", "100ms", 67108864, '"/home/[^"]*/@@GENERATION@@/nodeb"'))
def broker(site, kind, pid=4242, lease_was=-5, code_ok=True, exit_="1", look=False, ours=(), gates=()):
    program, state, service, quota, memory, place = KINDS[site]
    r = P(tempfile.mkdtemp(prefix="b.", dir=top))/"nodeb"; r.mkdir(mode=0o700)
    for d in (P(program).parent, state+"ep-bridge", "admission", "supervision", "grants", "../a2-ep-admission", "runs/@@REMOTE_PRIOR_RUN@@"): (r/d).mkdir(parents=True, exist_ok=True)
    code = (m["OLD"]/"release/short-brokers"/site/"broker.py").read_bytes(); put(r/program, code)
    for name, data in {**{name: text.encode() for name, text in GATES[site].items()}, "admission/eval-x-grant.json": b"{}", **dict(gates)}.items(): put(r/name, data) if data is not None else (r/name).parent.mkdir()
    put(r/state/"profile.json", dict(generation=GEN, ep_id="e"*64, site=site, lease_end=int(time.time())+lease_was)); held = (r/state/"profile.json").read_bytes()
    put(r/"state/spent.json", dict(global_job_id="@@BROKER_RELEASE_JOB_ID@@")) if site == "mac" else None; put(r/("state/result.json" if site == "mac" else "runs/@@REMOTE_PRIOR_RUN@@/result.json"), {})
    sock = r/state/"ep-bridge/request.sock"; sock.write_text("old"); lease = int(time.time())+2900; unit, log = dict(state=kind, pid=pid if kind == "active" else 0), []
    head, body, lines = m["broker_text"](site, "b500009", lease, "e"*64, 4242, sha(code) if code_ok else "0"*64, [int(time.time())+lease_was] if ours else [], look, rebind)
    one = re.findall(place, body); assert len(one) == 1; body = body.replace(one[0], repr(str(r))).replace('"nodeb": (@@REMOTE_OPERATOR_UID@@,', '"nodeb": (%d,' % UID)
    space = {"__name__": "stand-in"}; keep = sys.argv; exec(compile(head+body, "sent", "exec"), space); argv = sys.argv
    line = "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -IBS %s serve %s ; }" % (r/program, r/state/"profile.json"); real = space["command"]
    def command(*a):
        if "show" not in a: log.append(" ".join(a[:4])[-60:] if "python3" not in a[0] else "callback")
        if a[0].endswith("python3"): return real(*a)
        if a[0].endswith("systemd-run"): unit.update(state="active", pid=5151); sock.write_text("new"); return b""
        if a[2] == "stop": unit.update(state="inactive", pid=0); return b""
        if a[2] == "reset-failed": assert unit["state"] == "failed"; unit.update(state="inactive"); return b""
        row = dict(Id=service, LoadState="loaded" if unit["state"] != "inactive" else "not-found", ActiveState=unit["state"], MainPID=unit["pid"], ExecStart=line, Restart="no", CPUQuotaPerSecUSec=quota, MemoryMax=memory, FragmentPath="/run/user/%d/systemd/transient/%s" % (UID, service), ExecMainStatus=exit_, ExecMainPID=pid)
        return "".join("%s=%s\n" % kv for kv in row.items()).encode()
    class Proc:
        def __new__(cls, x="."): return P(top/"proc") if str(x) == "/proc" else P(x)
    for q in (pid, 5151):
        (top/"proc"/str(q)).mkdir(parents=True, exist_ok=True); (top/"proc"/str(q)/"cmdline").write_bytes("\0".join(["/usr/bin/python3", "-IBS", str(r/program), "serve", str(r/state/"profile.json"), ""]).encode())
    space.update(command=command, Path=Proc, peer_socket=lambda path, uid, p: space["need"](p == unit["pid"] and path.read_text() == ("old" if p != 5151 else "new")))
    out = io.StringIO(); sys.argv = argv
    try:
        with contextlib.redirect_stdout(out): space["main"]()
    finally: sys.argv = keep; broker.log = log
    row = json.loads(out.getvalue())
    if look:
        assert log == [] and (r/state/"profile.json").read_bytes() == held and row == dict(site=site, unit=kind, pid=pid if kind != "inactive" else 4242, lease_end=json.loads(held)["lease_end"]); return row
    assert row["pid"] == 5151 and row["lease_end"] == lease == json.loads((r/state/"profile.json").read_bytes())["lease_end"] and (r/program).read_bytes() == code
    print("ok  %s broker, unit was %-8s: %s" % (site, kind, log)); return row
def spoiled(site):
    """One gate file with one thing wrong, and one file more."""
    for name, text in GATES[site].items():
        field = text.split(" = ")[0]
        yield "%s: the same field once more in other letters" % name, {name: (text+field.lower()+" = TRUE\n").encode()}
        yield "%s: a switch set to -1" % name, {name: text.replace("= FALSE", "= -1").encode()}
        yield "%s: a field that nobody approved" % name, {name: (text+"@@NAMESPACE_UPPER@@OtherAdmission = FALSE\n").encode()}
    yield "a gate file that nobody approved", {"admission/98-other.conf": b"@@NAMESPACE_UPPER@@OtherAdmission = FALSE\n"}
for site in KINDS:
    for kind, was in (("failed", -5), ("active", 60), ("inactive", -5)): broker(site, kind, lease_was=was, look=True); broker(site, kind, lease_was=was)
    print("ok  %s: looking first changes nothing" % site); broker(site, "active", pid=9, lease_was=60, ours=True); broker(site, "failed", pid=9, ours=True); print("ok  %s: a broker of a stopped run whose answer was lost is taken" % site)
    for look in (True, False):
        for words, kind, more in (("failed, but another process than on record", "failed", dict(pid=9)), ("failed for another reason", "failed", dict(exit_="137")), ("failed, but its lease is not over", "failed", dict(lease_was=500)),
                                  ("active, but another process", "active", dict(pid=9)), ("another broker program", "failed", dict(code_ok=False)), *((words, "failed", dict(gates=gates)) for words, gates in spoiled(site))):
            refused("%s, %s%s" % (site, words, ", only looking" if look else ""), lambda: broker(site, kind, look=look, **more)); assert broker.log == []
left = dict(gates={"lf-dev-admission/98-gate.conf": None})
for kind, was in (("failed", -5), ("active", 60), ("inactive", -5)):
    m["FEWER"].add("nodeb"); broker("nodeb", kind, lease_was=was, look=True, **left); broker("nodeb", kind, lease_was=was, **left); m["FEWER"].clear()
    for look in (True, False): refused("an empty folder where the third slot is, unit was %s%s" % (kind, ", only looking" if look else ""), lambda: broker("nodeb", kind, lease_was=was, look=look, **left)); assert broker.log == []
print("ok  an empty folder of the third slot counts as none, only where the station has said that it has fewer")
print("ALL PASS")
