"""try_run.py    The whole run with the real code of the live renewal program, whichever that is now. Only on the machine that has it: it reads that program and a few records.
Only a temporary folder is written, nothing is asked of NODEB, launchd or Docker. Real: the program that is copied and its seals, its own check of the order that the copy gets, the record of processes, the plan.
Stand-ins: signing, both ends, the queue, the stations, the brokers, launchd, health. The stops on the way are in tests/test_cold_start.py. Ends with ALL PASS."""
import json, os, pwd, runpy, shutil, sys, tempfile, time, types
from pathlib import Path
HERE = Path(__file__).resolve().parent; World = runpy.run_path(str(HERE.parents[1]/"tests/test_cold_start.py"), run_name="world")["World"]
c = runpy.run_path(str(HERE/"cold_renewal.py"), run_name="try"); m = c["main"].__globals__; m["locate"](); order, w, hot, rebind, contract, fence = m["program"]()
LAW = m["read"](m["RUNTIME"]); law = m["relays"](order, json.loads(LAW)); SUP, LIVE, POLICY, NAME = m["SUP"], m["OLD"], hot.LEGACY/"live-policy.json", m["OLD"].name
last = m["newest"](); m["lineage"](order, law, contract); m["untorn"](last); print("reads", NAME, "batch", last["batch"])
PLACE = Path(pwd.getpwuid(os.getuid()).pw_dir)/"Library/Caches"      # the program trusts no order below a folder that everybody can write to
with tempfile.TemporaryDirectory(prefix="cold-run.", dir=PLACE) as folder:
    s = World(folder); t = s.m; real = c["main"].__globals__
    shutil.rmtree(s.old); s.old = s.retry/NAME; shutil.copytree(LIVE, s.old, ignore=shutil.ignore_patterns("*.log", "window-msg_*"))
    note = "release/continuity/window-%s/relay-pids.json" % order["go"]
    if (LIVE/note).exists(): (s.old/note).parent.mkdir(mode=0o700); shutil.copy2(LIVE/note, s.old/note)
    t["swap"](s.runtime, LAW); t["swap"](s.sup/"a2-v2/supervisor.py", (SUP/"a2-v2/supervisor.py").read_bytes())
    plan = json.loads((SUP/"plan.json").read_bytes()); [v.update(lease_end=s.now-660) for v in plan["sites"].values()]; s.put(s.sup/"plan.json", plan); s.put(s.sup/"OPEN.json", {}); t["swap"](s.legacy/"live-policy.json", POLICY.read_bytes())
    s.plist.write_bytes(real["PLIST"].read_bytes().replace(str(LIVE).encode(), str(s.old).encode()))
    s.put(s.batches/"b000001/activation.json", {**last, "batch": "b000001", "common_not_after": s.now-60, "transport_stop": s.now-120, "renew_at": s.now-1260, "activated_at": s.now-3650})
    if (SUP/"eval-long").exists():
        shutil.copytree(SUP/"eval-long", s.sup/"eval-long"); s.put(s.sup/"eval-long/active.json", {"schema": "@@NAMESPACE@@.long-idle/1", "generation": contract.GENERATION}); there = s.sup/"eval-long/runs"
        [shutil.rmtree(one) for one in there.iterdir() if (one/"send-intent.json").exists() and not (one/"retired.json").exists()]; s.cleared = [one.name for one in there.iterdir() if not (one/"retired.json").exists()]; print("with", len(s.cleared), "long tickets that were never sent")
        last_one = s.sup/"eval-long/issuing.json"; last_one.exists() and not (there/json.loads(last_one.read_bytes())["run"]).exists() and last_one.unlink()
        if "long_carry" in sys.modules: sys.modules["long_carry"].inspect = lambda *a, **k: s.step("carry") or {"phase": "idle"}
    s.law, s.known = law, dict(law["short_broker_pids"]); s.supervisor.p = {k: plan[k] for k in ("schedd_start", "schedd_address", "submit_container_id")}
    hot.ADMIN, hot.LEGACY = s.sup, s.legacy
    for name in ("check_native_recovery", "await_contexts", "deliver_native", "native_permissions"): setattr(hot, name, getattr(s.program[2], name))
    s.program[2] = hot; s.program[4] = types.SimpleNamespace(**{**vars(s.program[4]), "GENERATION": contract.GENERATION, "CHANGE": contract.CHANGE})
    s.program[1]["batch_name"] = lambda due: s.signed and setattr(s, "signed", s.signed+1) or w["batch_name"](due+s.signed); t.update(seals=real["seals"])
    for name in w["REUSABLE"]: shutil.copy2(Path(contract.ROOT)/name, s.batches/name)
    for turn in (1, 2):
        s.events.clear(); began = time.time(); prior = t["listing"](s.old); assert s.go(turn) == 0, s.said[-1]; new = s.retry/s.loaded[1]; assert new != s.old and t["listing"](new) == prior
        space = runpy.run_path(str(new/"release/continuity/window-rotation.py"), run_name="try_new"); space["policy"].__globals__["ROOT"] = s.batches
        given = space["policy"](new/"release/continuity/authority.json"); was = json.loads((s.old/"release/continuity/authority.json").read_bytes()); assert {k for k in was if given[k] != was[k]} <= {"go", "not_before", "anchor_batch", "anchor_activation_sha256", "a2_hot_runtime_sha256"}
        act = json.loads((s.batches/given["anchor_batch"]/"activation.json").read_bytes()); lease = act["common_not_after"]-600; assert set(act) == set(last) and json.loads((s.sup/"plan.json").read_bytes())["sites"]["nodeb"]["lease_end"] == lease == json.loads((s.sup/"OPEN.json").read_bytes())["not_after"] == json.loads((s.legacy/"live-policy.json").read_bytes())["not_after"]
        now = json.loads(s.runtime.read_bytes()); assert now == {**law, "short_broker_pids": s.known}; print("ok  %s takes over from %s in %.1f s, and accepts its order" % (new.name, s.old.name, time.time()-began), [x for x in s.events if x[:3] not in ("ad-", "ins")])
        s.loaded = None; s.put(s.batches/act["batch"]/"activation.json", {**act, "renew_at": s.now-9}); order_ = json.loads((new/"release/continuity/authority.json").read_bytes()); s.put(new/"release/continuity/authority.json", {**order_, "anchor_activation_sha256": t["digest"]((s.batches/act["batch"]/"activation.json").read_bytes())})
print("ALL PASS")
