"""Read-only guards for the unified entry. Never query the legacy production queue."""
from contextlib import contextmanager, ExitStack
import ast
import fcntl
import inspect
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

from . import sites
from .cutover_plan import invoke, remote, SSHUnavailable
from .cutover_files import state, stamp, require, digest, encode, private, safe, index_lock, write


def collector_identity(site):
    """旧站点的调度采集器已经登记了机器名和身份，不执行现场代码。"""
    source = site.path / "scheduler/collect.py"
    if source.is_file():
        for node in ast.parse(source.read_bytes()).body:
            if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "SITES" for t in node.targets):
                pair = ast.literal_eval(node.value).get(site.remote)
                if pair:
                    return pair[:2]
    return site.remote, ""


def configure(site):
    global LOCAL, REMOTE, GEN, HOLD, GATE, EVIDENCE, MACHINE, IDENTITY, NAMESPACE, ATTRIBUTE
    global STAGES, DOCKER, EP_NATIVE, EP_CONFIG, MOUNTED, SLOT_CHECK, slot_ready, SlotRefused
    LOCAL, REMOTE = site.hosts
    GEN = site.generation
    EVIDENCE = site.data.get("evidence", {})
    HOLD = EVIDENCE.get("hold_sha256")
    GATE = EVIDENCE.get("gate_sha256", site.manifest.get("baseline", {}).get("renewal/schedd-gate.baseline-open.conf"))
    MACHINE = site.data.get("machine", site.values.get("REMOTE_MACHINE"))
    IDENTITY = site.data.get("identity", site.values.get("REMOTE_IDENTITY"))
    if not MACHINE or not IDENTITY:
        machine, identity = collector_identity(site)
        MACHINE = MACHINE or machine
        IDENTITY = IDENTITY or identity
    NAMESPACE = site.namespace
    ATTRIBUTE = site.data.get("attribute_prefix", NAMESPACE.upper().replace("-", ""))
    STAGES = site.data.get("stages", ".agent-infra/stages")
    DOCKER = site.data.get("remote_docker", "/usr/bin/docker")
    EP_NATIVE = site.data.get("ep_native", f"/opt/{NAMESPACE}/ep-native.py")
    EP_CONFIG = site.data.get("ep_config", f"/etc/{NAMESPACE}/ep.conf")
    MOUNTED = site.gate
    # 只提取远端与本机共用的状态判定，部署程序的顶层初始化不应在此运行。
    path = site.program(site.placement, f"dev-slot/site/{REMOTE}_place.py")
    SLOT_CHECK = ""
    slot_ready, SlotRefused = None, RuntimeError
    if path.is_file():
        if not path.resolve().is_relative_to(site.runtime):
            raise sites.Refuse("状态判定程序必须来自引擎仓库")
        text = path.read_text()
        names = {"slot_ready", "SlotRefused"}
        SLOT_CHECK = "".join(ast.get_source_segment(text, node) + "\n" for node in ast.parse(text).body
                             if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names)
        scope = {}
        exec(SLOT_CHECK, scope)
        slot_ready, SlotRefused = scope["slot_ready"], scope["SlotRefused"]


def probe_header():
    # Only these non-secret settings travel with the standalone probe.
    keys = ("LOCAL", "REMOTE", "MACHINE", "NAMESPACE", "ATTRIBUTE", "STAGES", "DOCKER", "EP_NATIVE",
            "EP_CONFIG", "MOUNTED")
    return "".join(f"{key}={globals()[key]!r}\n" for key in keys)


configure(sites.current)


def __getattr__(name):
    """旧的单仓调用方按节点名查找探针，新接口统一用 remote_station。"""
    if name == REMOTE and "node_homes" not in sites.current.manifest:
        return remote_station
    raise AttributeError(name)


class ProtectedChange(RuntimeError):
    """An operator decision is required. Never change the protected service."""


def clock_check(plan):
    # Bound the offset by both ends of the round trip. Never adjust either machine's clock.
    before=time.time()
    other=remote(plan.values,"import time,json\ndef main(): return time.time()",{},
                 plan.remaining(10),"remote clock")
    after=time.time()
    require(before<=after and max(abs(other-before),abs(after-other))<=2,"remote clock uncertainty exceeds 2s")
    return dict(sent=before,remote=other,received=after)


def legacy(plan, expected=None):
    # Retry transport failures only. A genuine difference must not be sampled away.
    stop = time.monotonic()+min(60,plan.remaining(60))
    while True:
        try:
            raw = invoke([sys.executable,"-B","-m","integration.legacy_snapshot","--private",str(plan.args.private)],
                         min(30,stop-time.monotonic()), what="original services")
            data = json.loads(raw)
            require(isinstance(data,dict) and data,"empty snapshot")
            break
        except (OSError,ValueError,subprocess.SubprocessError) as error:
            if time.monotonic()+2>=stop:
                raise ProtectedChange("original services unreadable; notify Home") from error
            time.sleep(2)
    if expected is not None and raw!=expected:
        raise ProtectedChange("original services changed; stop and notify Home")
    return raw


def quiet_extended(plan):
    # Run the two installed, read-only disposition checks in a process of their own.
    program = """
import sys,runpy,os
from pathlib import Path
jobs,supervisor = map(Path,sys.argv[1:])
sys.path[:0]=[str(supervisor),str(jobs)]
runpy.run_path(str(jobs/'setup.py'))['idle']()
lf=runpy.run_path(str(supervisor/'lf_deploy.py'))
root=supervisor.parent/'lf-dev'
from lf_store import Store
lf['safe_root'](root)
lf['idle'](*(Store(root/k,root/k/'site.lock').read() for k in ('control','gates')))
"""
    invoke(["/usr/bin/python3","-IBS","-c",program,plan.source.target["jobs"],plan.source.target["supervisor"]],
           plan.remaining(25),what="unified jobs or development seat in use")


@contextmanager
def locks(plan, *, queue=None):
    admin = plan.admin
    retry = plan.original.parent.parent
    pause = state(admin/"ROTATION-PAUSE")
    with ExitStack() as stack:
        for path in (retry.parent/"journal/intake.lock", admin.parent/"supervisor/queue-mutation.lock",
                     admin/"eval-declared/drive.lock"):
            if queue is not None and queue != (path.name=="queue-mutation.lock"):
                continue
            safe(path)
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
                    and stat.S_IMODE(st.st_mode)==0o600, "lock metadata")
            limit = 30
            start = time.monotonic()
            until = start + plan.remaining(limit)
            while True:
                left = min(until - time.monotonic(), plan.remaining(limit))
                if left <= 0:
                    raise ValueError(f"timed out waiting for {path.name} after {time.monotonic()-start:.3f}s")
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(min(.05, left))
            require(os.path.samestat(st, path.lstat()),"lock changed")
            require(state(admin/"ROTATION-PAUSE")==pause,"pause changed waiting for "+path.name)
            require(plan.remaining(1)>0, "cutover deadline after acquiring "+path.name)
        yield


def read_with_digest(path):
    info = state(path)
    require(info and info["mode"] in (0o400,0o600), "unprotected receipt "+str(path))
    raw = path.read_bytes()
    require(digest(raw)==info["sha256"],"receipt changed")
    return json.loads(raw), info["sha256"]


def read(path):
    return read_with_digest(path)[0]


def retired_run(folder):
    files = EVIDENCE["retired_files"]
    require(files and "native-final.json" in files, "missing retirement evidence")
    for name, sha in files.items():
        require(state(folder/name)["sha256"] == sha, "retirement evidence "+name)
    row = read(folder/"native-final.json")
    job = row["native"]
    require(row["run"] == job["cirunid"] == EVIDENCE["retired_run"] and
            job["globaljobid"] == EVIDENCE["retired_job"] and job["jobstatus"] == 4 and
            job["exitcode"] == 0 and job["numjobstarts"] == 1 and row[REMOTE + "_slot_idle"] is True and
            row["long_idle"] is True and row["original_queue_count"] == 0 and
            "sha256:"+row["hold_sha256"] == HOLD, "run not retired")


def smoke_cases():
    from .render import ROOT
    source = ast.parse((ROOT/"tests/acceptance/smoke_cases.py").read_text())
    cases, = [n.value for n in source.body if isinstance(n,ast.Assign) and
              any(isinstance(x,ast.Name) and x.id=="CASES" for x in n.targets)]
    return [ast.literal_eval(row.elts[0]) for row in cases.elts]


def smoke_result(item,tag,commit):
    names = smoke_cases()
    path = Path(item["path"])
    data = path.read_bytes()
    require(path.name=="result.json" and state(path)["sha256"]==digest(data)==item["sha256"],"smoke digest")
    report = json.loads(data)
    require(report["schema"]=="agent-infra.smoke/v1" and report["tag"]==tag and report["commit"]==commit
            and report["mode"]=="vm" and report["cleanup"]=="passed"
            and all(type(report[k]) is int for k in ("passed","failed","exit_code"))
            and report["failed"]==report["exit_code"]==0 and report["passed"]==len(names)==len(report["results"])
            and report["stdout"]["name"]=="stdout.txt","smoke not bound to release or incomplete")
    for n,(name,item) in enumerate(zip(names,report["results"]),1):
        require(type(item["number"]) is int and item["number"]==n and item["name"]==name and
                item["result"]=="passed" and item["detail"] and item["execution"],"failed smoke "+name)
    text = path.with_name("stdout.txt")
    data = text.read_bytes()
    require(state(text)["sha256"]==digest(data)==report["stdout"]["sha256"],"smoke stdout digest")
    raw = data.decode()
    rows = [[v.strip() for v in line.split("|")[1:-1]] for line in raw.splitlines()
            if re.match(r"^\|\s*\d+\s*\|",line)]
    require(len(names)>=9 and len(names)==len(rows) and all(
            len(row)==6 and row[:2]==[str(i),names[i-1]] and row[2] and row[2]!="未执行"
            and row[3]=="通过" and row[5] for i,row in enumerate(rows,1)), "smoke rows incomplete")
    require(re.fullmatch(r"整轮墙钟耗时 [0-9]+[.][0-9]+ 秒（含清场），通过",raw.strip().splitlines()[-1])
            and "整轮不通过" not in raw, "smoke cleanup not proven")
    return len(names)


def trial_result(trial):
    path = Path(trial["path"])
    require(trial["sha256"]==EVIDENCE["trial_sha256"]
            and state(path)["sha256"]==trial["sha256"] and state(path.with_name(EVIDENCE["trial_output"]))["sha256"]==
            EVIDENCE["trial_output_sha256"],"four-core evidence")
    rows = read(path)["results"]
    require(len(rows)==EVIDENCE["trial_count"] and sum(r["ok"] is True for r in rows)==len(rows)-1 and
            [r["name"] for r in rows if r["ok"] is False]==[EVIDENCE["trial_exception"]],"unexpected trial failure")
    node = Path(trial["node_path"])
    require(state(node)["sha256"] == trial["node_sha256"] ==
            EVIDENCE["node_trial_sha256"],"Node trial seal")
    proof = read(node)
    require(proof["registration_released"] is True and proof["cgroup_gone"] is True and
            type(proof["actual_processes_left"]) is int and proof["actual_processes_left"]==0,
            "development still active")
    require(state(Path(trial["review_path"]))["sha256"]==trial["review_sha256"]==
            EVIDENCE["review_sha256"],"missing TERM review")
    return f"{len(rows)-1} 过，1 项没过，不能重判"


def term_result(item):
    path = Path(item["path"])
    require(state(path)["sha256"]==item["sha256"],"run4 evidence differs")
    rows = read(path)["results"]
    require(rows and all(row["ok"] is True for row in rows),"run4 TERM not passed")
    for part in ("node","platform"):
        require(state(Path(item[part+"_path"]))["sha256"]==item[part+"_sha256"],"missing run4 "+part)
    require(all(item[k] is True for k in ("closed","units_gone","writers_gone")),"run4 not retired")
    return "TERM 通过，已退净"


def transfer_evidence(doc):
    """Check both transfer receipts afresh on precheck and apply."""
    transfer = EVIDENCE.get("transfer", {})
    require(transfer.get("run") and len(transfer.get("window_utc", [])) == 2, "missing transfer policy")
    writer, node = doc.get("transfer"), doc.get("node")
    require(isinstance(writer, dict) and isinstance(node, dict), "need both transfer receipts")
    require(writer.get("run") == node.get("run") == transfer["run"], "wrong transfer run")
    for item in (writer, node):
        require(isinstance(item.get("path"), str) and item["path"], "missing transfer path")
        info = state(Path(item["path"]))
        require(info and info["sha256"] == item.get("sha256"), "missing or changed transfer evidence")

    if writer.get("state") == "published":
        require(node.get("state", "published") == "published" and
                0 < writer["finished_epoch"] == node["after"] <= time.time() and
                node["count"] == transfer["count"] and node["bytes"] == transfer["bytes"] and
                all(node[k] is True for k in ("ssh_gone","writer_gone","retention","modes_verified")),
                "transfer not returned")
        return

    ref = doc.get("allocation_ref")
    require(isinstance(ref, str) and ref.strip(), "missing transfer allocation reference")
    require(writer["path"] != node["path"] and writer["sha256"] != node["sha256"],
            "transfer requires independent originals")

    def unique(pairs):
        record = dict(pairs)
        require(len(record) == len(pairs), "duplicate transfer evidence field")
        return record

    def checked_at(item, flags):
        # Empty resources alone cannot distinguish an unused allocation from a partial run.
        require(set(item) == {"path","sha256","run","state"} and item["state"] == "not_started",
                "mixed or incomplete transfer evidence")
        raw = Path(item["path"]).read_bytes()
        require(digest(raw) == item["sha256"], "transfer evidence changed while reading")
        record = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(record, dict) and
                set(record) == {"run","state","allocation_ref","window_utc","checked_at",*flags} and
                record["run"] == transfer["run"] and record["state"] == "not_started" and
                record["allocation_ref"] == ref and record["window_utc"] == transfer["window_utc"] and
                all(record[k] is True for k in flags), "transfer non-start not proven")
        at = record["checked_at"]
        require(type(at) in (int, float), "invalid transfer observation time")
        return at

    first = checked_at(writer, ("commit_not_run","attempt_unused","ssh_never_opened",
                                "allocation_revoked","will_not_reuse"))
    second = checked_at(node, ("target_absent","unit_absent","process_absent",
                               "cgroup_absent","writer_gone","ssh_gone"))
    now = time.time()
    require(max(transfer["window_utc"][1], now - 3600) <= first <= second <= now,
            "transfer observations early, stale, out of order or in future")


def evidence(plan, preview=False):
    doc = read(plan.args.proof)
    require(state(plan.args.proof)["sha256"] == plan.args.proof_sha and (preview or doc["go"] == plan.args.go) and
            doc["commit"] == plan.commit and doc["seal"] == plan.seal, "unbound order")
    retired_run(Path(doc[EVIDENCE.get("retired_key", "retired")]))
    for kind in ("smoke","trial"):
        item = doc[kind]
        require(state(Path(item["path"]))["sha256"] == item["sha256"],"missing evidence "+kind)
    require(state(Path(doc[EVIDENCE.get("retired_node_key", "retired_node")]))["sha256"] ==
            EVIDENCE["node_return_sha256"], "Node resource return")
    doc["checked"] = dict(smoke=smoke_result(doc["smoke"],plan.tag,plan.commit),
                          run3=trial_result(doc["trial"]),run4=term_result(doc["run4"]))
    transfer_evidence(doc)
    require(doc["trial"]["closed"] is True and doc["trial"]["units_gone"] is True
            and doc["trial"]["writers_gone"] is True, "trial not returned")
    return doc


def batch_proof(plan, name):
    complete = plan.batches/name/"a2-hot-cut-complete.json"
    if os.path.lexists(complete):
        return complete
    from .hotfix import running_renewal
    return running_renewal(plan.values)/"continuity/authority.json"


def batch(plan):
    name = read(plan.roots[LOCAL]/"transport/hot-epochs.json")["active"]
    require(re.fullmatch(r"b[0-9]{6}(?:[0-9]{4})?", name), "batch name")
    folder = plan.batches/name
    active, activation_digest = read_with_digest(folder/"activation.json")
    native, pair = [read(folder/f) for f in ("native-ready.json","tls-pair.json")]
    require(all(x["batch"] == name and x["generation"] == GEN for x in (active,native,pair)) and
            native["go"] == pair["go"], "unsettled rotation")
    proof = batch_proof(plan, name)
    if proof.name == "a2-hot-cut-complete.json":
        complete = read(proof)
        require(complete["batch"] == name and complete["go"] == active["go"], "unsettled rotation")
    else:
        authority = read(proof)
        require(isinstance(authority, dict), "unsettled rotation: invalid renewal authority.json")
        expected = dict(go=active["go"], anchor_batch=name, anchor_activation_sha256=activation_digest.removeprefix("sha256:"))
        wrong = [key for key, value in expected.items() if key not in authority or authority[key] != value]
        require(not wrong, "unsettled rotation: renewal authority.json differs in " + ", ".join(wrong))
    claims = [native["result"]["sites"][h]["claims"] for h in (LOCAL,REMOTE)]
    durations = [v["expires_at"]-v["issued_at"] for v in claims]
    require(all(type(n) is int and 0<n<=86400 for n in durations) and
            len(set(durations)) == 1 and
            min(pair["not_after"], *(v["expires_at"] for v in claims)) == active["common_not_after"]
            and active["activated_at"] <= time.time() < active["common_not_after"], "inconsistent lease")
    return dict(name=name, renew=active["renew_at"], at=active["activated_at"], long=durations[0]>3600,
                end=active["common_not_after"])


def renewal_clock():
    """The renewal program's own arithmetic, so that both always agree on when a batch is renewed."""
    folder = sites.current.runtime / "resident"
    before = sys.modules.get("contract")                        # the program imports it by that bare name
    sys.modules["contract"] = SimpleNamespace(**runpy.run_path(str(folder/"renewal-base/contract.py")))
    try:
        return SimpleNamespace(**runpy.run_path(str(folder/"renewal/renewal_clock.py")))
    finally:
        del sys.modules["contract"]
        if before is not None:
            sys.modules["contract"] = before


def next_attempt(epoch, now):
    """When this batch is renewed next. A one-hour batch has one such time, a one-day batch many from four hours before its end.
    One whose time to begin is not over yet still counts, so the answer can be a little in the past."""
    clock = renewal_clock()
    times = clock.attempts(epoch["at"], epoch["end"])
    require(times[-1] == epoch["renew"], "renewal times differ from the batch record")
    return next((at for at in times if now < at+clock.OPEN), times[-1])


def batch_name(due):
    seq = 400000 + due - int(sites.current.values["BATCH_EPOCH"])
    return f"b{seq:06d}" if seq<=999999 else f"b{due:010d}"


def available(plan, current, spare):
    now = time.time()
    due = next_attempt(current, now)
    require(now+spare < due and not os.path.lexists(plan.batches/batch_name(due)), "renewal in progress or due")
    for at in renewal_clock().attempts(current["at"], current["end"]):
        folder = plan.batches/batch_name(at)            # an earlier attempt either failed and said so, or its batch may still come into use
        require(at >= due or os.path.lexists(folder/"stage-failed.json") or
                not any(os.path.lexists(folder/name) for name in ("stage-attempt.json","stage-ready.json")),
                "a signed or unfinished successor waits, retry after it is in use")
    require(not os.path.lexists(plan.admin/"STOP") and not os.path.lexists(plan.admin/"eval-declared/STOP"),
            "foreign STOP")


def long_runs(root):
    require(read(root/"active.json")=={"schema":NAMESPACE + ".long-idle/1","generation":GEN}, "long ticket active")
    result = {}
    for folder in private(root/"runs").iterdir():
        private(folder)
        run = folder.name
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}",run), "unknown long Run")
        if os.path.lexists(folder/"retired.json"):
            row = read(folder/"retired.json")
            ad = row["native"]
            require(row["generation"] == GEN and row["run"] == run == ad["cirunid"] and
                    row["phase"] == "gone" and row["transfer_pending"] is False and
                    all(row[k] is True for k in ("writer_gone","restart_blocked","loaded_closed")) and
                    row["job"] == ad["globaljobid"] and row["contract"] == ad[ATTRIBUTE.lower() + "contractsha256"] and
                    ad["jobstatus"] in (3,4) and all(row[k]==row["result"][k] for k in
                    ("run","generation","contract","job")) and
                    digest(encode(row["result"]))=="sha256:"+row["terminal_sha256"], "long Run not retired")
            result[run] = row["terminal_sha256"]
            continue
        names = {p.name for p in folder.iterdir()}
        required = {"submit-intent.json","gate-restored.json"}
        require(names in (required,required|{"stage.json"}), "sent or uncertain long Run")
        receipts = {}
        for name in names:
            receipts[name] = read(folder/name)
            require(stamp(folder/name)==digest(encode(receipts[name])), "noncanonical long receipt")
        intent, restored = receipts["submit-intent.json"], receipts["gate-restored.json"]
        require(intent["run"] == run and intent["generation"] == GEN and
                "sha256:"+intent["original"] == GATE and intent["original"] == restored["sha256"] and
                all(type(n) is int for n in (intent["at"], intent["until"], restored["at"])) and
                intent["at"] < intent["until"] < time.time() and intent["at"] <= restored["at"] <= time.time(),
                "live or unconfirmed intent")
        if "stage.json" in names:
            stage = receipts["stage.json"]
            require(set(stage)=={"dump_sha256"} and re.fullmatch("[0-9a-f]{64}",stage["dump_sha256"]), "stage")
        result[run] = "unsent"
    issue = root/"issuing.json"
    if os.path.lexists(issue):
        run = read(issue)["run"]
        require(run in result and stamp(issue)==stamp(root/"runs"/run/"submit-intent.json"),"unresolved issuing")
    return result


def remote_station(root, runs, expected_slots):
    import hashlib, json, os, re, subprocess
    from pathlib import Path
    root = Path(root)
    uid = os.getuid()
    os.environ["XDG_RUNTIME_DIR"] = f"/run/user/{uid}"

    def ask(*argv):
        return subprocess.check_output(argv, stdin=subprocess.DEVNULL, timeout=18)

    def need(condition):
        if not condition:
            raise ValueError("remote is not idle")

    if any(os.path.lexists(root/s) for s in (f"{REMOTE}/STOP","transport/STOP")):
        return {"refused":"foreign STOP"}
    actual = root/"eval-long/runs"
    need({p.name for p in actual.iterdir()} == set(runs))
    for run, receipt in runs.items():
        case = actual/run
        need(not case.is_symlink() and case.is_dir() and case.stat().st_mode & 0o077 == 0)
        if receipt == "unsent":
            workspace = Path.home()/STAGES/run/"case"
            need(workspace.resolve()==workspace and workspace.is_dir() and not any(workspace.iterdir()))
            need(not any(case.iterdir()))
        else:
            raw = (case/"terminal.json").read_bytes()
            need(hashlib.sha256(raw).hexdigest()==receipt)
            token = {k:json.loads(raw)[k] for k in ("job","run","contract","generation")}
            for name in ("closed.json","closure-intent.json"):
                need(json.loads((case/name).read_bytes())==token)
        unit = NAMESPACE + "-eval-long-"+hashlib.sha256(run.encode()).hexdigest()[:24]+".service"
        parent = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice")
        for _ in range(2):
            need(not ask("/usr/bin/systemctl","--user","list-units","--all","--plain","--no-pager",
                         "--no-legend","--",unit).strip())
            (parent/"cgroup.controllers").stat()
            need(not os.path.lexists(parent/unit))
    ids = [json.loads((root/f).read_bytes())[key] for f,key in
           ((f"{REMOTE}/profile.json","ep_id"), ("a2-owner-code/site-binding.json",REMOTE + "_ep"),
            ("eval-long/authority/site-binding.json",REMOTE + "_ep"))]
    need(len(set(ids))==1 and re.fullmatch("[a-f0-9]{64}", ids[0]))
    three = expected_slots == 3
    docker = Path.home()/DOCKER
    try:
        info = json.loads(ask(str(docker),"--host","unix:///run/user/%s/docker.sock"%uid,"exec","--user","64:64",
                             ids[0],"/usr/bin/python3","-IBS",EP_NATIVE,
                             "inspect-dev" if three else "inspect-all"))
        fields = [("gate",ATTRIBUTE + "Admission"), ("a2_gate",ATTRIBUTE + "LongAdmission")]
        slots = [info["slot"], info["a2_slot"]]
        if three:
            fields.append(("dev_gate",ATTRIBUTE + "DevAdmission"))
            slots.append(info["dev_slot"])
        gates=[(info.get(key) or {}).get(attr) for key,attr in fields]
        states=[(s["State"],s["Activity"]) for s in slots]
        names=[s["Name"] for s in slots]
        pins=[dict(address=s["MyAddress"],daemon_start=s["DaemonStartTime"]) for s in slots]
    except (subprocess.SubprocessError,OSError,ValueError,KeyError,TypeError):
        return {"waiting":True}
    gate = dict(line.split(" = ",1) for line in (root/f"{REMOTE}/admission/97-eval-declared.conf").read_text().splitlines())
    need(gate[ATTRIBUTE + "EvalAdmission"]=="FALSE")
    need(names==[f"slot{i}@{MACHINE}" for i in range(1,expected_slots+1)])
    try:
        ready=[slot_ready(*state,value) for state,value in zip(states,gates)]
    except ValueError as exc:
        return {"refused":str(exc)}
    if not all(ready) or any(pin!=pins[0] for pin in pins):
        return {"waiting":True}
    ps = ask("/usr/bin/ps","-ww","-u",str(uid),"-o","pid=,args=")
    need(not re.search(rb"(?:^|[\s/])site\.py\s+archive(?:\s|$)",ps))
    return dict(ep=ids[0],slots=names,pin=pins[0],
                batch=json.loads((root/"transport/hot-epochs.loaded.json").read_bytes())["active"])


class StationRefused(ValueError):
    """STOP or an unexpected EP identity. Never repeat the operation."""


class NotRegistered(ValueError):
    """The expected EP is still joining/leaving the collector."""


def slot_rows(sup,fields):
    import json
    # native checks the command's exit status before returning its stdout.
    raw=sup.native("condor_status","-constraint",'Machine =?= ' + json.dumps(MACHINE),
                   "-json","-attributes",fields.replace(" ",","))
    if not raw.strip():
        return []
    def unique(pairs):
        row={k.lower():v for k,v in pairs}
        if len(row)!=len(pairs):
            raise ValueError("duplicate collector attribute")
        return row
    rows=json.loads(raw,object_pairs_hook=unique)
    if type(rows) is not list or len(rows)>1000 or any(type(r) is not dict for r in rows):
        raise ValueError("invalid collector projection")
    return rows


def collector(admin):
    import sys
    from pathlib import Path
    sys.path.insert(0,str(Path(admin)/"a2-v2"))
    from supervisor import Supervisor
    sup=Supervisor(Path(admin))
    if sup.queue() or sup.pending() is not None:
        return {"busy":True}
    return slot_rows(sup,f"Name Machine AuthenticatedIdentity {ATTRIBUTE}Generation State Activity "
                         "MyAddress DaemonStartTime LastHeardFrom")


def registered(rows,count,now,*,after=0):
    machine=MACHINE
    for row in rows:
        require(row["machine"]==machine and row["authenticatedidentity"]==IDENTITY
                and row[ATTRIBUTE.lower() + "generation"]==GEN,"unrecognised remote registration")
    ready=[slot_ready(row["state"],row["activity"]) for row in rows]
    if not all(ready):
        raise NotRegistered("remote slots still starting")
    names={"slot%d@"%i+machine for i in range(1,count+1)}
    if len(rows)!=count or {row["name"] for row in rows}!=names:
        raise NotRegistered(f"expected {count} remote slots, observed {len(rows)}")
    if rows and (len({row["daemonstarttime"] for row in rows})!=1 or
                 any(not after<row["daemonstarttime"]<=row["lastheardfrom"] or
                     not 0<=now-row["lastheardfrom"]<=65 for row in rows)):
        raise NotRegistered("old remote announcement")


def wait_read(plan,seconds,guard,read_once):
    # Same wall-clock and monotonic cut budget as renewal. Repeat observations only.
    source=sites.current.program("resident/renewal/renewal_reads.py")
    budget=runpy.run_path(str(source))["Budget"](time.time()+plan.remaining(seconds),lambda row:None)
    deadline=plan.deadline
    try:
        while True:
            if budget.remaining()<=0:
                raise NotRegistered("registration time exhausted")
            guard()
            plan.deadline=time.time()+budget.remaining()
            try:
                answer=read_once()
            except NotRegistered:
                if budget.remaining()<=0:
                    raise
                time.sleep(min(1,budget.remaining()))
                continue
            if budget.remaining()<=0:
                raise NotRegistered("late registration read")
            return answer
    finally:
        plan.deadline=deadline


def old_station(root, index, ep, until, start_by, stale=None):
    """Run inside the tagged stdin program, after the original files have returned."""
    import os, re, subprocess
    from pathlib import Path
    with open(index,"rb") as handle:
        index_lock(handle,until,start_by)
        root=Path(root)
        if any(os.path.lexists(root/s) for s in (f"{REMOTE}/STOP","transport/STOP")):
            return {"refused":"foreign STOP"}
        if not re.fullmatch("[0-9a-f]{64}",ep) or json.loads((root/f"{REMOTE}/profile.json").read_bytes())["ep_id"]!=ep:
            return {"refused":"original EP binding changed"}
        uid=os.getuid()
        docker=[str(Path.home()/DOCKER),
                "--host",f"unix:///run/user/{uid}/docker.sock","exec","--user","64:64"]
        report=subprocess.run([*docker,ep,"/usr/bin/python3","-IBS",EP_NATIVE,"inspect-all"],
                              stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=18)
        data=json.loads(report.stdout)
        slots=[data["slot"],data["a2_slot"]]
        gates=[(data.get("gate") or {}).get(ATTRIBUTE + "Admission"),(data.get("a2_gate") or {}).get(ATTRIBUTE + "LongAdmission")]
        if any(s["Name"]!=f"slot{i}@{MACHINE}" for i,s in enumerate(slots,1)):
            return {"refused":"wrong original EP slot name"}
        try:
            ready=[slot_ready(s["State"],s["Activity"],gate) for s,gate in zip(slots,gates)]
        except ValueError as exc:
            return {"refused":str(exc)}
        live=slots[0]["DaemonStartTime"]
        if (type(live)!=int or live<=0 or not all(ready) or slots[1]["DaemonStartTime"]!=live):
            if stale is None:
                return None
            raise ValueError("original EP not idle")
        if stale is None:
            return live
        if type(stale)!=int or not 0<stale<live:
            raise ValueError("not an old slot3")
        ad=('MyType = "Query"\nTargetType = "Machine"\n'
            f'Requirements = (Name == "slot3@{MACHINE}") && (DaemonStartTime == {stale})\n')
        cmd=[*docker,"-i","-e","CONDOR_CONFIG=" + EP_CONFIG,ep,
             "/usr/sbin/condor_advertise","INVALIDATE_STARTD_ADS","-"]
        reply=subprocess.run(cmd,input=ad.encode(),capture_output=True,timeout=15)
        return dict(ep=ep,daemon=live,query=ad,rc=reply.returncode,
                    stdout=reply.stdout.decode(errors="replace"),stderr=reply.stderr.decode(errors="replace"))


def exited_ep(root,index,ep,until,start_by):
    import os, re, subprocess
    from pathlib import Path
    with open(index,"rb") as handle:
        index_lock(handle,until,start_by)
        root=Path(root)
        if (not re.fullmatch("[0-9a-f]{64}",ep) or json.loads((root/f"{REMOTE}/profile.json").read_bytes())["ep_id"]!=ep
                or any(os.path.lexists(root/s) for s in (f"{REMOTE}/STOP","transport/STOP"))):
            raise ValueError("original EP changed or STOP")
        docker=Path.home()/DOCKER
        row,=json.loads(subprocess.check_output([str(docker),"--host",f"unix:///run/user/{os.getuid()}/docker.sock",
                                                 "inspect","--type","container",ep],timeout=12))
        state=row["State"]
        if (row["Id"]!=ep or state["Running"] is not False or state["Status"]!="exited" or state["Pid"]!=0
                or not state["FinishedAt"] or state["FinishedAt"].startswith("0001-")):
            raise ValueError("original EP not stopped")
        return state["FinishedAt"]


def stale_pair(plan,rows,rows_now,guard):
    """A lost invalidation may leave the two original, frozen advertisements."""
    folder=plan.homes[LOCAL]
    before=read(folder/"before.json")["idle"]
    pinned=before[LOCAL]["sites"][REMOTE]
    ep=before[REMOTE]["ep"]
    def stopped():
        guard()
        source="import json\n"+probe_header()+inspect.getsource(index_lock)+inspect.getsource(exited_ep)+"\nmain=exited_ep"
        args=dict(root=str(plan.roots[REMOTE]),index=str(plan.homes[REMOTE]/"index.json"),
                  ep=ep,until=plan.deadline,start_by=time.time()+plan.remaining(10))
        return remote(plan.values,source,args,plan.remaining(25),"stopped original EP")
    def frozen(ads):
        names={r["name"] for r in ads}
        require(len(ads)==len(names) and names <= {f"slot1@{MACHINE}",f"slot2@{MACHINE}"},
                "unexpected remaining remote slots")
        for r in ads:
            require(r["machine"]==MACHINE and r["authenticatedidentity"]==IDENTITY
                    and r[ATTRIBUTE.lower() + "generation"]==GEN and r["myaddress"]==pinned["address"]
                    and r["daemonstarttime"]==pinned["daemon_start"] and type(r["lastheardfrom"]) is int,
                    "remaining remote registration differs")
        ready=[slot_ready(r["state"],r["activity"]) for r in ads]
        if not all(ready):
            raise NotRegistered("original slots still starting")
        return {r["name"]:r["lastheardfrom"] for r in ads}
    heartbeat=frozen(rows)
    finished=stopped()
    require(plan.remaining(6)>5,"no time to verify stale advertisements")
    time.sleep(5)
    after=rows_now()
    require(finished==stopped(),"original EP restarted")
    if after and frozen(after)!=heartbeat:
        raise NotRegistered("remote advertisements still changing")
    write(folder/"stopped-ads.json",encode(dict(ep=ep,finished=finished,before=rows,after=after)))


def settle_registration(plan,count,guard,seconds=90,original=None):
    code=probe_header()+inspect.getsource(slot_rows)+inspect.getsource(collector)+"\nimport sys,json\nprint(json.dumps(collector(sys.argv[1])))"
    def rows_now():
        guard()
        require(not any(os.path.lexists(f) for f in (plan.admin/"STOP",plan.admin/"eval-declared/STOP",
                                                     plan.roots[LOCAL]/"transport/STOP")),"foreign STOP")
        try:
            rows=json.loads(invoke(["/usr/bin/python3","-IBS","-c",code,str(plan.admin)],plan.remaining(30),
                                   what="remote collector or queue"))
        except (ValueError,OSError,subprocess.SubprocessError) as error:
            raise NotRegistered("collector or queue not available") from error
        require(rows!={"busy":True},"work present")
        require(isinstance(rows,list),"missing collector result")
        return rows

    def station(stale=None):
        guard()
        source="import json\n"+probe_header()+inspect.getsource(index_lock)+SLOT_CHECK+inspect.getsource(old_station)+"\nmain=old_station"
        args=dict(root=str(plan.roots[REMOTE]),ep=original,index=str(plan.homes[REMOTE]/"index.json"),
                  until=plan.deadline,start_by=time.time()+plan.remaining(30),stale=stale)
        try:
            reply=remote(plan.values,source,args,plan.remaining(68),"original remote EP")
        except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as error:
            if stale is not None:
                raise
            raise NotRegistered("original EP read not ready") from error
        if isinstance(reply,dict) and "refused" in reply:
            raise StationRefused(reply["refused"])
        if stale is None and (type(reply)!=int or reply<=0):
            raise NotRegistered("original EP not idle yet")
        return reply

    def check_pair(rows,live):
        proof=plan.homes[LOCAL]/"new-ep.json"
        prior=read(proof)["daemon_start"] if os.path.lexists(proof) else 0
        registered(rows,2,time.time(),after=prior)
        if any(r["daemonstarttime"]!=live or r["lastheardfrom"]<live for r in rows):
            raise NotRegistered("waiting for original EP heartbeat")

    def observe():
        rows=rows_now()
        if original is None:
            if count==0 and rows:
                return stale_pair(plan,rows,rows_now,guard)
            if count==3:
                folder=plan.homes[LOCAL]
                prior=read(folder/"before.json")["idle"][LOCAL]["sites"][REMOTE]["daemon_start"]
                registered(rows,count,time.time(),after=prior)
                write(folder/"new-ep.json",encode(dict(daemon_start=rows[0]["daemonstarttime"],rows=rows)))
                return
            return registered(rows,count,time.time())
        require(count==2,"original EP must have two slots")
        third=[r for r in rows if r["name"]==f"slot3@{MACHINE}"]
        pair=[r for r in rows if r["name"]!=f"slot3@{MACHINE}"]
        live=station()
        check_pair(pair,live)
        if not third:
            return
        require(len(third)==1,"ambiguous slot3")
        item=third[0]
        stale=item["daemonstarttime"]
        require(item["machine"]==MACHINE and item["authenticatedidentity"]==IDENTITY
                and item[ATTRIBUTE.lower() + "generation"]==GEN and (item["state"],item["activity"])==("Unclaimed","Idle")
                and type(stale)==int and 0<stale<live,"unproved stale slot3")
        # A lost reply still consumes one of the three attempts. Only readback proves removal.
        folder=plan.homes[LOCAL]
        for n in range(1,4):
            prefix="slot3-%d-"%n
            if not os.path.lexists(folder/(prefix+"before.json")):
                break
        else:
            raise ValueError("slot3 remains after three attempts; keep paused and repeat restore after expiry")
        def save(name,**facts):
            write(folder/(prefix+name+".json"),encode(dict(at=int(time.time()),**facts)))
        save("before",rows=rows,ep=original,daemon=live)
        try:
            reply=station(stale)
        except StationRefused as exc:
            save("command",reply=dict(error=str(exc)))
            raise
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            reply=dict(error=type(exc).__name__)
        save("command",reply=reply)
        try:
            after=rows_now()
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            save("after",error=type(exc).__name__)
            raise
        save("after",rows=after)
        check_pair(after,live)
    wait_read(plan,seconds,guard,observe)


def site_clear(root):
    import fcntl, os, time
    from pathlib import Path
    from contextlib import ExitStack
    root=Path(root)
    until=time.monotonic()+20
    with ExitStack() as stack:
        for name in (f"{REMOTE}-eval/gate.lock","eval-long/site.lock"):
            fd=os.open(root/name,os.O_RDWR|os.O_NOFOLLOW)
            stack.callback(os.close,fd)
            while True:
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic()>=until:
                        raise
                    time.sleep(.1)
        if any(os.path.lexists(root/name) for name in (f"{REMOTE}/STOP","transport/STOP")):
            raise ValueError("foreign stop")
        return True


def drained(plan,guard,returning=False):
    # Both controllers are unloaded. The caller owns intake, drive and queue-mutation.
    guard()
    for row in plan.steps:
        if row["phase"]=="stop" and row["id"].startswith(("item02-","item03-")):
            plan.action(row,"verify")
    verify=next(s for s in plan.steps if s["id"]==f"item02-tls-{REMOTE}-return")["verify"]
    free=verify[:3]+["free"]+verify[4:]
    invoke([*free,"--start-by",str(time.time()+plan.remaining(30 if returning else 10))],
           plan.remaining(125),what="remote port")
    if not returning:
        settle_registration(plan,0,guard,300)
    require(remote(plan.values,"import json\n"+probe_header()+inspect.getsource(site_clear)+"\nmain=site_clear",
                   dict(root=str(plan.roots[REMOTE])),plan.remaining(30),"remote site locks"),
            "remote site locks held")
    guard()


def native(admin, paused, gates_only=False, unsent=(), slots=None, report_queue=False):
    import hashlib, json, os, re, subprocess, sys
    from pathlib import Path
    admin = Path(admin)
    sys.path.insert(0,str(admin/"a2-v2"))
    from supervisor import Supervisor, NativeFailure, NativeReadTimeout
    from long_carry import station
    transient=(NativeFailure,NativeReadTimeout,json.JSONDecodeError,subprocess.SubprocessError,OSError)
    sup = Supervisor(admin)
    def cat(path):
        raw = subprocess.check_output(sup.submit_exec+["/bin/cat",path], timeout=15)
        return "sha256:"+hashlib.sha256(raw).hexdigest()
    gates = dict(submit=sup.p["submit_container_id"], hold=cat("/etc/condor/condor_config.local"),
                 gate=cat(MOUNTED))
    if gates_only:
        return gates
    try:
        queued=sup.queue()
    except transient:
        return {"waiting":True}
    if report_queue and queued:
        return {"queued": [row["globaljobid"] for row in queued]}
    if not sup.inflight_open() or sup.admission_open() == paused or queued or sup.pending() is not None:
        raise ValueError("native work in progress")
    try:
        sup.schedd()
    except transient:
        return {"waiting":True}
    for run in unsent:
        if not re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{7,79}",run):
            raise ValueError("invalid unsent Run")
        if sup.rows("condor_history",["-constraint",'CIRunId =?= "'+run+'"',"-limit","1"],"GlobalJobId CIRunId"):
            raise ValueError("unsent Run found in native history")
    # An empty schedd queue alone does not prove that the last transfer has exited.
    survey = """
import os
for attempt in range(4):
    seen=set()
    try:
        for name in os.listdir("/proc"):
            if name.isdecimal():
                with open("/proc/"+name+"/comm","rb") as stream:
                    cmd=stream.read().strip()
                if not cmd or cmd==b"condor_shadow":
                    raise SystemExit(1)
                seen.add(int(name))
    except (FileNotFoundError,ProcessLookupError):
        continue
    if not {1,os.getpid()} <= seen:
        raise SystemExit(1)
    break
else:
    raise SystemExit(1)
"""
    subprocess.run(sup.submit_exec+["/usr/bin/python3","-IBS","-c",survey],
                   stdin=subprocess.DEVNULL,check=True,timeout=12)
    class Joining(Exception):
        pass

    class IdleOnly:
        # long_carry performs its own identity and gate checks, then asks for membership.
        def __contains__(self,pair):
            if not slot_ready(*pair):
                raise Joining()
            return True

    try:
        if slots is not None:
            rows=slot_rows(sup,"Name State Activity DaemonStartTime MyAddress LastHeardFrom")
            ready=[slot_ready(r["state"],r["activity"]) for r in rows]
            if not all(ready) or sorted(r["name"] for r in rows)!=[f"slot{n}@{MACHINE}" for n in range(1,slots+1)]:
                return {"waiting":True}
            import time
            pin=sup.p["sites"][REMOTE]
            if any(r["daemonstarttime"]!=pin["daemon_start"] or r["myaddress"]!=pin["address"] or
                   not 0<=time.time()-r["lastheardfrom"]<=65 for r in rows):
                return {"waiting":True}
        for name in (LOCAL,REMOTE):
            row=sup.station(name)
            gate=row.get("admission_open")
            if gate is not None and gate is not False:
                raise SlotRefused(f"{name} gate open, State={row['state']} Activity={row['activity']}")
            if not slot_ready(row["state"],row["activity"]) or gate is None:
                return {"waiting":True}
        station(sup,IdleOnly())
    except (Joining, *transient):
        return {"waiting":True}
    ps = subprocess.check_output(["/bin/ps","-ww","-U",str(os.getuid()),"-o","pid=,command="],timeout=5)
    if re.search(rb"(?:^|[\s/])receive\.py(?:\s|$)",ps):
        raise ValueError("return transfer active")
    if report_queue:
        gates["queued"] = []
    return dict(gates, sites=sup.p["sites"])


def fixed_gates(plan):
    from .cutover_records import station_gates
    # Only the pinned HOLD text and the canonical closed gate are copied from the containers.
    program = """
import sys,subprocess
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0,str(root/"a2-v2"))
from supervisor import Supervisor
sys.stdout.buffer.write(subprocess.check_output(Supervisor(root).submit_exec+
    ["/bin/cat","/etc/condor/condor_config.local"],timeout=12))
"""
    raw = invoke(["/usr/bin/python3","-IBS","-c",program,str(plan.admin)],plan.remaining(20),what="Submit HOLD")
    require(digest(raw)==HOLD,"HOLD differs")
    return {"submit.hold":raw,"mac.99":station_gates()[LOCAL]["admission/99-gate.conf"].encode()}


def original_gates(plan, submit):
    code = probe_header()+SLOT_CHECK+inspect.getsource(slot_rows)+inspect.getsource(native)+"\nimport sys,json\nprint(json.dumps(native(sys.argv[1],True,True)))"
    gates = json.loads(invoke(["/usr/bin/python3","-IBS","-c",code,str(plan.admin)],
                              plan.remaining(45),what="Submit before cold handover"))
    require(gates==dict(submit=submit,hold=HOLD,gate=GATE),"not the original open Submit and HOLD")


def idle(plan, paused, slots, *, require_processes=True, hold=(HOLD,)):
    private(plan.admin/"runtime-owners")
    require(not any(os.path.lexists(plan.admin/k) for k in ("STOP","eval-declared/STOP")),"foreign STOP")
    runs = long_runs(plan.admin/"eval-long")
    unsent = sorted(k for k,v in runs.items() if v=="unsent")
    program = probe_header()+SLOT_CHECK+inspect.getsource(slot_rows)+inspect.getsource(native)+"""
import sys,json
try:
    result=native(sys.argv[1],bool(int(sys.argv[2])),slots=int(sys.argv[3]),unsent=sys.argv[4:])
except SlotRefused as exc:
    result={"refused":str(exc)}
print(json.dumps(result))
"""
    mac = json.loads(invoke(["/usr/bin/python3","-IBS","-c",program,str(plan.admin),str(int(paused)),str(slots),*unsent],
                            plan.remaining(85), what="queue, leases or native gates"))
    if "refused" in mac:
        raise StationRefused(mac["refused"])
    if mac.get("waiting"):
        raise NotRegistered("collector slots not settled")
    require(mac["hold"] in hold and mac["gate"]==GATE, "unexpected Submit HOLD or gate")
    try:
        source="import json\n"+probe_header()+SLOT_CHECK+inspect.getsource(remote_station)+"\nmain=remote_station\n"
        remote_state=remote(plan.values,source,dict(root=str(plan.roots[REMOTE]),runs=runs,
                            expected_slots=slots),plan.remaining(45),"remote gates or leases")
    except (SSHUnavailable,subprocess.TimeoutExpired) as exc:
        raise NotRegistered("remote EP connection unavailable") from exc
    if "refused" in remote_state:
        raise StationRefused(remote_state["refused"])
    if remote_state.get("waiting") or any(remote_state["pin"][key]!=mac["sites"][REMOTE][key]
                                          for key in ("address","daemon_start")):
        raise NotRegistered("remote EP not responding")
    if paused and slots==3:
        original=read(plan.homes[LOCAL]/"before.json")["idle"][LOCAL]["sites"][REMOTE]
        if remote_state["pin"]["daemon_start"]<=original["daemon_start"]:
            raise NotRegistered("previous remote registration not replaced")
    live = batch(plan)
    look = json.loads(invoke(["/usr/bin/python3","-IBS",str(plan.admin/"eval-declared/code/look.py")],
                             plan.remaining(45),what="short entry"))
    require(remote_state["batch"] == live["name"] == look["batch"] ==
            read(plan.roots[LOCAL]/"transport/hot-epochs.loaded.json")["active"] and
            look["gate"]=="open" and look["pending"]==[] and look["problems"]==[] and look["stop"] is False,
            "short or transport not idle")
    from .cutover_records import station_gates
    from .cutover_services import label_pid
    from . import resident
    expected = station_gates()[LOCAL]["admission/99-gate.conf"].encode()
    path = plan.source.original["guest"]+"/admission/99-gate.conf"
    gate = resident.look("colima",[path],[],plan.values)["files"][path]
    require(gate and gate.get("sha256")==digest(expected),"Mac 99 differs")
    prefix = "gui/"+str(os.getuid())+"/local."+plan.values["ACCOUNT"]+f".{NAMESPACE}.production-"
    pids = {key:label_pid(prefix+key) for key in ("identity-window","supervisor-retry-02")}
    if require_processes:
        require(all(type(pid) is int and pid>1 for pid in pids.values()),"controller or supervisor not running")
    return {LOCAL: mac, REMOTE: remote_state, 'epoch': live, 'pids': pids, 'unsent': unsent, 'guest_gate': gate}


def health(plan, earliest):
    end = time.monotonic()+plan.remaining(130)
    target=["/usr/bin/python3","-IBS",str(plan.source.target["health"])+"/check.py","--read-only"]
    expected={"controller","intake","scheduler","akmatori","alertmanager",LOCAL,REMOTE}
    while True:
        left=min(end-time.monotonic(),plan.remaining(50))
        if left<=0:
            raise ValueError("seven live checks failed")
        try:
            result=json.loads(invoke(target,left,what="seven health checks"))
            checks=result["checks"]
            if (isinstance(checks,dict) and set(checks)==expected and all(x is True for x in checks.values())
                    and earliest<=result["at"]<=time.time() and time.monotonic()<end):
                return result
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
            pass
        time.sleep(max(0,min(plan.remaining(3),end-time.monotonic())))
