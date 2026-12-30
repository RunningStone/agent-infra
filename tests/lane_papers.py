"""长短票在远端执行节点上留下的记录，字段和写法跟两条通道写的一样。给几份测试共用，自己不是用例。"""
import hashlib
import json
import shutil

GEN, SHORT_SLOT, LONG_SLOT = "resident-example-v1", "slot1@node-b-host", "slot2@node-b-host"
JOB, UNIT = "submit@submit#7.0#70", "a" * 32


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, value, mode=0o400):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.unlink(missing_ok=True)
    if value is not None:
        path.write_bytes(value if type(value) is bytes else encode(value))
        path.chmod(mode)
    return path


def signed(base, run, memory=16384, until=2**40):
    """签发文件，返回它的合同摘要。"""
    names = {"request.json": dict(run=run, limits=dict(memory_mib=memory)), "approval.json": dict(run=run, not_after=until)}
    if base.name == "eval-long":
        names["long-grant.json"] = dict(run=run, cutoff=until)
    for name, value in names.items():
        put(base / "authority/approvals" / run / name, value)
    raws = [encode(value) for value in names.values()]
    return digest(b"".join(raws)) if base.name == "nodeb-eval" else digest(encode([digest(raw) for raw in raws]))


def opened(base, run, now, memory=16384, back=600):
    """开了场、起了跑，还没结束。"""
    contract, folder = signed(base, run, memory), base / "runs" / run
    if base.name == "nodeb-eval":
        put(folder / "armed.json", dict(run=run, job=JOB, scope=dict(run=run, contract=contract, limits=dict(memory_mib=memory)), starts_by=now + 45, return_by=now + back))
        put(folder / "native-running.json", dict(job=JOB, claim={}, at=now))
    else:
        same = dict(generation=GEN, run=run, job=JOB, contract=contract)
        put(folder / "bound.json", dict(run=run, job=JOB, binding_hash=contract, memory_mib=memory, return_by=now + back))
        put(folder / "closed.json", same)
        put(folder / "owner.json", dict(same, starts=1, invocation_id=UNIT))
    return folder


def ended(base, run, now, outcome="ok"):
    """结束、验过，槽放开了，通道写下归还回执。"""
    folder = base / "runs" / run
    if base.name == "nodeb-eval":
        contract = json.loads((folder / "armed.json").read_bytes())["scope"]["contract"]
        put(folder / "terminal.json", dict(schema="agentinfra.eval-terminal/1", run=run, job=JOB, contract=contract, slot=SHORT_SLOT, outcome=outcome, reason=None, usage={},
                                           retention={}, result=[], finished_at=now))
        put(base / "runs" / (run + ".cutoff.json"), dict(attempt=0, at=now + 6))
    else:
        same, owner = (json.loads((folder / name).read_bytes()) for name in ("closed.json", "owner.json"))
        put(folder / "exit-evidence.json", dict(same, invocation_id=UNIT, ok=outcome == "ok"))
        custody = put(folder / "custody.json", dict(owner=owner, process=dict(same, invocation_id=UNIT)))
        put(folder / "terminal.json", dict(same, schema="agentinfra.long-result/1", slot=LONG_SLOT, starts=1, manifest_sha256=digest(custody.read_bytes()), outcome=outcome))
    receipt(base, run, now + 7)
    return folder


def receipt(base, run, now, /, **changes):
    """归还回执，照现在放着的开场记录和终态写。changes 改其中一项；native、matcher 里的写成 native__jobstatus 这样。"""
    folder, short = base / "runs" / run, base.name == "nodeb-eval"
    opening, end = folder / ("armed.json" if short else "bound.json"), folder / "terminal.json"
    row, last = json.loads(opening.read_bytes()), json.loads(end.read_bytes()) if end.exists() else None
    contract, slot = row["scope"]["contract"] if short else row["binding_hash"], SHORT_SLOT if short else LONG_SLOT
    starts = 0 if last is None else last.get("starts", 1)
    note = dict(schema="agentinfra.returned/1", lane=base.name, run=run, job=row["job"], contract=contract, opening=digest(opening.read_bytes()), terminal=last and digest(end.read_bytes()),
                native=dict(globaljobid=row["job"], cirunid=run, agentinfracontractsha256=contract, jobstatus=4 if starts else 3, numjobstarts=starts, remotehost=None,
                            lastremotehost=slot if starts else None, source="history", at=now),
                matcher=dict(slot=slot, state="Unclaimed", activity="Idle", closed=True), at=now, by="lane")
    for name, value in changes.items():
        part, _, inner = name.partition("__")
        target, key = (note[part], inner) if inner else (note, name)
        if value is KeyError:
            del target[key]
        else:
            target[key] = value
    return put(folder / "returned.json", note)


def leftovers(base, run):
    """换签断在中间留下的 .<run>.old，里面是什么样都有。用完就撤。"""
    old = base / "authority/approvals" / f".{run}.old"
    for memory, until in ((16384, 2**40), (256, 2**40), (16384, 1), (-1, True)):
        signed(base, old.name, memory, until)
        yield old
        put(old / "request.json", b"{")
        yield old
        shutil.rmtree(old)
        old.mkdir()                                 # 什么都没有
        yield old
        shutil.rmtree(old)


def records(base, run, now):
    """runs/<run> 里各种样子的记录，逐个摆好，用完就撤。最后两种是真的开场、真的终态，正式路径上也有票。"""
    folder = base / "runs" / run
    first, last, own = folder / ("armed.json" if base.name == "nodeb-eval" else "bound.json"), folder / "terminal.json", lambda name: dict(run=name, scope=dict(run=name))
    odd = {"空目录": {}, "读不明白": {first: b"{", last: b"[]"}, "别的号": {first: own("other-run-0001"), last: own("other-run-0001")},
           **{"只写同号的 " + path.name: {path: own(run)} for path in (first, folder / "armed.json", last)}}
    for said in (*odd, "真的开场", "真的终态"):
        folder.mkdir(mode=0o700)
        for path, value in odd.get(said, {}).items():
            put(path, value)
        if said not in odd:
            opened(base, run, now)
        if said == "真的终态":
            ended(base, run, now + 100)
        yield said
        for path in (folder, base / "authority/approvals" / run):
            shutil.rmtree(path, ignore_errors=True)
        folder.with_name(run + ".cutoff.json").unlink(missing_ok=True)
