"""从封签票包准备、核对、装退和验收评分票册。只在 Mac 发起装退。"""
import argparse
import inspect
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

from integration import cutover_checks as checks, hotfix, hotfix_far, resident, sites
from integration import score_ticket_acl as acl, score_ticket_renewal as renewal, score_ticket_site as site
from integration.hotfix_files import need, sync
from integration.render import ROOT, Refuse, fill

LIBRARY = sites.current.path / "resident"
TICKETS_KEY = sites.current.values.get("SCORE_TICKETS_KEY", "SCORE_TICKETS_SHA")
TEMPLATE = LIBRARY/site.REMOTE/(site.REMOTE + "-eval")/site.MODULE
MANIFEST = LIBRARY/"manifest.json"
VERSION = "agent-infra.score-tickets/1"
GO = re.compile(r"msg_[0-9a-f]{12}")
ASSETS = {site.TICKETS: "tickets.json", site.RERUNS: "reruns.json", site.MODULE: site.WORKFLOW + ".py",
          **dict(zip(site.POLICY, ("policy.json", "policy.sha256")))}
KEPT = (site.SCORE+"/score_guard.py", site.RERUNS, "code/score_site.py")
FORWARD_RESERVE = hotfix.WAY_BACK


def external(path):
    path = path.absolute()
    real = path.resolve()
    need(path == real and all(real != tree and tree not in real.parents for tree in (ROOT, sites.SiteSource.from_path(sites.current.path).ops_root) if tree), "私有路径须在仓库以外，且不能重定向")
    return real


def package(path, seal):
    raw = site.read(path/"SHA256SUMS", owner=False)
    need(site.HEX.fullmatch(seal) and site.sha(raw) == seal, "票包封签不符")
    pins = {}
    for line in raw.decode("ascii").splitlines():
        sha, name = line.split("  ", 1)
        name = site.relative(name)
        need(name != "SHA256SUMS" and name not in pins and site.HEX.fullmatch(sha), "封签清单有重复或非法条目")
        pins[name] = sha
    found = {path_.relative_to(path).as_posix() for path_ in path.rglob("*")
             if path_.is_symlink() or not path_.is_dir()}
    need(found == {*pins, "SHA256SUMS"}, "票包多件或缺件：" + "、".join(sorted(found ^ {*pins, "SHA256SUMS"})))
    files = {name: site.read(path/name, owner=False) for name in pins}
    wrong = [name for name, raw_ in files.items() if site.sha(raw_) != pins[name]]
    need(not wrong, "票包文件摘要不符：" + "、".join(wrong))
    return files


def image(raw):
    return None if raw is None else [len(raw), site.sha(raw)]


def rendered(values, tickets_sha):
    manifest = site.decode(MANIFEST.read_bytes())
    guard = site.sha((LIBRARY/manifest["pins"]["PIN_SCORE_GUARD"]).read_bytes())
    return fill(TEMPLATE.read_text(), {**values, "PIN_SCORE_GUARD": guard, TICKETS_KEY: tickets_sha},
                site.WORKFLOW + ".py").encode()


def policy_after(raw, before_sha, after_sha):
    old = site.decode(raw)
    workflow = old["workflows"][site.WORKFLOW]
    need(workflow["module_sha256"] == before_sha, "现行策略的评分摘要不是模块前像")
    workflow["module_sha256"] = after_sha
    field = rb'"module_sha256"\s*:\s*"(' + before_sha.encode() + rb')"'
    for match in re.finditer(field, raw):
        start, end = match.span(1)
        new = raw[:start]+after_sha.encode()+raw[end:]
        if site.decode(new) == old:
            return new
    raise ValueError("现行策略找不到可替换的 评分模块摘要")


def protect_signed(before, after, reruns, signed, *, before_reruns=None):
    before_reruns = reruns if before_reruns is None else before_reruns
    old, old_open = acl.registry(before, before_reruns)
    new, _ = acl.registry(after, reruns)
    earlier = before_reruns["reruns"]
    revised = [key for key, row in earlier.items() if reruns["reruns"].get(key) != row]
    need(not revised, "旧继任票条目变化：" + "、".join(revised))
    pinned = {}
    for req in signed:
        pinned.setdefault(req["key"], set()).add(req["input_sha256"])
    wrong = []
    for key in sorted(set(old_open) | set(before["open"]) | pinned.keys()):
        row = old.get(key)
        if row is None or key not in new or site.encode(row) != site.encode(new[key]):
            wrong.append(key)
            continue
        ticket = site.encode(row)
        input_sha = site.sha(site.encode({"schema": site.NAMESPACE + ".eval-input/1",
                                           "files": [{"path": "ticket.json", "bytes": len(ticket), "sha256": site.sha(ticket)}]}))
        if pinned.get(key, {input_sha}) != {input_sha}:
            wrong.append(key)
    need(not wrong, "旧签票条目或摘要变化：" + "、".join(wrong))


def listed_tables(live, files):
    table = site.decode(files["files.json"])
    need(table["schema"] == site.NAMESPACE + ".score-files/1" and set(table["hosts"]) == set(site.BOTH), "票包文件表格式不对")
    tables = {}
    for host, item in table["hosts"].items():
        need(set(item) == {"root", "files"} and item["root"] == "~/"+live.roots[host].relative_to(live.homes[host]).as_posix(),
             f"{host} 包内根目录不符")
        rows = {}
        for row in item["files"]:
            name = row["path"]
            need(set(row) == {"path", "from", "before", "after"} and name not in rows, f"{host} 文件表有重复或非法条目")
            rows[name] = row
        tables[host] = rows
    return tables


def assembled(live, files, selftest):
    table = listed_tables(live, files)
    book_raw = files["before/tickets.json"], files[f"site/workflows/{site.WORKFLOW}/tickets.json"]
    new_reruns = files[f"site/workflows/{site.WORKFLOW}/reruns.json"]
    rerun_raw = files.get("before/reruns.json", new_reruns), new_reruns
    before, after = map(site.decode, book_raw)
    before_reruns, reruns = map(site.decode, rerun_raw)
    kitbase = site.SCORE+"/kit/"
    kit = {side: {kitbase+site.relative(name): pin for name, pin in book["kit"].items()}
           for side, book in (("before", before), ("after", after))}
    oldkit, newkit = kit["before"], kit["after"]
    changed = {name for name in oldkit.keys() | newkit.keys() if oldkit.get(name) != newkit.get(name)}
    need(all(site.KNOWN.fullmatch(name) for name in changed), "票包改了 kit/known 之外的 kit 文件")
    catalogues = [name for name, images in ((site.TICKETS, book_raw), (site.RERUNS, rerun_raw)) if images[0] != images[1]]
    order = {"mac": list(site.POLICY), site.REMOTE: [*sorted(changed), *catalogues, site.MODULE, *site.POLICY]}
    new_at = {name: "site/"+name.removeprefix("code/") for name in order[site.REMOTE] if name not in site.POLICY}
    new_at.update({name: "after/"+ASSETS[name] for name in site.POLICY})
    for host, names in order.items():
        need(set(table[host]) == set(names), f"{host} 票包文件表多件或缺件：" + "、".join(sorted(set(table[host]) ^ set(names))))
        for name in names:
            row = table[host][name]
            target = None if name in changed and name not in newkit else new_at[name]
            need(row["from"] == target, f"{host} 后像位置不对：{name}")
            old = oldkit.get(name) if name in changed else image(files["before/"+ASSETS[name]])
            new = image(files[target]) if target else None
            need(row["before"] == old and row["after"] == new
                 and (name not in changed or newkit.get(name) == new), f"{host} 包内前后像不符：{name}")

    installs = {name: files[where] for name, where in new_at.items()
                if name not in changed or name in newkit}
    kept = {name: site.sha(files["site/"+name.removeprefix("code/")])
            for name in (*KEPT, site.TICKETS) if name not in catalogues}
    for name, pin in newkit.items():
        raw = files["site/"+name.removeprefix("code/")]
        need(image(raw) == pin, f"票册 kit 摘要不符：{name}")
        if name not in changed:
            kept[name] = site.sha(raw)

    tickets_sha, reruns_sha = site.sha(book_raw[1]), site.sha(rerun_raw[1])
    generated = rendered({**live.values, resident.SCORE_RERUNS_KEY: reruns_sha}, tickets_sha)
    need(generated == installs[site.MODULE], "用仓库模板生成的 评分模块 和票包后像不同")
    # The live preimage is independently checked against the sealed old files below.
    was = files[f"before/{site.WORKFLOW}.py"]
    def pins(index):
        return {"tickets.json": site.sha(book_raw[index]), "score_guard.py": kept[KEPT[0]],
                "reruns.json": site.sha(rerun_raw[index])}

    snapshots = {}
    for host, names in order.items():
        remote = host == site.REMOTE
        snapshots[host] = live.ask(host, "snapshot", paths=[*names, *([site.PROOF, *kept] if remote else [])],
                                   proof=str(selftest) if remote else None)
        actual = {name: site.unpack(raw) for name, raw in snapshots[host]["files"].items()}
        for name in names:
            need(image(actual[name]) == table[host][name]["before"], f"{host} 现行前像不同：{name}")
        for name in kept if remote else ():
            need(site.sha(actual[name]) == kept[name], f"远端 未换文件与票包不同：{name}")

    for host in site.BOTH:
        actual = snapshots[host]["files"]
        policy, pin = (site.unpack(actual[name]) for name in site.POLICY)
        need(pin == (site.sha(policy)+"\n").encode(), f"{host} 现行策略摘要不符")
        updated = policy_after(policy, site.sha(was), site.sha(generated))
        need(updated == installs[site.POLICY[0]] and installs[site.POLICY[1]] == (site.sha(updated)+"\n").encode(),
             f"{host} 在现行策略上生成的后像和封签不同")
    proof = site.unpack(snapshots[site.REMOTE]["proof"])
    site.approval_proof(site.unpack(snapshots[site.REMOTE]["files"][site.PROOF]), pins(0), was)
    site.approval_proof(proof, pins(1), generated, fresh=True)
    protect_signed(before, after, reruns, [row for snap in snapshots.values() for row in snap["signed"]],
                   before_reruns=before_reruns)
    installs[site.PROOF] = proof
    order[site.REMOTE].insert(len(order[site.REMOTE])-2, site.PROOF)
    rows = {host: [[name, snapshots[host]["files"][name], site.pack(installs.get(name))]
                   for name in names] for host, names in order.items()}
    acl_paths = []
    if site.RERUNS in catalogues:
        effective, opened = acl.registry(after, reruns)
        acl_paths = sorted({path for key in opened for path in acl.copy_sources(effective[key])})
    return dict(tickets_sha=tickets_sha, reruns_sha=reruns_sha, acl_paths=acl_paths, rows=rows, kept={site.REMOTE: kept, "mac": {}})


def wire_source():
    from integration import hotfix_files
    shared = (hotfix_files.Refused, hotfix_files.need, hotfix_files.digest, hotfix_files.sync, hotfix_files.put)
    return f"import hashlib\nSETTINGS = {site.SETTINGS!r}\n\n" + "\n".join(map(inspect.getsource, (*shared, acl.check_sources))) + "\n" + Path(site.__file__).read_text()


class Live:
    def __init__(self, private):
        self.private = private
        sites.SiteSource.from_path(sites.current.path).verify()
        self.values = resident.site_values(sites.current.path, private)
        self.homes = {host: Path(self.values[key]) for host, key in resident.HOMES.items()}
        for path in self.homes.values():
            need(path.is_absolute() and os.path.normpath(path) == str(path), "入口主目录须为物理绝对路径")
        need(self.homes["mac"] == Path.home(), "须由 Mac 的入口账号执行")
        places = site.decode(MANIFEST.read_bytes())["places"]

        def folder(name):
            place = places[name]
            template = place if type(place) is str else place["to"]
            return Path(fill(template.replace("~/", "@@MAC_HOME@@/", 1), self.values, name))
        self.admin = folder("eval").parents[1]
        self.roots = {"mac": folder("eval").parent, site.REMOTE: self.homes[site.REMOTE]/sites.current.relative/(site.REMOTE + "-eval")}
        self.batches, self.original = folder("renewal-base"), folder("renewal")
        self.source = SimpleNamespace(target={name: str(folder(name)) for name in ("jobs", "supervisor")})
        self.code = {"mac": folder(sites.current.values["RELEASE_PLACE"])/"release", site.REMOTE: self.roots[site.REMOTE]/"code"}
        self.lock_paths = {"mac": [self.original.parents[2]/"journal/intake.lock",
                                  self.admin.parent/"supervisor/queue-mutation.lock", self.roots["mac"]/"drive.lock"],
                           site.REMOTE: [self.roots[site.REMOTE]/"gate.lock", self.roots[site.REMOTE].parent/"eval-long/site.lock"]}
        self.until = None
        self.bundle = None
        self.wire = wire_source()

    def binding(self):
        return {key: self.values[key] for key in ("MAC_HOME", resident.HOMES[site.REMOTE], sites.current.ssh_key, "COMPUTE", "ACCOUNT")}

    def remaining(self, seconds):
        return seconds if self.until is None else min(seconds, self.until-time.time())

    def ask(self, host, verb, **request):
        request.update(site=host, root=str(self.roots[host]), verb=verb, locks=list(map(str, self.lock_paths[host])))
        if self.bundle is not None:
            request.update(rows=self.bundle["rows"][host], kept=self.bundle["kept"][host])
        if host == "mac" and verb == "idle":
            return self.mac_idle()
        if host == "mac" and verb != "verify":
            return site.dispatch(request, self.wire, locked=True)
        program = "wire = " + repr(self.wire) + "\nexec(wire)\nprint(json.dumps(dispatch(json.load(sys.stdin), wire)))\n"
        if host == site.REMOTE:
            program = (f"from pathlib import Path\nif Path.home() != Path({str(self.homes[host])!r}):\n"
                       "    raise SystemExit('远端 登录账号的主目录不是私有配置绑定的目录')\n"+program)
        argv = ["/usr/bin/python3", "-IBS", "-c", program]
        timeout = self.remaining(90 if verb == "acl" else 28)
        need(timeout > 0, f"{host} 操作已到时：{verb}")
        if host == site.REMOTE:
            done = hotfix_far.ssh(self.values, argv, site.encode(request), timeout, strict=True)
        else:
            done = subprocess.run(argv, input=site.encode(request), capture_output=True, timeout=timeout)
        need(done.returncode == 0, f"{host} {verb} 拒绝：" + done.stderr.decode(errors="replace").strip().split("\n")[-1][:1000])
        return site.decode(done.stdout)

    def native_state(self):
        runs = checks.long_runs(self.admin/"eval-long")
        unsent = sorted(key for key, state in runs.items() if state == "unsent")
        program = checks.SLOT_CHECK + inspect.getsource(checks.slot_rows) + inspect.getsource(checks.native) + """
import json,sys
print(json.dumps(native(sys.argv[1],False,slots=3,unsent=sys.argv[2:],report_queue=True)))
"""
        raw = checks.invoke(["/usr/bin/python3", "-IBS", "-c", program, str(self.admin), *unsent],
                            self.remaining(45), what="统一入口队列")
        return site.decode(raw)

    def mac_idle(self):
        root = self.roots["mac"]
        site.available(root, "mac")
        found = self.native_state()
        site.need_idle(root, "mac", terminal=lambda run: self.ask(site.REMOTE, "terminal", run=run),
                       queued=found.get("queued"))
        need(found.get("queued") == [] and found.get("hold") == checks.HOLD and found.get("gate") == checks.GATE,
             "统一入口的队列、工位或原生门没有核清")
        return True

    def quiet(self):
        checks.quiet_extended(self)
        for host in site.BOTH:
            self.ask(host, "idle")

    def lock(self):
        return checks.locks(self)

    def window(self):
        return renewal.active_window(self)

    def clocks(self):
        return checks.clock_check(self)


def prepare(args):
    out, path, private = map(external, (args.out, args.package, args.private))
    need(not os.path.lexists(out), "OUT 已经存在")
    need(args.selftest.is_absolute() and os.path.normpath(args.selftest) == str(args.selftest),
         "--selftest 须是 远端 的物理绝对路径")
    sealed = package(path, args.seal)
    live = Live(private)
    data = assembled(live, sealed, args.selftest)
    if data["acl_paths"]:
        live.ask(site.REMOTE, "acl", paths=data["acl_paths"])
    bundle = dict(schema=VERSION, **data, seal=args.seal, private=str(private), binding=live.binding())
    with tempfile.TemporaryDirectory(prefix=".score-prepare-", dir=out.parent) as temporary:
        ready = Path(temporary)/"out"
        ready.mkdir(mode=0o700)
        site.store(ready/"plan.json", site.encode(bundle))
        need(not os.path.lexists(out), "OUT 已被占用")
        os.rename(ready, out)
        sync(out.parent)
    print(TICKETS_KEY+"="+data["tickets_sha"])
    print(resident.SCORE_RERUNS_KEY+"="+data["reruns_sha"])


def prepared(out):
    out = external(out)
    info = out.lstat()
    need(info.st_uid == os.getuid() and info.st_mode & 0o777 == 0o700 and out.is_dir(), "OUT 不是私有预备目录")
    raw = site.read(out/"plan.json", limit=8*site.MAX_FILE)
    bundle = site.decode(raw)
    need(bundle["schema"] == VERSION, "不是本工具的 OUT")
    live = Live(external(Path(bundle["private"])))
    need(live.binding() == bundle["binding"], "私有连接配置与预备时不同")
    live.bundle = bundle
    live.plan_id = site.sha(raw)
    return live


def status(live):
    # Contact 远端 before any local mutation, including creating a STOP.
    return {host: live.ask(host, "status") for host in (site.REMOTE, "mac")}


def checked(live):
    bad = False
    for host in site.BOTH:
        try:
            found = live.ask(host, "check")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"{host} 查不到：{error}", file=sys.stderr)
            bad = True
            continue
        for name, state in found.items():
            print(f"{host} {state} {name}")
            bad |= state.startswith("other")
    return int(bad)


def match(found, target):
    return set(found["states"].values()) == {target}


def verify(live, target="after"):
    found = status(live)
    need(all(match(found[host], target) for host in site.BOTH), f"两端没有全部到 {target}")
    if target == "after":
        module = site.payloads(live.bundle["rows"][site.REMOTE], site.REMOTE)[site.MODULE][1]
        reruns_sha = live.bundle.get("reruns_sha", live.bundle["kept"][site.REMOTE].get(site.RERUNS))
        need(module == rendered({**live.values, resident.SCORE_RERUNS_KEY: reruns_sha}, live.bundle["tickets_sha"]),
             "远端 模块与仓库模板加新私有值不同")
    return {host: live.ask(host, "verify", code=str(live.code[host]), target=target) for host in site.BOTH}


def held_fence(live, found):
    versions = {host: site.known(found[host]["states"]) for host in site.BOTH}
    fences = []
    for host, view in found.items():
        need(not view["stopped"] or view["owned"], f"{host} 有别人的 STOP")
        if view["held"]:
            fence = view["held"]["fence"]
            need(fence["plan"] == live.plan_id, f"{host} 的停收是另一份 OUT")
            fences.append(fence)
    if fences:
        need(versions["mac"] == {"before"} or versions[site.REMOTE] == {"after"}, "两端前后像不符合装退次序")
        need(all(one == fences[0] for one in fences), "两端停收记录不同")
        return fences[0], None
    if versions["mac"] == versions[site.REMOTE] and len(versions["mac"]) == 1:
        return None, next(iter(versions["mac"]))
    # Loss of contact just as the two watchdogs received the vote can
    # leave two locally complete versions. Require both closure receipts
    # from this plan before starting another bounded recovery window.
    mac, remote = (found[host]["last"] for host in site.BOTH)
    need(mac and remote and mac["fence"] == remote["fence"] and mac["fence"]["plan"] == live.plan_id
         and all(match(view, view["last"]["target"]) for view in found.values()),
         "两端版本不同且无法证明是这份 OUT 的中断收尾")
    return None, None


def protect_current_signatures(live):
    rows = site.payloads(live.bundle["rows"][site.REMOTE], site.REMOTE)
    names = (site.TICKETS, site.RERUNS)
    kept = live.ask(site.REMOTE, "snapshot", paths=[name for name in names if name not in rows], proof=None)
    decoded = []
    for name in names:
        if name in rows:
            pair = rows[name]
        else:
            raw = site.unpack(kept["files"][name])
            need(site.sha(raw) == live.bundle["kept"][site.REMOTE][name], f"未换文件变化：{name}")
            pair = (raw, raw)
        decoded.append(tuple(map(site.decode, pair)))
    books, (old_reruns, new_reruns) = decoded
    mac = live.ask("mac", "snapshot", paths=[], proof=None)
    protect_signed(*books, new_reruns, mac["signed"]+kept["signed"], before_reruns=old_reruns)


def switch(live, found, fence, window, target, go, *, recovering=False):
    ctx = dict(**window, plan=live.plan_id, fence=fence["id"], nonce=secrets.token_hex(16), target=target, go=go,
               until=fence["deadline"]-(site.RESERVE+1 if recovering else FORWARD_RESERVE))
    live.until = ctx["until"]
    need(live.remaining(1) > 0, "本轮停收时限已经用完")

    def read(host, step):
        return live.ask(host, "readback", ctx=ctx, step=step)

    def paired(host, verb, **words):
        peer = site.BOTH[host == "mac"]
        seen = read(peer, verb)
        return live.ask(host, verb, ctx=ctx, fence=fence, peer=seen, peer_paths=list(found[peer]["states"]), **words)

    # Both protected preimages, both live receipts and the SSH path are checked
    # before creating the first STOP, including when picking up an interrupted run.
    for host in (site.REMOTE, "mac"):
        read(host, "fence")
    for host in site.BOTH:
        previous = found[host]["held"]
        paired(host, "fence", previous=previous["nonce"] if previous else None)

    live.quiet()
    need(live.window() == window, "停收后活动续期批变了")
    if target == "after" and not recovering:
        protect_current_signatures(live)
    order = (site.REMOTE, "mac") if target == "after" else site.BOTH
    for host in order:
        if not match(live.ask(host, "status"), target):
            paired(host, "swap")
    result = verify(live, target)
    for host in (site.REMOTE, "mac"):
        paired(host, "decide")
    for host in (site.REMOTE, "mac"):
        live.ask(host, "release", ctx=ctx, fence=fence)
    return result


def operate_locked(live, target, go):
    found = status(live)
    fence, origin = held_fence(live, found)
    if origin == target:
        return verify(live, target)
    if fence is None and origin is None:
        if target == "after":
            operate_locked(live, "before", go)
            return operate_locked(live, target, go)
        origin = "before"
    live.clocks()
    window = live.window()
    live.quiet()
    if target == "after":
        proof = site.decode(site.payloads(live.bundle["rows"][site.REMOTE], site.REMOTE)[site.PROOF][1])
        need(0 <= time.time()-proof["utc"] < 6*3600, "新自检凭据已过六小时")
        protect_current_signatures(live)
        if live.bundle.get("acl_paths"):
            live.ask(site.REMOTE, "acl", paths=live.bundle["acl_paths"])
    if fence is None:
        now = time.time()
        deadline = min(now+site.LIMIT-4, window["renewal"]-301, window["transport_end"]-4, window["lease_end"]-4)
        need(deadline-now > FORWARD_RESERVE+60, "离续期或租约结束太近，来不及安全换件")
        fence = dict(id=secrets.token_hex(16), deadline=deadline, origin=origin, plan=live.plan_id)
    try:
        return switch(live, found, fence, window, target, go)
    except (Exception, SystemExit) as failure:
        # Re-read under a fresh nonce even for automatic rollback. The STOP
        # lease is never extended to buy time for another attempt.
        try:
            live.until = fence["deadline"]-site.RESERVE-1
            now = status(live)
            current, stable = held_fence(live, now)
            if current is not None:
                settled = all(match(view, target) and (
                    not view["held"] or view["held"]["decision"] == target) for view in now.values())
                restore = target if target == "before" or settled else fence["origin"]
                switch(live, now, current, live.window(), restore, go, recovering=True)
                outcome = f"两端已核齐并放开（{restore}）"
            elif stable is not None:
                outcome = f"两端在 {stable}，停收未立或已放开"
            else:
                outcome = "两端监护分别收尾，用同一个 OUT 查状态并重跑"
        except (Exception, SystemExit) as recovery:
            outcome = f"自动收尾尚未完成：{recovery}。用同一个 OUT 查状态并重跑，停收监护仍按原时限收尾"
        raise ValueError(f"{failure}\n{outcome}") from None
    finally:
        live.until = None


def operate(live, target, go):
    need(GO.fullmatch(go), "放行编号须为 msg_ 加十二位十六进制")
    with live.lock(), hotfix.signals():
        return operate_locked(live, target, go)


def main(argv=None):
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    for command in ("prepare", "check", "apply", "back", "verify"):
        sub = commands.add_parser(command)
        sub.add_argument("--out", type=Path, required=True)
        if command == "prepare":
            sub.add_argument("--package", type=Path, required=True)
            sub.add_argument("--seal", required=True)
            sub.add_argument("--private", type=Path, required=True)
            sub.add_argument("--selftest", type=Path, required=True, help="远端 暂存的自检凭据绝对路径")
        elif command in ("apply", "back"):
            sub.add_argument("--go", required=True)
    args = cli.parse_args(argv)
    try:
        if args.command == "prepare":
            prepare(args)
            return 0
        live = prepared(args.out)
        if args.command == "check":
            return checked(live)
        result = verify(live) if args.command == "verify" else operate(live, "after" if args.command == "apply" else "before", args.go)
        print(site.encode(result).decode().strip())
        return 0
    except (OSError, ValueError, Refuse, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"拒绝：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
