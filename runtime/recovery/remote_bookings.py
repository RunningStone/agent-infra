#!/usr/bin/python3 -IBS
"""由人给 NODEB 出一张共用预约表（site.json）。线上退回到不会自己续表的版本以后用，在 Mac 的仓库目录里跑：

    /usr/bin/python3 -IBS runtime/recovery/remote_bookings.py                 只算只看：每一项从哪来，现在能不能写。什么都不写
    /usr/bin/python3 -IBS runtime/recovery/remote_bookings.py --go msg_x      拿着 site.lock 重算一遍，旧的那张留底，整个换掉，再读回来核

算法是仓库里的 bookings.py、original_entrance.py 和 given_back.py，每次从这里送过去。NODEB 上装的是哪一版都行，也不在那边留程序。
一张有效 10 分钟，到点就断。它不会自己续，还要用就由人在到点以前再跑一次。

退出码：0 能写、写好了，或现在这张刚写过还不用换；10 按规矩不写，原因逐条列出；20 没跑成。带 --go 又退出 20 的，写没写成看末行。"""
import json
import os
import re
import runpy
import subprocess
import sys
import time
import types
from contextlib import ExitStack
from pathlib import Path

def _cfg(value, default):
    return default if value.startswith("@@") and value.endswith("@@") else value


GEN = _cfg("@@RESIDENT_DOTDIR@@", ".agent-infra-resident") + "/" + _cfg("@@GENERATION@@", "resident-example-v1")
MODULES = ("given_back", "original_entrance", "bookings")       # each needs only those before it and what every version has installed
OK, REFUSED, FAILED = 0, 10, 20
SCORER_STEM = _cfg("@@EXTERNAL_SCORER_STEM@@", "peer-scorer")
PEER_LABEL = _cfg("@@EXTERNAL_PEER_LABEL@@", "外部同伴重任务")
BOOKINGS_SCHEMA = _cfg("@@NAMESPACE@@", "agentinfra") + ".eval-bookings/1"
ASKS = {"declared-command"} | ({SCORER_STEM} if SCORER_STEM and SCORER_STEM != "none" else set())


# ---------------------------------------------------------------- on NODEB

def clock(at):
    return time.strftime("%H:%M:%S", time.gmtime(at))


def load(home):
    """The programs that were sent, on top of the installed ones that they share with the lanes."""
    sys.path[:0] = [str(home / GEN / name / "code") for name in ("eval-long", "nodeb-eval")]
    for name in MODULES:
        module = sys.modules[name] = types.ModuleType(name)
        module.__file__ = "/sent/" + name + ".py"
        exec(compile(SENT[name + ".py"].replace("@@NODEB_HOME@@", str(home)), name + ".py", "exec"), module.__dict__)
    b, real = sys.modules["bookings"], sys.modules["bookings"].read
    b.read = lambda path, *more: SENT["bookings.json"].encode() if path == b.TERMS else real(path, *more)
    return b


def unasked(b, now):
    """Before v2.1.0 only the workflows in ASKS look for the letter that a ticket of 16 GiB needs. Signed ones of the others, which can still begin."""
    given_back = sys.modules["given_back"]
    for base in (b.site_pool.SHORT_ROOT, b.BASE):
        lane = given_back.LANES[base.name]
        for folder in sorted((base / "authority/approvals").iterdir()):
            if given_back.OLD.fullmatch(folder.name) or given_back.opened(base / "runs" / folder.name):
                continue
            try:
                order, until = (given_back.paper(folder / name, "签发文件")[1] for name in ("request.json", lane.grant))
                if until[lane.last] > now and order["limits"]["memory_mib"] >= given_back.HEAVY and not (lane.word == "短" and order["workflow"] in ASKS):
                    yield f"{folder.name}（{lane.word}票，{order['limits']['memory_mib']} MiB，最晚 {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(until[lane.last]))} UTC 起跑）"
            except (ValueError, KeyError, TypeError) as why:
                yield f"{folder.name}（签发文件读不明白：{why}）"


def look(b, now):
    """What bookings.refresh() does before it writes, with every reason against it and not only the first, and where each number comes from."""
    why, lines, claims = [], [], []

    class Kept(b.OriginalEntrance):
        def claims(self, at):
            claims.extend(super().claims(at))
            return claims

    def ask(question, *words):
        try:
            return question(*words)
        except ValueError as no:
            why.append(str(no) or "ValueError")

    b.directory(b.WRITTEN.parent, b.UID)            # where the copy and the digest go: missing is a failure, better now than with --go
    settings, raw, old, fresh = ask(b.terms), None, None, False
    if os.path.lexists(b.HOLD):
        why.append("值守人停了刷新（bookings.hold 在）。先问清为什么停，再拿走")
    try:
        raw = b.table()
        if raw is not None:
            row = b.decode(raw)
            b.exact(row, b.FIELDS, "字段不对")
            old = row
        else:
            lines.append("现场这张：没有")
    except ValueError as no:
        lines.append("现场这张：读不明白")
        why.append(f"现场的预约表格式不对，不覆盖：{no}")
    left = [f".{run}.old" for base in (b.site_pool.SHORT_ROOT, b.BASE) for run in sys.modules["given_back"].cut_short(base)]
    if left:
        why.append("换签没做完，原票还没改回去：" + "、".join(left) + "。新版的后台每 3 分钟收拾一次。装的是旧版，或过几分钟还在，要由人看")
    if old is not None:
        mine, until = b.digest(raw) == b.written(), min(old["until"], old["observed_at"] + 900) if b.stands(old, now) else None
        lines.append("现场这张：" + ("程序写的" if mine else "手写的，或别的程序写的") + (f"，有效到 {clock(until)} UTC" if until else "，已经过期") + f"，协调编号 {old['peer_clearance']}")
        if until and not mine:
            why.append(f"手写的表优先：现场这张到 {clock(until)} UTC 才过期，不覆盖")
        fresh = bool(until) and mine and now < old["observed_at"] + b.EVERY
        if settings and not left and old["peer_clearance"] != settings["peer_clearance"]:
            waiting = b.held_up_by(old["peer_clearance"], now)
            if waiting:
                why.append(f"有已签、还没起跑的票用的是协调编号 {old['peer_clearance']}，等它起跑或归还再换：{'、'.join(waiting)}")
    checked = getattr(b.site_pool, "HEAVY", None) == 16384 and callable(getattr(b.site_pool, "cfd_gap", None)) and b.find_spec("external_cfd")
    if not checked:
        lines.append(f"远端节点上装的这一版，只有统一入口的短票和 {SCORER_STEM} 自己会查 16 GiB 的来信。别的 16 GiB 票，签以前要由人核")
        heavy = list(unasked(b, now))
        if heavy:
            why.append(f"有 16 GiB 及以上的票已签、还能起跑，这一版不会替它查{PEER_LABEL}的来信。等它起跑，或过了最晚起跑时刻：" + "、".join(heavy))
    ask(b.ours, now)
    b.OriginalEntrance = Kept
    counted = ask(b.collect if hasattr(b, "collect") else b.promised, now)
    if not settings or not counted:
        return types.SimpleNamespace(why=why, lines=lines, raw=raw, old=old, fresh=fresh, new=None, closing={})
    total, _, remarks, *rest = counted
    closing = rest[0] if rest else {}
    lines.append("原入口的登记里在跑的、已承诺的，" + (f"{len(claims)} 份：" if claims else "一份也没有"))
    for one in claims:
        used = "等销账，全扣" if one.get("closing") else ("实占读不到，全扣" if one["used"] is None else f"实占 {one['used'] // b.MIB} MiB，还要扣 {max(one['memory'] - one['used'], 0) // b.MIB} MiB")
        disk = f"磁盘没写，按 {b.DISK // b.MIB} MiB" if one["disk_mib"] is None else f"磁盘登记 {one['disk_mib']} MiB"
        cores = sorted(n for n in one["threads"] if n < b.CORES)
        lines.append(f"  {one['name']}：内存登记 {one['memory'] // b.MIB} MiB，{used}；{disk}；核 {','.join(map(str, cores)) or '没有'}")
    lines += ["  备注 " + remark for remark in remarks]
    idle = {n % b.CORES for n in b.facts(Path("/data"))["idle_cores"] if n % b.CORES in b.ALLOCATABLE}
    named, one_disk = {n % b.CORES for n in total["threads"]}, b.device("/") == b.device("/data")
    new = dict(schema=BOOKINGS_SCHEMA, observed_at=now, until=now + b.VALID, unrealized_memory=total["memory"], unrealized_root=total["disk"],
               unrealized_data=0 if one_disk else total["disk"], unrealized_cores=len(idle & named), io_ceiling_pct=settings["io_ceiling_pct"], peer_clearance=settings["peer_clearance"])
    source = dict(schema="格式名，旧程序认这个", observed_at=f"NODEB 现在的时刻，{clock(now)} UTC", until=f"再加 {b.VALID // 60} 分钟，{clock(now + b.VALID)} UTC",
                  unrealized_memory=f"上面「还要扣」的内存相加，{total['memory'] // b.MIB} MiB", unrealized_root=f"上面的磁盘相加，{total['disk'] // b.MIB} MiB",
                  unrealized_data="/ 和 /data 是同一块盘，上一项已经扣了" if one_disk else "登记没说用哪块盘，/data 也照样扣",
                  unrealized_cores=f"登记的核里眼下闲着的：{','.join(map(str, sorted(idle & named))) or '没有'}。现在量到闲着的核：{','.join(map(str, sorted(idle))) or '没有'}",
                  io_ceiling_pct="仓库里的 bookings.json", peer_clearance="仓库里的 bookings.json，长期协调编号，不从旧表抄")
    lines += ["算出来的表：", *(f"  {name} = {new[name]}  ← {source[name]}" for name in b.FIELDS), "我们自己的票不写进表：核对余量的程序自己会加上，再写就算了两遍"]
    return types.SimpleNamespace(why=why, lines=lines, raw=raw, old=old, fresh=fresh, new=new, closing=closing)


def put(b, seen, go):
    """In one hold of site.lock with look(). The copy first, then the whole table, then its digest, by which the next run and v2.1.0 know it for a program's."""
    from protected_io import directory, write
    now, books = seen.new["observed_at"], directory(b.WRITTEN.parent, b.UID)
    if seen.raw is not None:
        (books / "bookings-before").mkdir(mode=0o700, exist_ok=True)
        copy = directory(books / "bookings-before", b.UID) / f"site.json.{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now))}.{go}"
        write(copy, seen.raw)
        print(f"换下来的那张留在 {copy}")
    if b.table() != seen.raw:
        print("不写：算的时候现场的表被别人换了，以那张为准")
        return REFUSED
    b.save(b.TABLE, seen.new, replace=True)
    if b.table() != b.encode(seen.new):
        print("刚写下去就被别人换掉了，以那张为准，没有再写")
        return REFUSED
    b.save(b.WRITTEN, dict(sha256=b.digest(b.encode(seen.new)), at=now, go=go), replace=True)
    b.need(b.booked(False) == seen.new, "写下去的表，NODEB 上装的程序读回来不能用")
    if hasattr(b, "save_closing"):
        b.save_closing(seen.closing)
    again = f"最早 {clock(now + b.EVERY)}，最晚 {clock(now + b.VALID)} UTC 以前"
    print(f"写好了，NODEB 上装的程序读过，能用。有效到 {clock(now + b.VALID)} UTC，到点就断。还要用，{again}再跑一次")
    return OK


def far(go):
    b = load(Path.home())
    with ExitStack() as held:
        if go:
            try:
                held.enter_context(b.site_pool.transaction())
            except ValueError as no:
                print(f"拿不到 site.lock，什么都没做，过一会儿再跑：{no}")
                return FAILED
        now = int(time.time())
        seen = look(b, now)
        print(f"NODEB 共用预约表，{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(now))} UTC，" + ("拿着 site.lock 算的" if go else "只算只看，什么都不写"))
        print("\n".join(seen.lines))
        if seen.why:
            print("\n".join(["按规矩不写，原因：", *("  " + one for one in seen.why)]))
            return REFUSED
        if seen.fresh:
            print(f"现在这张是程序 {now - seen.old['observed_at']} 秒前写的，有效到 {clock(seen.old['until'])} UTC。{b.EVERY} 秒以内不重写，没有改动")
            return OK
        if go:
            return put(b, seen, go)
        print("现在可以写。加 --go 放行号才写，那时会重算")
        return OK


# ---------------------------------------------------------------- on the Mac

ADMIN = Path.home() / GEN / "supervisor-retry-02"


def program(resident):
    """This file again, with the programs of this repository in front of it."""
    code = resident / "remote/eval-long/code"
    if not code.is_dir():
        code = resident / "nodeb/eval-long/code"
    sent = {name + ".py": (code / (name + ".py")).read_text("utf-8") for name in MODULES}
    bookings_candidates = []
    if os.environ.get("AGENT_INFRA_SITE_DIR"):
        site_dir = Path(os.environ["AGENT_INFRA_SITE_DIR"])
        bookings_candidates += [
            site_dir / "resident/nodeb/eval-long/code/bookings.json",
            site_dir / "resident/remote/eval-long/code/bookings.json",
        ]
    repo_root = resident.parents[1]
    bookings_candidates += [
        code / "bookings.json",
        resident / "nodeb/eval-long/code/bookings.json",
        repo_root / "config/dual-host-example/resident/nodeb/eval-long/code/bookings.json",
        repo_root / "config/mac-nodeb/resident/nodeb/eval-long/code/bookings.json",
    ]
    bookings_file = next((p for p in bookings_candidates if p.is_file()), code / "bookings.json")
    sent["bookings.json"] = bookings_file.read_text("utf-8")
    return ("SENT = " + ascii(sent) + "\n").encode() + Path(__file__).read_bytes()


def near(go):
    if os.path.lexists(ADMIN / "ROTATION-PAUSE"):   # the background does not ask NODEB either
        print("续期或恢复的暂停还在（ROTATION-PAUSE），不连 NODEB，什么都没做。撤掉以后再跑")
        return REFUSED
    sys.path.insert(0, str(ADMIN / "eval-declared/code"))   # the installed lane, whichever version it is, knows how to log in
    import lane
    ssh = [word for word in lane.sealed.SSH if not word.startswith("-oControlPath=")]
    resident = Path(__file__).resolve().parents[1] / "resident"
    login = runpy.run_path(str(resident / "shared/nodeb_login.py"))
    try:
        login["dial"](ssh, 10)
    except login["LoginWait"]:
        print("NODEB 登录在等主人批准，什么都没做。批准以后再跑", file=sys.stderr)
        return FAILED
    except TimeoutError:
        print("NODEB 连不上，什么都没做", file=sys.stderr)
        return FAILED
    try:
        code = subprocess.run([*ssh, "/usr/bin/python3", "-IBS", "-", *(["--go", go] if go else [])], input=program(resident), timeout=90).returncode
    except subprocess.TimeoutExpired:
        code = None
    if code in (OK, REFUSED, FAILED):
        return code
    print("和 NODEB 的连接断了，或那一半没有起来。" + ("写没写成不知道，不带 --go 再跑一次，看现场这张是什么时候的" if go else "没有写任何东西"), file=sys.stderr)
    return FAILED


def main(words):
    if words and not (len(words) == 2 and words[0] == "--go" and re.fullmatch(r"msg_[0-9a-f]{12}", words[1])):
        print(__doc__ or "只认 --go msg_ 加 12 位", file=sys.stderr)
        return FAILED
    return (far if "SENT" in globals() else near)(words[1] if words else None)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as problem:
        sys.stdout.flush()                          # what went wrong comes last
        print("程序出错：" + type(problem).__name__ + ": " + str(problem)[:300], file=sys.stderr)
        if "SENT" in globals() and len(sys.argv) > 1:
            print("写没写成要核：不带 --go 再跑一次，看现场这张是什么时候的", file=sys.stderr)
        sys.exit(FAILED)
