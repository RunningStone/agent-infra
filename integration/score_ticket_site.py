"""Filesystem and entry checks shared with the 远端 half of score_tickets.

The Mac sends this code over its authenticated SSH connection. There is no
on-site command that accepts a saved readback from an operator.
"""
import base64
from contextlib import contextmanager, ExitStack
import fcntl
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import secrets
import stat
import subprocess
import sys
import time

if __package__:
    from integration.hotfix_files import digest, need, put, sync
    from integration.score_ticket_acl import check_sources

    from integration.sites import current
    # Only public protocol identifiers travel with the standalone remote reader.
    SETTINGS = (current.remote, current.generation, current.values["EXTERNAL_SCORER_STEM"],
                current.values["NAMESPACE"], current.values["DEFAULT_TEAM"], current.values["REMOTE_MACHINE"])

REMOTE, GEN, WORKFLOW, NAMESPACE, TEAM, MACHINE = SETTINGS
SCORE = "code/workflows/" + WORKFLOW
TICKETS = SCORE + "/tickets.json"
RERUNS = SCORE + "/reruns.json"
MODULE = SCORE + ".py"
PROOF = "score/selftest.json"
POLICY = ("authority/policy.json", "code/policy.sha256")
BOTH = ("mac", REMOTE)
BATCH = re.compile(r"b(?:[0-9]{6}|[0-9]{10})")
HEX = re.compile(r"[0-9a-f]{64}")
RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,79}")
JOB = re.compile(r"submit@submit#[1-9][0-9]*\.0#[1-9][0-9]*")
KNOWN = re.compile(re.escape(SCORE) + r"/kit/known/[A-Za-z0-9_.-]+\.json")
FILE = re.compile(r"[A-Za-z0-9_.+-]+")
MAX_FILE = 1 << 20
LIMIT = 900
RESERVE = 60


def sha(raw):
    return digest(raw).removeprefix("sha256:")


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def decode(raw):
    def unique(pairs):
        row = dict(pairs)
        need(len(row) == len(pairs), "JSON 有重复字段")
        return row
    return json.loads(raw, object_pairs_hook=unique)


def pack(raw):
    return None if raw is None else base64.b64encode(raw).decode("ascii")


def unpack(raw):
    return None if raw is None else base64.b64decode(raw, validate=True)


def relative(name):
    path = PurePosixPath(name)
    need(path.parts and str(path) == name and not path.is_absolute()
         and all(FILE.fullmatch(p) and p not in (".", "..") for p in path.parts), "非法相对路径")
    return name


def owned():
    return os.getuid(), os.getgid()


def read(path, modes=(0o400,), *, limit=MAX_FILE, links=1, owner=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        need(path.resolve(strict=True) == path and stat.S_ISREG(st.st_mode) and st.st_nlink == links
             and st.st_size <= limit, f"路径、链接数或大小不对：{path}")
        need(not owner or (st.st_uid, st.st_gid) == owned() and stat.S_IMODE(st.st_mode) in modes,
             f"属主、属组或权限不对：{path} ({st.st_uid}:{st.st_gid} {stat.S_IMODE(st.st_mode):04o})")
        raw = stream.read(limit + 1)
        need(len(raw) == st.st_size, f"读到一半文件变了：{path}")
        return raw


def maybe(path):
    need(path.parent.resolve(strict=True) == path.parent, f"目录重定向：{path.parent}")
    return read(path) if os.path.lexists(path) else None


def store(path, raw):
    put(path, raw, "0400", check=lambda tmp: need(read(tmp, limit=len(raw)) == raw, f"写前读回不同：{path}"))


def production_root(root, site):
    return root.parent.parent if site == "mac" else root.parent


def available(root, site):
    production = production_root(root, site)
    stops = (root/"ROTATION-PAUSE", root.parent/"ROTATION-PAUSE", production/"ROTATION-PAUSE",
             production/"transport/STOP",
             (root.parent/"STOP" if site == "mac" else production/REMOTE/"STOP"))
    bad = [path.name for path in stops if os.path.lexists(path)]
    need(not bad, f"{site} 有停收或续期暂停标记：" + "、".join(bad))


def epoch_rows(pointer, site, at):
    need(set(pointer) == {"generation", "site", "active", "epochs"}
         and pointer["generation"] == GEN and pointer["site"] == site
         and type(pointer["epochs"]) is list and 1 <= len(pointer["epochs"]) <= 2, f"{site} epochs 结构错误")
    epochs = {}
    for row in pointer["epochs"]:
        need(set(row) == {"batch", "profile", "issued_at", "expires_at", "transport_not_after", "pair", "pair_sha256"}
             and BATCH.fullmatch(row["batch"]) and row["batch"] not in epochs and HEX.fullmatch(row["pair_sha256"])
             and all(type(row[k]) is str and Path(row[k]).is_absolute() for k in ("profile", "pair")),
             f"{site} epoch 归属错误")
        issued, end, until = (row[k] for k in ("issued_at", "expires_at", "transport_not_after"))
        need(type(issued) is type(end) is type(until) is int and issued <= at
             and 0 < end - issued <= 86400 and issued < until <= end, f"{site} epoch 有效期错误")
        epochs[row["batch"]] = row
    need(pointer["active"] in epochs, f"{site} 活动批不在 epochs")
    return epochs


def loaded_epoch(pointer, loaded, pointer_sha, site, now, historical=False):
    need(set(loaded) == {"generation", "site", "pid", "pointer_sha256", "active", "accepted", "at"}
         and loaded["generation"] == GEN and loaded["site"] == site
         and type(loaded["pid"]) is int and loaded["pid"] > 0
         and HEX.fullmatch(loaded["pointer_sha256"]) and loaded["pointer_sha256"] == pointer_sha
         and loaded["active"] == pointer["active"] and type(loaded["at"]) is int
         and (historical or -2 <= now - loaded["at"] <= 70), f"{site} 中继加载回执结构、摘要或时效错误")
    at = loaded["at"]
    epochs = epoch_rows(pointer, site, at)
    active = epochs[loaded["active"]]
    accepted = sorted(name for name, row in epochs.items() if row["transport_not_after"] > at)
    need(type(loaded["accepted"]) is list and loaded["accepted"] == accepted
         and active["batch"] in accepted and active["transport_not_after"] > now,
         f"{site} accepted 或活动批有效期错误")
    return active


def live_epoch(root, site):
    transport = production_root(root, site) / "transport"
    raw = read(transport/"hot-epochs.json", (0o400, 0o600), limit=32768)
    loaded = decode(read(transport/"hot-epochs.loaded.json", limit=32768))
    active = loaded_epoch(decode(raw), loaded, sha(raw), site, time.time())
    pair = read(Path(active["pair"]), (0o400, 0o600), limit=32768)
    need(sha(pair) == active["pair_sha256"], f"{site} 活动批的 TLS 对原件摘要不符")
    return active


def request_rows(root):
    folder = root / "authority/approvals"
    need(folder.resolve(strict=True) == folder, "签发目录被重定向")
    for path in sorted(folder.glob("*/request.json")):
        raw = read(path, limit=16384)
        row = decode(raw)
        if row["workflow"] != WORKFLOW:
            continue
        approval = path.with_name("approval.json")
        if not os.path.lexists(approval):
            continue
        signed = decode(read(approval, limit=4096))
        need(path.parent.name == signed["run"] == row["run"] and signed["key"] == row["key"]
             and signed["order_sha256"] == sha(raw), "签发记录和评分票不符")
        yield row


def unstarted(run):
    path = run/"unstarted.json"
    if not os.path.lexists(path) or os.path.lexists(run/"payload-started.json"):
        return False
    row = decode(read(path))
    native = row["native"]
    return (type(row["starts"]) is int and row["starts"] == 0
            and native["cirunid"] == run.name and native["globaljobid"] == row["job"]
            and type(native["numjobstarts"]) is int and native["numjobstarts"] == 0
            and native["jobstatus"] == 3 and not native.get("remotehost")
            and type(row["at"]) is int and 0 < row["at"] <= time.time())


def mac_binding(run):
    release, held = (run/name for name in ("release-intent.json", "native-held.json"))
    bindings = []
    if os.path.lexists(release):
        ticket = decode(read(release, (0o400, 0o600)))["ticket"]
        need(ticket["run"] == run.name and ticket["scope"]["run"] == run.name,
             "Mac 放行记录的 run 不符")
        bindings.append((ticket["job"], ticket["scope"]["contract"]))
    if os.path.lexists(held):
        record = decode(read(held, (0o400, 0o600)))
        native, scope = record["native"], record["scope"]
        need(record["run"] == scope["run"] == native["cirunid"] == run.name, "Mac 队列记录的 run 不符")
        need(scope["contract"] == native[NAMESPACE + "contractsha256"], "Mac 队列记录的 contract 不符")
        bindings.append((native["globaljobid"], scope["contract"]))
    need(bindings, "缺 Mac 放行或队列记录")
    job, contract = bindings[0]
    need(type(job) is str and JOB.fullmatch(job), "Mac 记录的 job 格式错误")
    need(type(contract) is str and HEX.fullmatch(contract), "Mac 记录的 contract 格式错误")
    need(all(other_job == job for other_job, _ in bindings), "Mac 记录间的 job 不符")
    need(all(other_contract == contract for _, other_contract in bindings), "Mac 记录间的 contract 不符")
    return {"run": run.name, "job": job, "contract": contract}


def remote_terminal(root, run):
    need(RUN.fullmatch(run), "终态运行号格式错误")
    try:
        return decode(read(root/"runs"/run/"terminal.json", (0o400, 0o600), limit=16384))
    except FileNotFoundError:
        return None


def mac_settled(run, terminal, queued):
    binding = mac_binding(run)
    need(terminal is not None, "没有 远端 终态读回")
    try:
        report = terminal(run.name)
    except FileNotFoundError:
        raise ValueError("远端 没有 terminal.json") from None
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise ValueError(f"远端 终态读不到：{error}") from None
    need(report is not None, "远端 没有 terminal.json")
    need(type(report) is dict and report.get("schema") == NAMESPACE + ".eval-terminal/1"
         and report.get("slot") == "slot1@" + MACHINE and report.get("outcome") in ("ok", "failed"),
         "远端 terminal.json 格式或 outcome 不符")
    for field, value in binding.items():
        need(report.get(field) == value, f"Mac 和 远端 终态的 {field} 不符")
    need(type(queued) is list and all(type(job) is str and job for job in queued), "统一队列读不到")
    need(binding["job"] not in queued, f"job {binding['job']} 仍在统一队列")


def need_idle(root, site, *, terminal=None, queued=None):
    runs = root/"runs"
    need(runs.is_dir() and runs.resolve() == runs, "运行帐读不到")
    marks = ("submit-intent.json", "arm-intent.json", "release-intent.json", "released.json",
             "start-intent.json", "payload-started.json") if site == "mac" else (
        "armed.json", "launch-budget.json", "native-running.json")
    done = "finished.json" if site == "mac" else "terminal.json"
    busy = []
    for run in sorted(runs.iterdir()):
        if run.is_dir() and any(os.path.lexists(run/name) for name in marks):
            end = run/done
            try:
                if os.path.lexists(end):
                    need(decode(read(end, (0o400, 0o600)))["run"] == run.name, f"{done} 的 run 不符")
                elif site == "mac":
                    if not unstarted(run):
                        mac_settled(run, terminal, queued)
                else:
                    raise ValueError("缺 terminal.json")
            except (OSError, ValueError, KeyError, TypeError) as error:
                busy.append(f"{run.name}（{error}）")
    need(not busy, f"{site} 有已放行或起跑未结束的短票：" + "、".join(busy))
    if site == REMOTE:
        uid = os.getuid()
        runtime = f"/run/user/{uid}"
        command = ["/usr/bin/systemctl", "--user", "list-units", "--plain", "--no-legend", "--no-pager",
                   "--state=active,activating,deactivating,reloading",
                   NAMESPACE + "-score-*", NAMESPACE + "-eval-*", "devslot-slot.service", "lf-dev-seat.service"]
        answer = subprocess.run(command, check=True, timeout=8, stdin=subprocess.DEVNULL, capture_output=True,
                                env={**os.environ, "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"})
        need(not answer.stdout.strip(), "远端 有评分、短任务 或开发位单元在运行")
        production = root.parent
        place = runpy.run_path(str(production/f"lf-site/code/{REMOTE}_place.py"))
        need(not place["open_seats"](), "远端 有开着的开发位")
        place["slots"](place["bound"]())
        jobs = production / "jobs/code"
        sys.path.insert(0, str(jobs))
        try:
            runpy.run_path(str(jobs/"setup.py"))["idle"]()
        finally:
            sys.path.remove(str(jobs))


def payloads(rows, site):
    result = {}
    for name, before, after in rows:
        need(name not in result and (name in POLICY or site == REMOTE and
             (name in (MODULE, TICKETS, RERUNS, PROOF) or KNOWN.fullmatch(name))), "文件表有未允许或重复的路径")
        result[name] = unpack(before), unpack(after)
        need(result[name][0] != result[name][1], f"没有前后差别：{name}")
    required = set(POLICY) | ({MODULE, PROOF} if site == REMOTE else set())
    need(required <= set(result), "文件表缺项")
    need(site == "mac" or result.keys() & {TICKETS, RERUNS}, "票册和重跑清单都没有换件")
    return result


def states(root, rows, kept):
    result = {}
    for name, (before, after) in rows.items():
        try:
            found = maybe(root/name)
            result[name] = "before" if found == before else "after" if found == after else "other: 字节不符"
        except (OSError, ValueError) as error:
            result[name] = f"other: {error}"
    for name, pin in kept.items():
        try:
            need(sha(read(root/relative(name))) == pin, f"未换文件摘要不符：{name}")
        except (OSError, ValueError) as error:
            result[name] = f"other: {error}"
    return result


def known(found):
    bad = [f"{name} {state}" for name, state in found.items() if state not in ("before", "after")]
    need(not bad, "两端文件须是前像或后像：\n" + "\n".join(bad))
    return set(found.values())


def change(root, rows, kept, target, guard):
    known(states(root, rows, kept))
    index = ("before", "after").index(target)
    for name in (rows if index else reversed(rows)):
        pair, path = rows[name], root/name
        guard()
        found = maybe(path)
        if found == pair[index]:
            continue
        need(found == pair[1-index], f"换到这里时文件变了：{name}")
        if pair[index] is None:
            path.unlink()
            sync(path.parent)
        else:
            store(path, pair[index])
        need(maybe(path) == pair[index], f"读回有差：{name}")
    need(known(states(root, rows, kept)) == {target}, f"{root.name} 没有全部换齐")


@contextmanager
def locks(paths, until):
    with ExitStack() as stack:
        for path in map(Path, paths):
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            need(path.resolve(strict=True) == path and stat.S_ISREG(st.st_mode)
                 and st.st_uid == os.getuid() and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600,
                 f"锁文件不受保护：{path}")
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    need(time.time() < until, f"等锁超时：{path}")
                    time.sleep(.1)
            need(os.path.samestat(st, path.lstat()) and time.time() < until, f"锁已变化或超时：{path}")
        yield


def approval_proof(raw, pins, module, *, fresh=False):
    row = decode(raw)
    need(raw == encode(row) and set(row) == {"passed", "module_sha256", "pinned", "utc"}
         and row["passed"] is True and row["pinned"] == pins and row["module_sha256"] == sha(module)
         and type(row["utc"]) is int and 0 < row["utc"] <= time.time(), "自检凭据与模块和票册不符")
    if fresh:
        need(time.time() - row["utc"] < 6 * 3600, "新自检凭据已过六小时")


def verify_entry(root, code, site):
    sys.path.insert(0, str(code))
    try:
        import authority
        need(Path(authority.__file__).resolve() == code/"authority.py", "没有用入口自己的 authority")
        policy = authority.policy(root/"authority")
        if site == "mac":
            return {}
        scope = runpy.run_path(str(root/MODULE))
        book = scope["registry"]()
        need(scope["proven"]() is True, "入口不认自检凭据")
        keys = book["open"]
        need(type(keys) is list and len(set(keys)) == len(keys), "可收票名单无效")
        env = policy["workflows"][WORKFLOW]
        for key in keys:
            row = book["tickets"][key]
            section, trial = row["section"], row["trial"]
            order = dict(schema=NAMESPACE + ".eval-order/1", team=TEAM, requester="read-only-check", key=key,
                         run=f"{section}-{trial}-20270101T000000Z", workflow=WORKFLOW, environment=env["environment"],
                         limits=row["limits"], input_sha256=sha(scope["manifest"](row)), output_dir=f"{WORKFLOW}/{section}-{trial}",
                         retention={"policy": "protect"}, parameters={"section": section, "trial": trial})
            authority.load_workflow(root/"code", order, env, os.getuid())
        return {"open_tickets_accepted": len(keys), "selftest_counts": True}
    finally:
        sys.path.remove(str(code))


def readback(ctx, site, step, found, batch):
    return dict(context=ctx, site=site, step=step, states=found, batch=batch, at=time.time(), id=secrets.token_hex(16))


def require_peer(receipt, ctx, site, step, paths, want=None):
    peer = BOTH[site == "mac"]
    need(receipt["context"] == ctx and receipt["site"] == peer and receipt["step"] == step
         and receipt["batch"] == ctx["batch"] and -2 <= time.time()-receipt["at"] < 30
         and re.fullmatch(r"[a-f0-9]{32}", receipt["id"]), "对端读回不属于本次操作或已过期")
    need(set(receipt["states"]) == set(paths), "对端文件没有全部读回")
    found = known(receipt["states"])
    need(want is None or found == {want}, f"顺序不对：{peer} 须先全部为 {want}")
    return receipt["id"]


class Site:
    def __init__(self, site, root, lock_paths):
        self.name, self.root, self.lock_paths = site, Path(root), lock_paths
        self.stop, self.work = self.root/"STOP", self.root/".score-ticket-change"
        self.paper, self.seed, self.armed = self.work/"held.json", self.work/"stop", self.work/"watching"
        self.last = self.work/"settled.json"
        need(self.root.resolve(strict=True) == self.root, "评分入口路径被重定向")
        if os.path.lexists(self.work):
            info = self.work.lstat()
            need(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) == owned()
                 and stat.S_IMODE(info.st_mode) == 0o700, "停收记录目录不受保护")

    def held(self):
        return decode(read(self.paper, limit=8*MAX_FILE)) if os.path.lexists(self.paper) else None

    def save(self, record):
        store(self.paper, encode(record))

    def owns_stop(self, record):
        if record is None or not os.path.lexists(self.stop):
            return False
        info = self.stop.lstat()
        stamp = [info.st_dev, info.st_ino]
        if stamp != record["inode"]:
            return False
        linked = os.path.lexists(self.seed) and os.path.samestat(info, self.seed.lstat())
        return read(self.stop, links=1+linked) == encode(record["fence"])

    def open(self, record, target):
        store(self.last, encode(dict(fence=record["fence"], target=target)))
        if os.path.lexists(self.stop):
            need(self.owns_stop(record), f"{self.name} 的 STOP 不是本次建立的")
            self.stop.unlink()
            sync(self.root)
        for path in (self.seed, self.armed, self.paper):
            path.unlink(missing_ok=True)
        sync(self.work)

    def status(self, rows, kept):
        record = self.held()
        owned_stop = self.owns_stop(record)
        return dict(states=states(self.root, rows, kept), stopped=os.path.lexists(self.stop),
                    owned=owned_stop, last=decode(read(self.last)) if os.path.lexists(self.last) else None,
                    held=None if record is None else
                    dict(fence=record["fence"], nonce=record["ctx"]["nonce"], decision=record["decision"]))

    def guard(self, ctx):
        now = time.time()
        need(ctx["activated"]+300 < now < ctx["renewal"]-300 and now < ctx["until"],
             f"{self.name} 离续期太近或本次操作已到时")
        available(self.root, self.name)
        active = live_epoch(self.root, self.name)
        need(active["batch"] == ctx["batch"] and active["pair_sha256"] == ctx["pair"]
             and active["transport_not_after"] == ctx["transport_end"] > ctx["until"],
             f"{self.name} 的续期批或有效期与本次操作不符")

    def start_watch(self, source, fence):
        self.armed.unlink(missing_ok=True)
        command = source + "\nwatch(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]), sys.argv[4])\n"
        argv = ["/usr/bin/python3", "-IBS", "-c", command, self.name, str(self.root), json.dumps(self.lock_paths), fence["id"]]
        if self.name == REMOTE:
            runtime = f"/run/user/{os.getuid()}"
            subprocess.run(["/usr/bin/systemd-run", "--user", "--quiet", "--collect",
                            "--unit", NAMESPACE + "-ticket-maintenance-"+fence["id"], "--property=UMask=0077", *argv],
                           check=True, timeout=8, stdin=subprocess.DEVNULL, capture_output=True,
                           env={**os.environ, "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"})
        else:
            subprocess.Popen(argv, start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ready = time.monotonic()+3
        while not os.path.lexists(self.armed):
            need(time.monotonic() < ready, f"{self.name} 没启动停收监护")
            time.sleep(.05)
        need(read(self.armed) == fence["id"].encode(), "另一轮停收监护")

    def fence(self, request, source, rows, record):
        ctx, fence = request["ctx"], request["fence"]
        self.guard(ctx)
        need(ctx["plan"] == fence["plan"] and ctx["fence"] == fence["id"], "读回和本轮停收不同")
        known(states(self.root, rows, request["kept"]))
        ident = require_peer(request["peer"], ctx, self.name, "fence", request["peer_paths"])
        released = record is not None and record["decision"] is not None and not os.path.lexists(self.stop)
        if record is None:
            need(request["previous"] is None and not os.path.lexists(self.stop), f"{self.name} 已有另一份停收记录")
            need(time.time()+RESERVE < fence["deadline"] <= time.time()+LIMIT
                 and ctx["until"] < fence["deadline"]-RESERVE, "停收时间无效")
            self.work.mkdir(mode=0o700, exist_ok=True)
            store(self.seed, encode(fence))
            inode = self.seed.stat()
            record = dict(fence=fence, inode=[inode.st_dev, inode.st_ino], ctx=ctx,
                          used=[ident], decision=None, rows=request["rows"], kept=request["kept"])
            self.save(record)
        else:
            need(record["fence"] == fence and record["ctx"]["nonce"] == request["previous"]
                 and (record["rows"], record["kept"]) == (request["rows"], request["kept"]),
                 f"{self.name} 停收记录或操作号已变")
            need(ident not in record["used"] and ctx["nonce"] != record["ctx"]["nonce"], "已经用过的停收读回")
            decision = record["decision"] if record["decision"] == ctx["target"] else None
            record.update(ctx=ctx, used=[ident], decision=decision)
            self.save(record)
        if not os.path.lexists(self.stop):
            if released and not os.path.lexists(self.seed):
                # The previous release had already unlinked STOP. Renew just
                # the marker, under the original lease, to finish both ends.
                store(self.seed, encode(fence))
                inode = self.seed.stat()
                record["inode"] = [inode.st_dev, inode.st_ino]
                self.save(record)
            need(os.path.lexists(self.seed) and read(self.seed) == encode(fence), f"{self.name} 停收标记已撤")
            if not os.path.lexists(self.armed):
                self.start_watch(source, fence)
            need(read(self.armed) == fence["id"].encode(), "另一轮停收监护")
            try:
                os.link(self.seed, self.stop, follow_symlinks=False)
            finally:
                sync(self.root)
        need(self.owns_stop(record), f"{self.name} 已有他人建立的 STOP")
        if os.path.lexists(self.seed):
            need(os.path.samestat(self.seed.lstat(), self.stop.lstat()), "停收标记被替换")
            self.seed.unlink()
            sync(self.work)
        return True

    def mutate(self, verb, request, rows, record):
        ctx, target, kept = request["ctx"], request["ctx"]["target"], request["kept"]

        def guard():
            self.guard(ctx)
            need(self.owns_stop(record), f"{self.name} 的 STOP 已变")
            need(time.time() < record["fence"]["deadline"]-RESERVE, f"{self.name} 停收已到回收时限")

        need(record is not None and record["ctx"] == ctx and record["fence"] == request["fence"]
             and (record["rows"], record["kept"]) == (request["rows"], kept), "操作号或停收记录不符")
        guard()
        if verb == "release":
            need(record["decision"] == target and known(states(self.root, rows, kept)) == {target},
                 "未确认完成，不能放开")
            self.open(record, target)
            return True
        first = REMOTE if target == "after" else "mac"
        peer_goal = ("before" if target == "after" else None) if self.name == first else target
        ident = require_peer(request["peer"], ctx, self.name, verb, request["peer_paths"],
                             target if verb == "decide" else peer_goal)
        need(ident not in record["used"], "本次对端读回已经用过")
        record["used"].append(ident)
        self.save(record)
        if verb == "decide":
            need(known(states(self.root, rows, kept)) == {target}, "本端未换齐，不能验收")
            record["decision"] = target
            self.save(record)
        else:
            need(verb == "swap", "未知的换件步骤")
            need(record["decision"] in (None, target), "已有另一个完成决定")
            if target == "after" and self.name == REMOTE:
                proof = decode(rows[PROOF][1])
                need(0 <= time.time()-proof["utc"] < 6*3600, "新自检凭据已过六小时")
            change(self.root, rows, kept, target, guard)
        return True


def watch(name, root, lock_paths, fence_id):
    """Expires a STOP even if the SSH client or Mac command dies."""
    site = Site(name, root, lock_paths)
    record = site.held()
    if not record or record["fence"]["id"] != fence_id:
        return
    deadline = record["fence"]["deadline"]
    expires = time.monotonic() + max(0, deadline-time.time())
    store(site.armed, fence_id.encode())
    while min(deadline-time.time(), expires-time.monotonic()) > RESERVE:
        time.sleep(max(0, min(5, deadline-time.time()-RESERVE, expires-time.monotonic()-RESERVE)))
        record = site.held()
        if not record or record["fence"]["id"] != fence_id:
            return
    try:
        end = min(deadline, time.time()+max(0, expires-time.monotonic()))
        with locks(lock_paths, end-3):
            record = site.held()
            if not record or record["fence"]["id"] != fence_id:
                return
            target = record["decision"] or record["fence"]["origin"]
            if os.path.lexists(site.stop):
                def guard():
                    need(site.owns_stop(record) and time.time() < end-3, "STOP 已变或停收超时")
                guard()
                change(site.root, payloads(record["rows"], name), record["kept"], target, guard)
            site.open(record, target)
    except (OSError, ValueError, KeyError) as error:
        store(site.work/"watch-error", encode({"error": str(error), "at": int(time.time())}))


def dispatch(request, source, *, locked=False):
    """The private RPC serves the controlling command and its bounded local recovery."""
    site = Site(request["site"], request["root"], request["locks"])
    verb = request["verb"]
    if verb == "snapshot":
        observed = {name: pack(maybe(site.root/relative(name))) for name in request["paths"]}
        proof = read(Path(request["proof"])) if request["proof"] else None
        return dict(files=observed, proof=pack(proof), signed=list(request_rows(site.root)))
    if verb == "acl":
        need(site.name == REMOTE, "评分输入 ACL 须在 远端 核")
        return check_sources(request["paths"])
    if verb == "terminal":
        need(site.name == REMOTE, "短票终态须在 远端 读取")
        return remote_terminal(site.root, request["run"])
    rows, kept = payloads(request["rows"], site.name), request["kept"]
    if verb == "check":
        return states(site.root, rows, kept)
    if verb == "status":
        return site.status(rows, kept)
    if verb == "verify":
        target = request["target"]
        need(known(states(site.root, rows, kept)) == {target}, f"{site.name} 验收前文件发生变化")
        code = Path(request["code"])
        if site.name == "mac":
            sys.path.insert(0, str(site.root/"code"))
            try:
                import lane
                need(lane.RELEASE == code, "Mac 入口加载的是另一份 release")
            finally:
                sys.path.remove(str(site.root/"code"))
        result = verify_entry(site.root, code, site.name)
        need(known(states(site.root, rows, kept)) == {target}, f"{site.name} 验收时文件发生变化")
        return result
    if verb == "idle":
        available(site.root, site.name)
        need_idle(site.root, site.name)
        return True
    ctx = request["ctx"]
    if verb == "readback":
        site.guard(ctx)
        found = site.status(rows, kept)
        need(not found["stopped"] or found["owned"], f"{site.name} 有他人的 STOP")
        if request["step"] != "fence":
            need(found["owned"] and found["held"]["nonce"] == ctx["nonce"], f"{site.name} 未为这次操作停收")
        known(found["states"])
        return readback(ctx, site.name, request["step"], found["states"], ctx["batch"])
    need(verb in ("fence", "swap", "decide", "release"), "未知操作")
    with ExitStack() as stack:
        if not locked:
            stack.enter_context(locks(site.lock_paths, min(time.time()+10, ctx["until"])))
        record = site.held()
        if verb == "fence":
            return site.fence(request, source, rows, record)
        return site.mutate(verb, request, rows, record)
