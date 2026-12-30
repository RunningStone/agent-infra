#!/usr/bin/python3 -IBS
"""bind_release.py look                      只读：实测两端，报出现在的容器、站点、进程号和程序摘要，和登记的比
bind_release.py keep   --go msg_<放行号>     装之前：把四份登记原样存一份
bind_release.py apply  --go msg_<放行号>     换好程序、两端 broker 和 TLS 都起来以后：按实测重新登记，让续期程序认这一版
bind_release.py again  --go msg_<放行号>     退回时用：文件和服务都退回以后，按当时实测再登记一遍，不恢复旧进程号
bind_release.py cold-again --go msg_<安装的放行号> --pause-sha256 sha256:<暂停的摘要>
                                             只给一种情况：文件已退回，但离续期太近没有登记，要接冷启动。登记，起监督器，核对两站，不起续期程序，暂停不动
bind_release.py verify                       只读：登记和实测逐项相同才退出 0
bind_release.py running                      只读：续期程序和监督器起来以后，一分钟内都写出新的状态、认同一批凭据、没有失败，才退出 0

续期程序的目录从启动项读。整版装到新目录时，那里还没有 authority.json 和 relay_pin.py：以最近一次 keep 存下的原件为底，旧目录和原件不动。
写的只有四份登记：hot-runtime.json、relay_pin.py、authority.json、plan.json 里两站的地址和启动时刻。期限、队列、作业、身份文件都不碰。
apply、again 和 cold-again 要求续期程序和监督器都已撤下、队列是空的、两站空闲。两站刚重启时最多等 5 分钟。
cold-again 还要求安装程序立的暂停和它写的退回凭证都在、内容相同，没有任何停止标记，并且离监督器的期限至少 3 分钟。那个期限比凭据早 10 分钟，
过了再起监督器，它会自己立停止标记，冷启动就接不上了。
退出码：0 做完了。1 什么都没写。3 写到一半，再跑一次同一条命令会从头重做。4 表示 again 尚未写入就已靠近续期，交还总控走冷启动。"""
import json
import os
import re
import runpy
import stat
import subprocess
import sys
import time
from datetime import datetime
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
broker = runpy.run_path(str(HERE/"restart_broker.py"), run_name="restart_broker")
SITES = ("mac", "nodeb")
WAIT = 300
LEFT = 180          # what is left of the supervisor's lease when it is started: later than its end it would set a STOP of its own
SUPERVISOR, RENEWAL = "production-supervisor-retry-02", "production-identity-window"
WRITING = False


def need(good, words):
    if not good:
        raise ValueError(words)


def sha(data):
    return sha256(data).hexdigest()


def encode(row):
    return (json.dumps(row, indent=1, sort_keys=True)+"\n").encode()


def put(path, data):
    """Whole or not at all, and only readable by us, as the live programs require it."""
    spare = path.with_name("."+path.name+".next")
    spare.unlink(missing_ok=True)
    with os.fdopen(os.open(spare, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(spare, path)
    folder = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


class Live:
    """The live programs, from their own files, and the four records."""

    def __init__(self):
        self.release = broker["release"]()
        self.w = runpy.run_path(str(self.release/"continuity/window-rotation.py"), run_name="bind_release_program")
        self.hot, self.contract = sys.modules["resident_hot"], sys.modules["contract"]
        self.admin, self.batches = Path(self.hot.ADMIN), Path(self.contract.ROOT)
        self.paths = {"hot-runtime.json": Path(self.hot.TOPOLOGY), "plan.json": self.admin/"plan.json",
                      "authority.json": self.release/"continuity/authority.json", "relay_pin.py": self.release/"relay_pin.py"}
        self.bound = self.paths["authority.json"].exists()
        self.law, self.plan, self.order = (json.loads(self.read(name)) for name in ("hot-runtime.json", "plan.json", "authority.json"))
        self.relay = self.admin.parent/"transport"

    def read(self, name):
        """A record, or what `keep` has saved of it if the new version went into a folder of its own and is not bound yet."""
        if self.paths[name].exists():
            return self.paths[name].read_bytes()
        kept = sorted((self.admin/"identity-bind").glob("msg_*-before-*/"+name), key=lambda path: int(path.parent.name.rsplit("-", 1)[1]))
        need(kept, name+" 不在续期程序的目录里，也没有先用 keep 存过")
        return kept[-1].read_bytes()

    def seals(self):
        """What the renewal program will compare with its order, computed by itself in a process of its own."""
        done = subprocess.run(["/usr/bin/python3", "-IBS", str(self.release/"continuity/window-rotation.py"), "preview"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
        need(done.returncode == 0, "续期程序读不出它自己的封签")
        return json.loads(done.stdout)["code_sha256"]

    def supervisor(self):
        """The supervisor's own reader of queue and stations. It is only read with, nothing of it runs."""
        path = self.admin/"a2-v2/supervisor.py"
        space = {"__name__": "bind_release_supervisor", "__file__": str(path)}
        exec(compile(path.read_bytes(), str(path), "exec"), space)
        need(space["ROOT"] == self.admin, "监督器程序认的目录不对")
        return space, space["Supervisor"](self.admin)

    def launchctl(self, verb, name):
        plist, = [path for path in (Path(broker["ENV"]["HOME"])/"Library/LaunchAgents").glob("*.@@NAMESPACE@@."+name+".plist") if path.name[0] != "."]
        domain = "gui/%d" % os.getuid()
        return subprocess.run(["/bin/launchctl", verb, *([domain, str(plist)] if verb == "bootstrap" else [domain+"/"+plist.name[:-6]])],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)

    def known(self, name):
        """Its process, 0 without one, or None if launchd does not know it. No answer is not an answer."""
        done = self.launchctl("print", name)
        if done.returncode == 113:
            return None
        need(done.returncode == 0, "launchctl 说不清 %s 在不在" % name)
        found = re.search(rb"(?m)^\s*pid = (\d+)$", done.stdout)
        return int(found[1]) if found else 0

    def loaded(self, name):
        return bool(self.known(name))


def stations(space, sup, ends):
    """{site: address, daemon_start} as the pool sees them now, and only from the container that runs now."""
    found = {}
    for site in SITES:
        machine = space["SITES"][site][1]
        rows = [row for row in sup.rows("condor_status", ["-constraint", 'Machine =?= "'+machine+'"'], space["SLOT_FIELDS"]) if row["name"] == "slot1@"+machine]
        need(len(rows) == 1, site+" 还没回到集群")
        row = rows[0]
        began = datetime.fromisoformat(ends[site]["ep_started"][:19]+"+00:00").timestamp()
        need(row["daemonstarttime"] >= began-5 and 0 <= time.time()-row["lastheardfrom"] <= 65, site+" 在集群里的登记还是旧容器的，或不新鲜")
        need((row["state"], row["activity"]) == ("Unclaimed", "Idle") and row["@@NAMESPACE@@admission"] is False, site+" 不空闲，或门开着")
        found[site] = {"address": row["myaddress"], "daemon_start": row["daemonstarttime"]}
    return found


def measure(live):
    """Everything that the records say, as it is now."""
    ends = {site: broker["ask"](site) for site in SITES}
    for site, end in ends.items():
        need(end["active"] and end["ep_running"], site+" 的 broker 或执行容器没有在跑")
    code = {name: sha((live.relay/("hot-code/"+name if name != "relay-data-route.py" else name)).read_bytes()) for name in live.law["code"]}
    ask = {"return_by": live.law["locator_until"], "code": code, "discover": True, "end": int(time.time())+60}
    relays = {site: live.hot.site(site, "inspect", ask) for site in SITES}          # the other end refuses if its files are not these
    batch, = {row["pointer"]["active"] for row in relays.values()} | {row["loaded"]["active"] for row in relays.values()}
    newest = max((json.loads(path.read_bytes()) for path in live.batches.glob("b*/activation.json")), key=lambda row: row["activated_at"])
    need(batch == newest["batch"] and all(0 <= time.time()-row["loaded"]["at"] <= 70 for row in relays.values()), "两端中继用的不是现行这一批，或读回不新鲜")
    space, sup = live.supervisor()
    need(sup.queue() == [], "队列不是空的")
    return {"batch": batch, "until": newest["common_not_after"], "stations": stations(space, sup, ends), "runtime": {
        "broker_code": {site: ends[site]["broker_sha256"] for site in SITES}, "code": code, "ep_containers": {site: ends[site]["ep_id"] for site in SITES},
        "gateway_pids": {site: relays[site]["gateway_pid"] for site in SITES}, "tls_pids": {site: relays[site]["loaded"]["pid"] for site in SITES},
        "short_broker_pids": {site: ends[site]["pid"] for site in SITES}, "supervisor_sha256": sha((live.admin/"a2-v2/supervisor.py").read_bytes())}}


def patiently(live, seconds=WAIT):
    until = time.monotonic()+seconds
    while True:
        try:
            return measure(live)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            left = until-time.monotonic()
            if left <= 0:
                raise
            print("还没齐："+words(error), file=sys.stderr, flush=True)
            time.sleep(min(10,left))
            if time.monotonic() >= until:
                raise


def fresh(live, go):
    """The order's number, or one made from it if a renewal program has already run under that number: its folder belongs to that order alone."""
    name, n = go, 0
    while os.path.lexists(live.release/"continuity"/("window-"+name)):
        n += 1
        name = "msg_"+sha(("%s %d" % (go, n)).encode())[:12]
    return name


def keep(live, go, why):
    folder = live.admin/"identity-bind"/("%s-%s-%d" % (go, why, int(time.time())))
    folder.mkdir(mode=0o700, parents=True)
    for name, path in live.paths.items():
        if path.exists():
            put(folder/name, path.read_bytes())
    return folder


def differences(live, now):
    """Every record that does not say what is."""
    if not live.bound:
        return ["authority"]                    # a new folder, nothing has been written there yet
    out = [name for name, value in now["runtime"].items() if live.law[name] != value]
    out += ["plan."+site for site in SITES if any(live.plan["sites"][site][name] != value for name, value in now["stations"][site].items())]
    runtime = sha(live.paths["hot-runtime.json"].read_bytes())
    if live.order["code_sha256"] != live.seals():
        out.append("authority.code_sha256")
    if (live.order["a2_hot_runtime_sha256"], live.order["ep_containers"]) != (runtime, now["runtime"]["ep_containers"]):
        out.append("authority.hot-runtime")
    if live.read("relay_pin.py").decode() != permit(live.order["go"], runtime):
        out.append("relay_pin")
    anchor = live.batches/live.order["anchor_batch"]/"activation.json"
    if sha(anchor.read_bytes()) != live.order["anchor_activation_sha256"]:
        out.append("authority.anchor")
    return out


def permit(go, runtime):
    return "PERMIT = (%r, %r, 1)\n" % (go, runtime)


class NearRenewal(ValueError):
    pass


def again(live, go):
    """Cap only the read phase. Never interrupt the writes to force a handover."""
    batch=json.loads((live.relay/"hot-epochs.json").read_bytes())["active"]
    need(re.fullmatch("b[0-9]+",batch),"无法辨认现行批次")
    active=json.loads((live.batches/batch/"activation.json").read_bytes())
    need(active["batch"]==batch,"续期批次不同")
    expires=active["common_not_after"]
    cutoff=min(active["renew_at"],expires-1200)-420
    def guard(until=None):
        need(until is None or until==expires,"退回期间批次已换")
        left=cutoff-time.time()
        if left<=0:
            raise NearRenewal("尚未写入登记，已进入续期前 7 分钟")
        return left
    try:
        return bind(live,go,"again",guard)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        if not WRITING:
            guard()
        raise


def bind(live, go, why, guard=None):
    """guard: what has to hold instead of the time before the next renewal. It says how long the stations may be waited for."""
    global WRITING
    for name in (RENEWAL, SUPERVISOR):
        need(not live.loaded(name), name+" 还在跑，先撤下")
    need(not os.path.lexists(live.contract.STOP_FILE), "签发目录立着停止标记")
    now = patiently(live, min(WAIT, guard()) if guard else WAIT)
    if guard:
        guard(now["until"])
    else:
        need(now["until"]-1200-time.time() > 420, "离下一次续期不到 7 分钟，换完这一次再来")
    folder, name = keep(live, go, why), fresh(live, go)
    runtime = encode({**live.law, **now["runtime"]})
    plan = {**live.plan, "sites": {site: {**live.plan["sites"][site], **now["stations"][site]} for site in SITES}}
    WRITING = True
    put(live.paths["hot-runtime.json"], runtime)
    put(live.paths["relay_pin.py"], permit(name, sha(runtime)).encode())
    put(live.paths["plan.json"], encode(plan))
    put(live.paths["authority.json"], encode({**live.order, "go": name, "not_before": int(time.time()), "anchor_batch": now["batch"],
        "anchor_activation_sha256": sha((live.batches/now["batch"]/"activation.json").read_bytes()), "ep_containers": now["runtime"]["ep_containers"],
        "a2_hot_runtime_sha256": sha(runtime), "code_sha256": live.seals()}))
    left = differences(Live(), now)
    need(not left, "写完读回还有不同："+"、".join(left))
    WRITING = False
    return {"go": name, "asked_as": go, "batch": now["batch"], "kept": folder.name, **now["runtime"], "stations": now["stations"]}


def record(path, words):
    """A record of the installer: ours, never to be written again, under one name."""
    need(os.path.lexists(path), words)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        info = os.fstat(file.fileno())
        need(stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_nlink, stat.S_IMODE(info.st_mode)) == (os.getuid(), 1, 0o400) and info.st_size <= 4096,
             path.name+" 不是安装程序写的那种文件")
        return file.read()


def returned(live, go, seal):
    """The installer has put the files back and still holds the entry with the pause that we were told of."""
    pause = record(live.admin/"ROTATION-PAUSE", "没有安装程序立的暂停")
    need("sha256:"+sha(pause) == seal, "ROTATION-PAUSE 的摘要不是给的那个，没有动它")
    row = json.loads(pause)
    need(re.fullmatch("sha256:[0-9a-f]{64}", str(row.get("seal"))) and pause == (json.dumps({"phase": "whole-install", "go": go, "seal": row["seal"]}, sort_keys=True,
         separators=(",", ":"))+"\n").encode(), "ROTATION-PAUSE 不是这一次安装立的，没有动它")
    back = json.loads(record(live.admin.parent/(".cutover-"+go)/"files-returned.json", "没有文件已退回的凭证"))
    need(set(back) == {"go", "seal", "at", "use", "pause_sha256"} and (back["go"], back["seal"], back["pause_sha256"]) == (go, row["seal"], seal), "文件已退回的凭证和暂停对不上")


def cold_again(live, go, seal):
    """After a way back that came too late for `again`: the records say what is, the supervisor runs, and nothing else is begun. A cold start comes next."""
    global WRITING
    def guard(until=None):
        """How long there still is before the supervisor may not be started any more."""
        returned(live, go, seal)
        for path in (live.admin/"STOP", live.admin.parent/"transport/STOP", Path(live.contract.STOP_FILE), sys.modules["admission_fence"].ENTRY/"STOP"):
            need(not os.path.lexists(path), "立着停止标记："+path.parent.name+"/"+path.name)
        need(live.known(RENEWAL) is None, "续期程序还加载着，先撤下")
        leases = [site["lease_end"] for site in live.plan["sites"].values()]
        need(until is None or max(leases) < until <= min(leases)+1800, "计划里的期限不属于现行这一批")
        left = min(leases)-LEFT-time.time()
        need(left > 0, "监督器的期限只剩 %d 秒，不到 %d 秒，来不及了。现场保持关着，找管家" % (left+LEFT, LEFT))
        return left
    need(live.known(SUPERVISOR) is None, "监督器还加载着，先撤下")
    done, started = bind(live, go, "cold-again", guard), False
    WRITING = True                                  # the records are whole, but the command is not done
    try:
        guard()
        started = True
        need(live.launchctl("bootstrap", SUPERVISOR).returncode == 0, "监督器起不来")
        ends, until = json.loads((live.batches/done["batch"]/"activation.json").read_bytes())["common_not_after"], time.monotonic()+60
        while True:
            need(not os.path.lexists(live.admin/"STOP"), "监督器自己立了停止标记，找管家")
            need(time.monotonic() < until, "一分钟内监督器没有读到两站")
            if supervisor_readback(live, ends):
                break
            time.sleep(2)
        after = Live()
        left = differences(after, patiently(after, 90))
        need(not left, "监督器起来以后登记和实测不同："+"、".join(left))
        returned(live, go, seal)
        need(live.known(RENEWAL) is None, "续期程序被人拉起来了")
    except BaseException:
        if started:                                 # as before the command, so that it can be given again
            live.launchctl("bootout", SUPERVISOR)
        raise
    WRITING = False
    return {**done, "supervisor": live.known(SUPERVISOR)}


def supervised(live, until):
    """The supervisor goes round, sees both stations and works with the lease of the batch that ends at `until`. None if not, or not yet."""
    row = json.loads((live.admin/"active-readback.json").read_bytes())
    leases = {site: item["lease_end"] for site, item in json.loads((live.admin/"plan.json").read_bytes())["sites"].items()}
    now, sites = time.time(), row["sites"]
    good = (0 <= now-row["observed_at"] <= 45 and set(sites) == set(SITES) and live.loaded(SUPERVISOR)
            and all(item["enabled"] and item["route_verified"] and now-item["last_heard"] <= 90 and item["lease_end"] == leases[site]
                    and now < item["lease_end"] < until <= item["lease_end"]+1800 for site, item in sites.items()))
    return {"phase": row["phase"], "lease_end": leases} if good else None


def supervisor_readback(live, ends):
    try:
        return supervised(live, ends)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None


def running(live):
    """The renewal program accepted its order and goes round, and the supervisor with it. Both write what they see every few seconds."""
    path, until = live.release/"continuity"/("window-"+live.order["go"])/"status.json", time.monotonic()+60
    unready = (FileNotFoundError, ValueError, KeyError, TypeError)      # not there yet, half written, or a member still missing
    while True:
        try:
            row = json.loads(path.read_bytes())
            fresh = 0 <= time.time()-row["at"] <= 45
        except unready:
            fresh = False
        if fresh and live.loaded(RENEWAL):
            need(row.get("failed") is not True, "续期程序已经失败："+str(row.get("last_error")))
            try:
                supervisor = supervisor_readback(live, row["common_not_after"]) if row["batch"] and row["failed"] is False else None
            except unready:
                supervisor = None
            if supervisor:
                return {**row, "supervisor": supervisor}
        need(time.monotonic() < until, "一分钟内没有等到续期程序的新状态，或监督器没有按现行这一批的期限在跑")
        time.sleep(3)


def words(error):
    return str(error) if type(error) is ValueError else type(error).__name__+" "+str(error)[:200]


def main(args):
    if args not in (["look"], ["verify"], ["running"]) and not (args[1:2] == ["--go"] and re.fullmatch("msg_[0-9a-f]{12}", "".join(args[2:3])) and (
            len(args) == 3 and args[0] in ("keep", "apply", "again")
            or len(args) == 5 and args[0] == "cold-again" and args[3] == "--pause-sha256" and re.fullmatch("sha256:[0-9a-f]{64}", args[4]))):
        print(__doc__, file=sys.stderr)
        return 1
    try:
        live = Live()
        if args[0] == "keep":
            result = {"kept": keep(live, args[2], "before").name}
        elif args[0] == "running":
            result = running(live)
        elif args[0] == "again":
            result = again(live,args[2])
        elif args[0] == "apply":
            result = bind(live, args[2], args[0])
        elif args[0] == "cold-again":
            result = cold_again(live, args[2], args[4])
        else:
            now = measure(live) if args[0] == "look" else patiently(live, 90)       # a station reports only once a minute or so
            result = {**now, "different": differences(live, now)}
        print(json.dumps(result, sort_keys=True, ensure_ascii=False))
        return 1 if result.get("different") and args[0] == "verify" else 0
    except NearRenewal as error:
        print(error,file=sys.stderr)
        return 4
    except Exception as error:                      # the words of the live programs carry no secrets, their inputs are not printed
        print(("写到一半：" if WRITING else "没有写任何登记：")+words(error), file=sys.stderr)
        return 3 if WRITING else 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
