#!/usr/bin/python3 -IBS
"""cold_renewal.py check              只读。逐条说现在能不能做冷启动，会登录 NODEB
cold_renewal.py run --go msg_<放行号>  真的做：签新批，两端换过去，两端 broker 重起，续期程序接上

只用于一种情形：续期错过了，续期程序在自己失败之前已经撤下，队列是空的。要问的全部先问完，才动第一处。
run 的退出码：0 做完了。1 现役什么都没换。3 停在半路，暂停还在，入口关着。4 已经交接完，入口放开了，但最后的核验没过。
              5 半路上暂停不见了、被换过或读不出，入口可能开着。不要直接重跑，先找管家。
check 的退出码：0 现在就能跑。2 工具认得现役这一版，只是现在不是时候。1 有认不得或读不到的，要先查。5 上一次冷启动交接时断了，现场又对不上，先找管家。
              6 上一次冷启动交接时断了，入口还关着，再跑一次 run 只补接手核对和撤暂停。7 上一次入口已经放开，再跑一次 run 只补最后核验。

check 和 run 后面都可以加 --pause-sha256 sha256:<64 位>：接过安装程序太近退回时留下的那张暂停。摘要、内容和它的退回凭证都对上才接，入口从头到尾关着。

步骤、每一处停下来是什么状态，见 docs/COLD_START.md。这里不写现场的路径、地址和账号，都从启动项和现役续期程序里取。
报错只写哪一步、哪一端、哪个文件第几行、错误种类和退出码。源码和异常的原话都不印，里面可能带身份材料。"""
import builtins, contextlib, errno, fcntl, json, os, plistlib, pwd, re, runpy, shlex, shutil, stat, subprocess, sys, time, traceback, types
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch
from hashlib import sha256
from pathlib import Path
HERE = Path(__file__).resolve().parent
HOST = "@@COLD_HOST_SHA256@@"
OWN = ("authority.json", "controller.*.log", "window-msg_*")   # the order and the records of a renewal program, not the program itself
SHORT = 600                                                     # the short leases end this long before the identity
BACK, WHOLE = 420, 900                                          # the stations may take this long to come back, an estimated 2 to 4 minutes after an ended identity; and all of the switching over, with that wait and every other limit in it
SITES = ("mac", "nodeb")
CHECKS = {"controller", "intake", "scheduler", "mac", "nodeb", "akmatori", "alertmanager"}
RESIDENT = {"condor_master", "condor_procd", "condor_shared_p", "condor_startd"}    # what an idle execution container runs
SCHEMA = "@@NAMESPACE@@.cold-pause/1"
TAKE = None                                                                        # the digest of the installer's pause, if the command line gives one over
THEIRS = {"hot-host.py", "phase-pointer.py", "hot-epochs.py"}                         # files of the live program that a failure on an end may name
GATES = {                                                                            # every gate file of a station, with the only bytes that count as shut. The live programs close them with just these
    "mac": {"admission/99-gate.conf": "@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n"},
    "nodeb": {"admission/99-gate.conf": "@@NAMESPACE_UPPER@@Admission = FALSE\n@@NAMESPACE_UPPER@@AdmissionUntil = 0\n@@NAMESPACE_UPPER@@RunId = UNDEFINED\n@@NAMESPACE_UPPER@@JobGlobalId = UNDEFINED\n@@NAMESPACE_UPPER@@Cluster = -1\n",
             "admission/97-eval-declared.conf": "@@NAMESPACE_UPPER@@EvalAdmission = FALSE\n@@NAMESPACE_UPPER@@EvalUntil = 0\n@@NAMESPACE_UPPER@@EvalRun = UNDEFINED\n@@NAMESPACE_UPPER@@EvalGlobal = UNDEFINED\n@@NAMESPACE_UPPER@@EvalCluster = -1\n@@NAMESPACE_UPPER@@EvalContract = UNDEFINED\n"
                                                "@@NAMESPACE_UPPER@@EvalCpus = 0\n@@NAMESPACE_UPPER@@EvalMemoryMiB = 0\n@@NAMESPACE_UPPER@@EvalDiskMiB = 0\n@@NAMESPACE_UPPER@@EvalSeconds = 0\n",
             "../a2-ep-admission/99-gate.conf": "@@NAMESPACE_UPPER@@LongAdmission = FALSE\n@@NAMESPACE_UPPER@@LongUntil = 0\n@@NAMESPACE_UPPER@@LongRun = UNDEFINED\n@@NAMESPACE_UPPER@@LongContract = UNDEFINED\n@@NAMESPACE_UPPER@@LongGlobal = UNDEFINED\n@@NAMESPACE_UPPER@@LongCluster = -1\n@@NAMESPACE_UPPER@@LongPriority = UNDEFINED\n"}}
THIRD = {                                                                            # the same for the slot of the developers, where it is installed: its folder is there, or the station itself says that it has three slots
    "mac": {},
    "nodeb": {"lf-dev-admission/98-gate.conf": "@@NAMESPACE_UPPER@@DevAdmission = FALSE\n@@NAMESPACE_UPPER@@DevUntil = 0\n@@NAMESPACE_UPPER@@DevRun = UNDEFINED\n@@NAMESPACE_UPPER@@DevContract = UNDEFINED\n@@NAMESPACE_UPPER@@DevGlobal = UNDEFINED\n@@NAMESPACE_UPPER@@DevCluster = -1\n@@NAMESPACE_UPPER@@DevPriority = -1\n"
                                                 "@@NAMESPACE_UPPER@@DevKey = UNDEFINED\n@@NAMESPACE_UPPER@@DevCpu = -1\n@@NAMESPACE_UPPER@@DevMemory = -1\n@@NAMESPACE_UPPER@@DevDisk = -1\n@@NAMESPACE_UPPER@@DevWall = -1\n"}}
FEWER = set()                                                                       # the stations that have said themselves, asked by this run, that they have no such slot. Only there an empty folder counts as none
OPEN = "@@COLD_OPEN_GATE_SHA256@@"[7:]     # the native gate as it is on every day. A long ticket shuts it while it submits and puts it back
BUILT_IN = {"mac": "@@NAMESPACE_UPPER@@CheckpointAdmission = FALSE\n@@NAMESPACE_UPPER@@CheckpointUntil = 0\n@@NAMESPACE_UPPER@@CheckpointEpoch = 0\n", "nodeb": ""}      # a gate that has no file of its own
CONTROLLER = "a2-controller-r([1-9][0-9]*)(?:-[0-9A-Za-z_-]+)?"                      # also the program that a way back has put in under a longer name
clock = lambda t: time.strftime("%m-%d %H:%M:%SZ", time.gmtime(t))


class Stop(ValueError):
    """Words of this tool itself. Only these are printed as they are."""


class Later(Stop):
    """Nothing is wrong with the tool or the site, it is only not the moment."""


class Unsure(Stop):
    """The pause that we stand behind is not there any more, so nobody can say whether the entry is open."""


def need(condition, words, kind=Stop):
    if not condition:
        raise kind(words)


def digest(data):
    return sha256(data).hexdigest()


def encode(row):
    return (json.dumps(row, sort_keys=True)+"\n").encode()


def told(failed, at):
    """A failure in words that are ours: its kind, and in which file on which line, the innermost first. Never the line itself or what the error says: both can hold identity material."""
    known = isinstance(getattr(builtins, str(failed), None), type) or failed in ("CalledProcessError", "TimeoutExpired", "JSONDecodeError")
    return (failed if known else "失败")+("（%s）" % "，由 ".join("%s 第 %d 行" % one for one in reversed(at[-3:])) if at else "")


def safe(error):
    if isinstance(error, Stop):
        return str(error)
    library = str(Path(os.__file__).parent)+"/"
    at = [(Path(f.filename).name, f.lineno) for f in traceback.extract_tb(error.__traceback__) if not f.filename.startswith((library, "<frozen"))]
    number = getattr(error, "errno", None); code = getattr(error, "returncode", None)
    return told(type(error).__name__, at)+("，"+errno.errorcode[number] if number in errno.errorcode else "")+("，退出码 %d" % code if type(code) is int else "")


def private(path):
    info = os.lstat(path)
    need(Path(path).is_file() and not Path(path).is_symlink() and info.st_uid == os.getuid() and info.st_mode & 0o777 in (0o400, 0o600), "不是我们自己的私有文件："+Path(path).name)
    return info


def read(path):
    need(private(path).st_nlink == 1, "这份文件有别的名字指着它："+Path(path).name)
    return Path(path).read_bytes()


def synced(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    os.fsync(fd)
    os.close(fd)


def beside(path, data):
    temp = path.with_name(".cold-"+path.name)
    if os.path.lexists(temp):
        os.unlink(temp)
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400), "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return temp


def swap(path, data):
    """Written beside its place and moved there in one step."""
    os.replace(beside(path, data), path)
    synced(path.parent)


def patiently(seconds, words, probe):
    """Ask until the answer is true. What stood in the way last is part of the complaint."""
    until, last = time.monotonic()+seconds, "还没有"
    while True:
        try:
            got = probe()
            if got:
                return got
        except Exception as error:
            last = safe(error)
        need(time.monotonic() < until, words+"："+last)
        time.sleep(2)


def lock(path, until):
    """The descriptor, held. The resident programs hold these for moments, so it is asked again for a while."""
    fd = os.open(path, os.O_NOFOLLOW | (os.O_RDONLY | os.O_DIRECTORY if os.path.isdir(path) else os.O_RDWR))
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() > until:
                os.close(fd)
                raise Later("有别的程序拿着锁："+Path(path).name) from None
            time.sleep(.3)
        except BaseException:
            os.close(fd)
            raise


# ---- what is live

def locate():
    """The agent's file stays when the agent is taken away, and names the renewal program that ran last. The other places follow from that program."""
    global PLIST, AGENT, OLD, RETRY
    found = sorted(path for path in (Path(pwd.getpwuid(os.getuid()).pw_dir)/"Library/LaunchAgents").glob("*.@@NAMESPACE@@.production-identity-window.plist") if path.name[0] != ".")
    need(len(found) == 1, "续期程序的启动项应该正好一份，现在是 %d 份" % len(found))
    row = plistlib.loads(found[0].read_bytes()); path = Path(row["ProgramArguments"][2])
    need(row["Label"]+".plist" == found[0].name and path.parts[-3:] == ("release", "continuity", "window-rotation.py") and re.fullmatch(CONTROLLER, path.parts[-4]), "续期程序的启动项指向的不是认得的程序")
    PLIST, AGENT, OLD, RETRY = found[0], row["Label"], path.parents[2], path.parents[3]


def seals(release):
    done = subprocess.run(["/usr/bin/python3", "-IBS", str(release/"release/continuity/window-rotation.py"), "preview"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    need(done.returncode == 0, "续期程序 %s 读不出它自己的封签，退出码 %d" % (release.name, done.returncode))
    return json.loads(done.stdout)["code_sha256"]


def program():
    """The functions of the live renewal program, from its own sealed files."""
    global SUP, BATCHES, RUNTIME, PAUSE, HEALTH, RUNS, LONG, FENCES, LOCKS
    order = json.loads(read(OLD/"release/continuity/authority.json"))
    need(seals(OLD) == order["code_sha256"], OLD.name+" 的代码和它的放行单对不上")
    w = runpy.run_path(str(OLD/"release/continuity/window-rotation.py"), run_name="cold_renewal_program")
    hot, rebind, contract, fence = (sys.modules[name] for name in ("resident_hot", "rebind_callback", "contract", "admission_fence"))
    SUP, BATCHES = Path(hot.ADMIN), Path(contract.ROOT)
    RUNTIME, PAUSE, HEALTH, LONG = SUP/"a2/hot-runtime.json", SUP/"ROTATION-PAUSE", SUP.parent/"resident-health-v1/check.py", SUP/"eval-long"
    RUNS = {"mac": str(SUP/"eval-declared/runs"), "nodeb": "@@RESIDENT_DOTDIR@@/%s/nodeb-eval/runs" % contract.GENERATION}     # the second one from the home there
    FENCES = [SUP/"STOP", SUP.parent/"transport/STOP", Path(contract.STOP_FILE), fence.ENTRY/"STOP"]
    LOCKS = [RETRY, RETRY.parent/"journal/intake.lock", SUP/"eval-declared/drive.lock", SUP.parent/"supervisor/queue-mutation.lock"]
    fits(rebind)
    return order, w, hot, rebind, contract, fence


def newest():
    return max((json.loads(path.read_bytes()) for path in BATCHES.glob("b*/activation.json")), key=lambda row: row["activated_at"])


def fences():
    there = [path.parent.name+"/"+path.name for path in FENCES if os.path.lexists(path)]
    need(not there, "立着停止标记："+"、".join(there))


def agent():
    """(pid or 0, the name of the program it runs) of the renewal program, or None. None only if launchd says that it does not know it: no answer is not an answer."""
    done = subprocess.run(["/bin/launchctl", "print", "gui/%d/%s" % (os.getuid(), AGENT)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    if done.returncode == 113 and b"Could not find service" in done.stderr:
        return None
    need(done.returncode == 0, "launchctl 说不清续期程序在不在，退出码 %d" % done.returncode)
    text = done.stdout.decode()
    pid, name = re.search(r"(?m)^\s*pid = (\d+)$", text), re.search("/("+CONTROLLER+")/release/continuity/window-rotation.py", text)
    return int(pid[1]) if pid else 0, name[1] if name else "认不得的程序"


def gone():
    now = agent()
    if now is not None:
        raise Later("续期程序 %s 还加载着，进程 %d" % (now[1], now[0]))


def agent_off():
    if agent() is not None:
        subprocess.run(["/bin/launchctl", "bootout", "gui/%d/%s" % (os.getuid(), AGENT)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        until = time.monotonic()+20
        while agent() is not None:
            need(time.monotonic() < until, "续期程序撤不下来")
            time.sleep(.3)


def agent_on(plist):
    """Load it with this plist. It must not be loaded."""
    need(agent() is None, "续期程序又被人拉起来了")
    if PLIST.read_bytes() != plist:
        swap(PLIST, plist); os.chmod(PLIST, 0o600)
    done = subprocess.run(["/bin/launchctl", "bootstrap", "gui/%d" % os.getuid(), str(PLIST)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    need(done.returncode == 0, "launchctl bootstrap 没成，退出码 %d" % done.returncode)
    until = time.monotonic()+20
    while not (agent() or (0,))[0]:
        need(time.monotonic() < until, "续期程序拉起来了，但没有进程")
        time.sleep(.3)


def untorn(last):
    """No renewal program has failed since the last batch came into force, and none was cut off in the middle of a switch-over."""
    for path in RETRY.glob("a2-controller-r*/release/continuity/window-*/FAILED.json"):
        need(json.loads(path.read_bytes())["at"] < last["activated_at"], "续期程序自己失败过，入口和原生门已经关了，要走另一条路："+path.parents[3].name)
    for path in BATCHES.glob("b*/a2-hot-attempt.json"):
        if json.loads(path.read_bytes())["at"] >= last["activated_at"] and not any(os.path.lexists(path.with_name(name)) for name in ("activation.json", "a2-hot-rollback-verified.json")):
            need((agent() or (0,))[0], "有一次自动续期停在换批的半路，要先收尾："+path.parent.name)
            raise Later("续期程序正在换批："+path.parent.name)


def unswitched(last):
    """{batch: how far} of what was signed, or begun, after the batch in force and then not switched to. A stopped run of this tool is no such case: it left its own papers and is taken up from them."""
    ours = {json.loads(read(path))["batch"] for path in RETRY.glob("a2-cold-msg_*/batch.json")}; half = {}
    for path in sorted(BATCHES.glob("b*/stage-attempt.json")):
        if path.parent.name not in ours and not any(os.path.lexists(path.with_name(name)) for name in ("activation.json", "a2-hot-attempt.json")):
            try:
                begun = json.loads(path.read_bytes())["started"] >= last["activated_at"]
            except (OSError, ValueError, KeyError, TypeError):
                begun = True                                # it cannot be told, so both ends are asked about it as well
            if begun:
                half[path.parent.name] = ("已经签完，没开始换批" if os.path.lexists(path.with_name("stage-ready.json")) else "签发失败过，没碰现役" if os.path.lexists(path.with_name("stage-failed.json")) else "只开始了签发，没签完")
    return half


def untaken(half, seen):
    """Neither end has such a batch on record or loaded. Only then may another one be signed."""
    for site, row in seen.items():
        there = {row["pointer"]["active"], row["loaded"]["active"], *row["loaded"]["accepted"], *(epoch["batch"] for epoch in row["pointer"]["epochs"])} & set(half)
        need(not there, "%s 已经登记或载入了签到一半的那一批 %s，先查清" % (site, "、".join(sorted(there))))


def lineage(order, law, contract):
    """The record of processes is the one that the renewal program was approved with, or one that a stopped run of this tool has written."""
    known = {order["a2_hot_runtime_sha256"], *(digest(path.read_bytes()) for path in RETRY.glob("a2-cold-msg_*/hot-runtime.json"))}
    need(digest(read(RUNTIME)) in known, "hot-runtime.json 不是续期程序认的那一份")
    need(law["ep_containers"] == order["ep_containers"] and digest(read(SUP/"a2-v2/supervisor.py")) == law["supervisor_sha256"], "容器或监督器和登记的不一样")
    need(time.time()+getattr(contract, "MAX_TTL", 3600) < min(law["locator_until"], order["business_until"]), "授权期限不够再签一批，先续授权")


def relays(order, law):
    """The record with the relays that the live program has taken over since, if it can do that."""
    binding = sys.modules.get("relay_binding")
    scope = OLD/"release/continuity"/("window-"+order["go"])
    return law if binding is None else binding.prior(types.SimpleNamespace(scope=scope, order=order), law)[0]


def free():
    """The next number for a renewal program."""
    taken = [int(found[1]) for found in (re.match(r"\.?a2-controller-r([1-9][0-9]*)", name) for name in os.listdir(RETRY)) if found]
    return RETRY/("a2-controller-r%d" % (max(taken)+1))


# ---- the pause

def rooms(raw):
    """The runs of this tool that stood behind these very bytes."""
    return [path.parent for path in RETRY.glob("a2-cold-msg_*/pause.json") if path.read_bytes() == raw]


def handed(raw):
    """The installer's own pause, given over by name: its digest on the command line, its three fields, and the installer's receipt that the files are back and checked. Anything less and it stays somebody else's."""
    try:
        row = json.loads(raw)
        need("sha256:"+digest(raw) == TAKE and set(row) == {"phase", "go", "seal"} and row["phase"] == "whole-install" and re.fullmatch("msg_[0-9a-f]{12}", row["go"]), "")
        paper = json.loads(read(SUP.parent/(".cutover-"+row["go"])/"files-returned.json"))
        need((paper["go"], paper["seal"], paper["pause_sha256"]) == (row["go"], row["seal"], TAKE), "")
    except (ValueError, KeyError, TypeError, OSError):
        raise Stop("ROTATION-PAUSE 不是命令行说的那一张，或者没有对得上的退回凭证，没有动它") from None
    return {json.loads(read(room/"anchor.json"))["anchor"] for room in rooms(raw)}


def leftover(last):
    """The pause that a stopped run of this tool has left, or the one that the installer gives over, or None if there is none. Any other pause is somebody else's: it stays, and we do not start."""
    if not os.path.lexists(PAUSE):
        need(TAKE is None, "命令行给了暂停的摘要，现场却没有暂停")
        return None
    need(private(PAUSE).st_nlink == 1, "ROTATION-PAUSE 有别的名字指着它"); raw = PAUSE.read_bytes()
    if TAKE is not None:
        ours = handed(raw)
        if not ours:                                         # nothing has been done behind it yet
            return raw
    else:
        try:
            row = json.loads(raw)
            mine = row["schema"] == SCHEMA and re.fullmatch("msg_[0-9a-f]{12}", row["go"]) and read(RETRY/("a2-cold-"+row["go"])/"pause.json") == raw
        except (ValueError, KeyError, TypeError, OSError):
            mine = False
        need(mine, "ROTATION-PAUSE 不是这个工具立的，谁立的谁来撤")
        ours = {row["anchor"]}
    ours |= {json.loads(read(room/"batch.json"))["batch"] for room in rooms(raw) if (room/"batch.json").is_file()}
    need(last["batch"] in ours, "暂停是冷启动留下的，但现行批次 %s 不是它换的，先查清" % last["batch"])
    return raw


def claim(raw):
    """Made in one step, and only if there is none."""
    temp = beside(PAUSE, raw)
    try:
        os.link(temp, PAUSE)
    except FileExistsError:
        raise Stop("刚才有人立了 ROTATION-PAUSE，没有动它") from None
    finally:
        os.unlink(temp)
        synced(PAUSE.parent)


def still(raw):
    """Asked before every step, whether the pause was made now or left by a stopped run."""
    try:
        same = PAUSE.read_bytes() == raw
    except FileNotFoundError:
        raise Unsure("ROTATION-PAUSE 不见了，不是这次撤的") from None
    except OSError as error:
        raise Unsure("ROTATION-PAUSE 读不出："+safe(error)) from None
    need(same, "ROTATION-PAUSE 被人换过，没有动它", Unsure)


def stands(raw, room):
    """What became of our pause, by what is there now."""
    try:
        still(raw); return "ours"
    except Unsure:
        with contextlib.suppress(OSError):
            if not os.path.lexists(PAUSE) and (room/"pause-lifted.json").read_bytes() == raw:
                return "lifted"
        return "unsure"


def lift(raw, room):
    """Taken away in one step, and then looked at: if it is not ours it goes back."""
    still(raw); away, same = room/"pause-lifted.json", False
    os.rename(PAUSE, away)
    with contextlib.suppress(OSError):
        same = away.read_bytes() == raw
    if not same:
        os.link(away, PAUSE)
        raise Unsure("ROTATION-PAUSE 被人换过，已放回去")
    with contextlib.suppress(OSError):
        synced(PAUSE.parent)


# ---- both ends

def far(site, head, body, seconds, contract, guest=None, lines=()):
    """head+body on the standard input of Python on that end. lines: for each line of the body the file that it is from, and its line there. guest: in the Linux guest of the Mac, where its broker lives."""
    args, name = ["/usr/bin/python3", "-IBS", "-"], {"mac": "Mac", "nodeb": "NODEB"}[site]
    argv = [*contract.SSH, shlex.join(args)] if site == "nodeb" else [*(guest or ([], None))[0], *args]
    try:
        done = subprocess.run(argv, input=(head+body).encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=seconds, env=guest[1] if guest and site == "mac" else None)
    except subprocess.TimeoutExpired:
        raise Stop("%s 在 %d 秒里没有回答%s" % (name, seconds, "，登录要重新确认时也是这样" if site == "nodeb" else "")) from None
    need(done.returncode != 255 or site == "mac", "NODEB 登录不上，退出码 255")
    try:
        row = json.loads(done.stdout) if len(done.stdout) <= 1 << 20 else None
    except ValueError:
        row = None
    if done.returncode == 0 and isinstance(row, dict):
        return row
    at, why = [], "没有说原因"
    with contextlib.suppress(KeyError, TypeError, ValueError):
        for file, line in row["at"]:
            line = int(line)-(head.count("\n") if file == "<stdin>" else 0)
            if file == "<stdin>" and 0 < line <= len(lines):
                at.append(lines[line-1])
            elif Path(file).name in THEIRS:
                at.append((Path(file).name, line))
        why = told(row["failed"], at)
    raise Stop("%s：%s，退出码 %d" % (name, why, done.returncode))


def numbered(file, text):
    return [(file, number) for number in range(1, text.count("\n")+2)]


def end(site, action, q, contract):
    body, host = (HERE/"cold_host.py").read_bytes(), (OLD/"release/transport/hot-code/hot-host.py").read_text()
    need("sha256:"+digest(body) == HOST, "cold_host.py 和 cold_renewal.py 不是一套")
    return far(site, "SITE, ACTION, Q, HOT_HOST = %r, %r, %r, %r\n" % (site, action, q, host), body.decode(), 25, contract, lines=numbered("cold_host.py", body.decode()))


def ends(action, q, contract):
    with ThreadPoolExecutor(2) as pool:
        jobs = {site: pool.submit(end, site, action, q, contract) for site in SITES}
        return {site: job.result() for site, job in jobs.items()}


BEFORE = '''    gates()
    old_profile = current_profile()
    old_pid = state(True)
    peer_socket(socket, uid, old_pid)
    command(*systemctl, "stop", service)
    state(False)
    gates()'''
AFTER = '''    gates()
    old_profile = current_profile()
    need(hashlib.sha256(executable.read_bytes()).hexdigest() == BROKER)
    shown = dict(row.split("=", 1) for row in command(*systemctl, "show", service, "-p", "ActiveState,LoadState,MainPID,ExecMainStatus,ExecMainPID,ExecStart").decode().splitlines() if "=" in row)
    if shown["ActiveState"] == "active":
        old_pid = state(True)
        peer_socket(socket, uid, old_pid)
    elif shown["ActiveState"] == "failed":
        old_pid = int(shown["ExecMainPID"])
        need(shown["LoadState"] == "loaded" and shown["MainPID"] == "0" and shown["ExecMainStatus"] == "1"
             and ("argv[]=" + " ".join(argv) + " ;") in shown["ExecStart"] and old_profile["lease_end"] <= time.time())
    else:
        old_pid = KNOWN_PID
        state(False)
    need(old_pid == KNOWN_PID or old_profile["lease_end"] in OURS)
    if LOOK:
        print(json.dumps({"site": site, "unit": shown["ActiveState"], "pid": old_pid, "lease_end": old_profile["lease_end"]}))
        return
    if shown["ActiveState"] in ("active", "failed"):
        command(*systemctl, {"active": "stop", "failed": "reset-failed"}[shown["ActiveState"]], service)
    state(False)
    gates()'''
GATE_BEFORE = '''        need((root/"admission/99-gate.conf").read_bytes() == expected)'''
GATE_AFTER = GATE_BEFORE+'''
        due = {**SHUT, **{name: text for name, text in THIRD.items() if (root/name).parent.exists() and not (FEWER and not any((root/name).parent.iterdir()))}}
        there = {folder+"/"+path.name for folder in {name.rsplit("/", 1)[0] for name in due} for path in (root/folder).iterdir() if path.name.lower().endswith(".conf")}
        need(there == set(due))
        need(all((root/name).read_bytes() == text.encode() for name, text in due.items()))'''
QUIET_BEFORE = '''    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        sys.exit(2)'''
QUIET_AFTER = '''    except Exception as error:
        import traceback
        print(json.dumps({"failed": type(error).__name__, "at": [[f.filename, f.lineno] for f in traceback.extract_tb(error.__traceback__)][-8:]}))
        sys.exit(3)'''


def broker_text(site, batch, lease, ep, pid, code, ours, only_look, rebind):
    """(what is set, the live script with three places replaced, where each of its lines is from)"""
    file = rebind.BROKER_HOST; rows = list(zip(file.read_text().split("\n"), numbered(file.name, file.read_text())))
    for name, old, new in (("AFTER", BEFORE, AFTER), ("GATE_AFTER", GATE_BEFORE, GATE_AFTER), ("QUIET_AFTER", QUIET_BEFORE, QUIET_AFTER)):
        old = old.split("\n"); places = [n for n in range(len(rows)) if [row[0] for row in rows[n:n+len(old)]] == old]
        need(len(places) == 1, "现役的 broker-rebind-host.py 不是这个工具认得的样子")
        rows[places[0]:places[0]+len(old)] = zip(new.split("\n"), numbered("cold_renewal.py 的 "+name, new))
    head = "import sys\nsys.argv = %r\nCALLBACK = bytes.fromhex(%r)\nKNOWN_PID, BROKER, OURS, LOOK, SHUT, THIRD, FEWER = %r, %r, %r, %r, %r, %r, %r\n" % (
        ["-", site, batch, str(lease), ep], rebind.callback_sources()[site+"-broker-lease.py"].hex(), pid, code, sorted(ours), only_look, GATES[site], THIRD[site], site in FEWER)
    return head, "\n".join(row for row, _ in rows), [place for _, place in rows]


def fits(rebind):
    """What will be sent to the brokers has to fit the live text, before anything is changed."""
    for site in SITES:
        try:
            compile("".join(broker_text(site, "b000000", 0, "", 0, "", [], True, rebind)[:2]), site, "exec")
        except SyntaxError:
            raise Stop("现役的 broker-rebind-host.py 换上这三处以后编译不过") from None


def broker(site, batch, lease, law, only_look, rebind, contract):
    """Looking asks the same questions as doing it, up to the first change."""
    ep, pid = law["ep_containers"][site], law["short_broker_pids"][site]
    ours = [json.loads(path.read_bytes())["lease"] for path in RETRY.glob("a2-cold-msg_*/batch.json")]      # a broker with such a lease was started by a run whose answer was lost
    head, body, lines = broker_text(site, batch, lease, ep, pid, law["broker_code"][site], ours, only_look, rebind)
    row = far(site, head, body, 55, contract, (rebind.MAC_GUEST, rebind.MAC_GUEST_ENV), lines)
    if not only_look:
        need((row["site"], row["batch"], row["ep_id"], row["lease_end"]) == (site, batch, ep, lease) and row["pid"] != row["old_pid"], site+" 起来的 broker 不是要的那一个")
    return row


# ---- the queue and the stations

def production(w, request, batch, release, where, lease):
    """The program's own Production. Its supervisor reader takes the plan as it will be: an ended lease is no reason not to read."""
    cut = w["controller"](); space = cut["Production"].__init__.__globals__; plain = space["bound_supervisor"]
    def bound(binding):
        code = plain(binding); make, now = code["Supervisor"], code["here"]
        def reader(root):
            plan = json.loads(read(SUP/"plan.json")); code["here"] = lambda: min(now(), min(s["lease_end"] for s in plan["sites"].values())-1)
            try:
                one = make(root)
            finally:
                code["here"] = now
            for site in one.p["sites"].values():
                site["lease_end"] = lease               # in this reader only, the file is written at the end
            return one
        code["Supervisor"] = reader
        return code
    space["bound_supervisor"] = bound
    return cut, cut["Production"](request, batch, release, where)


def empty(sup):
    need(sup.queue() == [], "队列里有作业", Later)
    need(sup.pending() is None, "有一张还没放行的票", Later)


def unsent(run, sup, cleared, contract):
    """A long ticket that was made ready and never sent. It will never be retired, and nothing of it is left to do. The same rule as in integration/cutover_checks.py, and nobody else may know of it: not the history, and not the folder on NODEB."""
    folder = LONG/"runs"/run; info = os.lstat(folder); names = set(os.listdir(folder))
    if not {"submit-intent.json", "gate-restored.json"} <= names <= {"submit-intent.json", "gate-restored.json", "stage.json"}:
        return False                                         # it was sent, or it was cut off before the gate was open again
    raw = {name: read(folder/name) for name in names}; rows = {name: json.loads(data) for name, data in raw.items()}
    intent, restored = rows["submit-intent.json"], rows["gate-restored.json"]; times = intent["at"], intent["until"], restored["at"]
    if not (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o777 == 0o700 and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_-]{7,79}", run)
            and all(data == (json.dumps(rows[name], ensure_ascii=False, sort_keys=True, separators=(",", ":"))+"\n").encode() for name, data in raw.items())
            and (intent["run"], intent["generation"], intent["original"], restored["sha256"]) == (run, contract.GENERATION, OPEN, OPEN)
            and all(type(at) is int for at in times) and times[0] < times[1] < time.time() and times[0] <= times[2] <= time.time()
            and ("stage.json" not in rows or set(rows["stage.json"]) == {"dump_sha256"} and re.fullmatch("[0-9a-f]{64}", rows["stage.json"]["dump_sha256"]))):
        return False
    past = subprocess.run([*sup.submit_exec, "/usr/bin/condor_history", "-constraint", 'CIRunId =?= "%s"' % run, "-af", "GlobalJobId"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    need(past.returncode == 0, "历史读不出，退出码 %d" % past.returncode)
    return not past.stdout.strip() and run in cleared


def tickets(contract, sup, cleared):
    """The long tickets, where they are installed: none under way. cleared: the run folders on NODEB with nothing in them. Returns what must be the same at the end."""
    if not os.path.lexists(LONG):
        need("long_carry" not in sys.modules, "续期程序认长票，长票的目录却不在")
        return None
    active, runs = read(LONG/"active.json"), sorted(os.listdir(LONG/"runs"))
    need(json.loads(active) == {"schema": "@@NAMESPACE@@.long-idle/1", "generation": contract.GENERATION}, "有一张长票在跑或没收尾", Later)
    need(all(os.path.lexists(LONG/"runs"/run/"retired.json") or unsent(run, sup, cleared, contract) for run in runs), "有一张长票没收尾", Later)
    issuing = read(LONG/"issuing.json") if os.path.lexists(LONG/"issuing.json") else None
    if issuing is not None:                                  # the live program asks the same of the last one when it starts
        run = json.loads(issuing)["run"]
        need(run in runs and issuing == read(LONG/"runs"/run/"submit-intent.json") and json.loads(read(LONG/"runs"/run/"gate-restored.json"))["sha256"] == OPEN, "有一张长票正在提交", Later)
    return {"active": digest(active), "issuing": issuing and digest(issuing), "runs": runs}


def facts(prod, seen, contract):
    """What has to be the same at the end: the queue's own counts since it started, its last finished job, and every run folder and journal entry."""
    sup = prod.supervisor; empty(sup); long = tickets(contract, sup, seen["nodeb"]["long_empty"]); undeveloped(sup)
    ad = sup.rows("condor_status", ["-schedd"], "Name DaemonStartTime JobsSubmitted JobsStarted JobsCompleted TotalJobAds")
    need(len(ad) == 1, "调度队列应该正好一个")
    past = subprocess.run([*sup.submit_exec, "/usr/bin/condor_history", "-limit", "1", "-af", "GlobalJobId", "NumJobStarts", "JobStatus"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    need(past.returncode == 0, "历史读不出，退出码 %d" % past.returncode)
    need(all(type(seen[site]["runs"]) is list for site in SITES), "有一端的运行目录读不到")
    need(long is None or type(seen["nodeb"]["long_runs"]) is list, "NODEB 的长票运行目录读不到")
    return {"queue": ad[0], "last_job": past.stdout.decode().split(), "submit": sup.p["submit_container_id"], "runs": {site: seen[site]["runs"] for site in SITES},
            "long": long, "long_runs": seen["nodeb"]["long_runs"], "journal": sorted(os.listdir(SUP/"journal")), "ready": sorted(os.listdir(SUP/"ready"))}


INSIDE = "import os\nfor p in os.listdir('/proc'):\n    if p.isdigit() and int(p) != os.getpid():\n        try:\n            print(p, open('/proc/'+p+'/comm').read().strip())\n        except (FileNotFoundError, ProcessLookupError):\n            pass\n"


def quiet(prod, sites=SITES):
    """From inside both execution containers: the resident programs are there, and nothing else is but the program that the container was started with. This needs no identity, so it also holds when the old one is over."""
    for site in sites:
        for turn in range(3):                               # the resident programs start short helpers of their own now and then
            seen = [line.split(" ", 1) for line in prod.ep_exec(site, "/usr/bin/python3", "-IBS", "-c", INSIDE).stdout.decode().splitlines()]
            need({"condor_master", "condor_startd"} <= {name for _, name in seen}, site+" 的执行容器里看不到常驻进程")
            if {name for pid, name in seen if pid != "1"} <= RESIDENT:
                break
            time.sleep(1)
        else:
            raise Later(site+" 的执行容器里还有别的进程在跑")


EFFECT = '''import json, re, subprocess, sys
def ask(tool, *more, given=""):
    return subprocess.run(["/usr/bin/"+tool, *more], input=given.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=6, check=True).stdout.decode("ascii")
place = open(ask("condor_config_val", "STARTD_ADDRESS_FILE").strip()).readline().strip(); own = ask("condor_config_val", "-address", place, "NUM_SLOTS", "FULL_HOSTNAME").splitlines()
names = sys.argv[1].split()+(sys.argv[2].split() if own[0] == "3" else [])          # a field that a station does not have cannot be asked for
ads = ask("condor_status", "-direct", place, "-long")          # the slots are asked about once. All that is said of them below is read from this one answer
start = ask("condor_config_val", "-address", place, "START").strip()
def each(text):
    return [{key.lower(): value for key, value in (line.split(" = ", 1) for line in ad.splitlines() if " = " in line)} for ad in text.strip().split("\\n\\n")]
plain, = each(ask("condor_status", "-ads", "/dev/stdin", "-long", given='MyType = "Machine"\\nName = "approved"\\nStart = %s\\n' % start))    # the same words in the spelling that slots answer in
print(json.dumps({"start": start, "plain": plain["start"], "starts": [ad.get("start") for ad in each(ads)], "set": ask("condor_config_val", "-address", place, *names).splitlines(), "own": own,
                  "names": re.findall('(?m)^Name = "([^"]*)"$', ads), "slots": [row.split("\\t") for row in ask("condor_status", "-ads", "/dev/stdin", "-af:t", "Name", "State", "Activity", "Start", *names, given=ads).splitlines()],
                  "gates": sorted({name.lower() for name in re.findall("(?mi)^(@@NAMESPACE@@[a-z0-9]*(?:admission|until)) = ", ads)})}))
'''


def approved():
    return json.loads((HERE/"starts.json").read_bytes())                                  # digests of every START text that was approved for a station, whichever of them is in use


def named(sup, site):
    return type(sup).station.__globals__["SITES"][site][1]          # the name that the live program knows this station by


def shut(prod, sites=SITES):
    """What the running stations go by, whatever their files say. It is asked inside the container and answered by its file system identity, so it also holds when the old identity is over. No answer is a no."""
    for site in sites:
        FEWER.discard(site)
        fields, third = (dict(line.split(" = ") for text in texts for line in text.splitlines()) for texts in ((*GATES[site].values(), BUILT_IN[site]), THIRD[site].values()))
        row = json.loads(prod.ep_exec(site, "/usr/bin/python3", "-IBS", "-c", EFFECT, " ".join(fields), " ".join(third)).stdout)
        fields.update(third if row["own"][:1] == ["3"] else {})
        need(row["set"] == list(fields.values()), site+" 正在用的闸门不是全关")
        machine = named(prod.supervisor, site)
        need(len(row["own"]) == 2 and re.fullmatch("[1-9]", row["own"][0]) and row["own"][1] == machine, site+" 的执行服务说不出自己配了几个槽位，或者名字不对")
        due = ["slot%d@%s" % (number, machine) for number in range(1, int(row["own"][0])+1)]                  # from its configuration and the live program, not from the slots
        for names in (row["names"], [slot[0] for slot in row["slots"]]):
            need(sorted(names) == due, "%s 报回来的槽位和它自己配置的对不上：应有 %d 个，报回 %d 个，其中不同的 %d 个，不认得的 %d 个" % (site, len(due), len(names), len(set(names)), len(set(names)-set(due))))
        need(all(slot[1:3] == ["Unclaimed", "Idle"] for slot in row["slots"]), site+" 有槽位不空闲", Later)
        need("sha256:"+digest(row["start"].encode()) in approved()[site], site+" 正在用的 START 不是批准过的原文")          # what it would say to a real job. An evaluated START says nothing of that while there is no job
        need(len(row["starts"]) == len(due) and row["plain"] and all(text == row["plain"] for text in row["starts"]), site+" 有槽位的 START 和批准的原文不一样")
        need(all(slot[3:] == ["false", *(value.lower() for value in fields.values())] for slot in row["slots"]), site+" 有槽位报的闸门不是全关")
        need(set(row["gates"]) <= {name.lower() for name in fields}, site+" 有这个工具不认得的闸门字段")
        if len(due) < 3:
            FEWER.add(site)


def idle(sup, sites=SITES):
    """What the stations say of themselves. It needs an identity in force."""
    for site in sites:
        slot = sup.station(site)
        need((slot["state"], slot["activity"], slot["admission_open"]) == ("Unclaimed", "Idle", False), site+" 不空闲", Later)
    return True


def back(sup, say):
    """Wait until both stations are there again and idle. Every 30 seconds it is said which one is missing."""
    began = said = time.monotonic()
    while True:
        away = []
        for site in SITES:
            try:
                idle(sup, (site,))
            except Exception:
                away.append(site)
        now = time.monotonic(); names = "、".join(away)
        if not away:
            return
        need(now-began < BACK, "等了 %d 秒，还差 %s" % (now-began, names))
        if now-said >= 30:
            say("还差 %s，已等 %d 秒，最多等 %d 秒" % (names, now-began, BACK)); said = now
        time.sleep(2)


def unticketed(prod, law):
    """The renewal program itself asks this when it starts, where it knows long tickets."""
    carry = sys.modules.get("long_carry")
    return carry is None or not os.path.lexists(LONG) or carry.inspect(prod.supervisor, law["locator_until"])["phase"] in ("idle", "retired")


def dated(prod, hot):
    """The files that get the new limit once both ends are switched over: they can be read, and they are of the queue that answers."""
    rows = [json.loads(read(path)) for path in (SUP/"plan.json", hot.LEGACY/"live-policy.json", SUP/"OPEN.json") if path.name != "OPEN.json" or os.path.lexists(path)]
    need(rows[0]["submit_container_id"] == rows[1]["submit_id"] == prod.supervisor.p["submit_container_id"], "要改期限的几份文件登记的不是同一个队列")


def undeveloped(sup):
    """Development tickets, where the live program keeps books of them: none that still has to be carried over or closed. That none is running is asked of the queue and of every slot, not of these books."""
    dev = sys.modules.get("dev_hooks")
    if dev is not None and dev._control is not None:
        try:
            left = dev.refs(sup, "anchor"), dev.bindings()
        except Exception as error:
            raise Later("开发票的账现在读不到："+safe(error)) from None
        need(not any(left), "有开发票在跑或没收尾", Later)


def open_gate(prod, fence):
    gate = fence.NativeGate(prod, int(time.time())+60)
    need(gate.path.read_bytes() == gate.entry["N"].OPEN, "原生提交门现在不是平时开着的样子，冷启动不会去开它")


def health(names=CHECKS):
    """Which of these are red. Its own exit and all expected names have to be right as well."""
    done = subprocess.run(["/usr/bin/python3", "-IBS", str(HEALTH), "--read-only"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
    need(done.returncode == 0, "健康检查自己没跑成，退出码 %d" % done.returncode)
    checks = json.loads(done.stdout)["checks"]
    need(set(checks) >= CHECKS and all(type(value) is bool for value in checks.values()), "健康检查的项目不齐")
    return sorted(name for name, good in checks.items() if not good and (name in names or name not in CHECKS))


def green(names=CHECKS):
    red = health(names); need(not red, "红的是 "+"、".join(red)); return True


def whole(seen, q, batch, until):
    """Both ends have loaded this one batch and accept no other. Looking has checked the four relays against the record."""
    for site, row in seen.items():
        epochs, loaded = row["pointer"]["epochs"], row["loaded"]
        need(row["locator_end"] == q["return_by"] and row["pointer"]["active"] == batch and [e["batch"] for e in epochs] == [batch] and epochs[0]["transport_not_after"] == until-60, site+" 选中的不是只有新批，或期限不对")
        need(loaded["active"] == batch and loaded["accepted"] == [batch] and loaded["pointer_sha256"] == row["pointer_file"] and loaded["pid"] == q["tls_pids"][site] and 0 <= row["observed_at"]-loaded["at"] <= 70, site+" 的中继载入的不是只有新批")


# ---- before anything is changed

class Survey:
    """run stops at the first no. check goes on and lists them all."""
    def __init__(self, every):
        self.every, self.no, self.count = every, [], 0

    def ask(self, words, call, *of):
        if any(one is None for one in of):
            print("  略过  %s（上面有一项没过）" % words); return None
        self.count += 1
        try:
            got = call()
        except Exception as error:
            if not self.every:
                raise
            self.no.append(isinstance(error, Later)); print("%s  %s：%s" % ("  等等" if self.no[-1] else "  不行", words, safe(error))); return None
        if self.every:
            print("  通过  "+words)
        return True if got is None else got


def survey(ask):
    """Every question, and not one change. Asked again in part once the pause stands."""
    s = types.SimpleNamespace(raw=None)
    ask("续期程序的启动项", locate)
    s.program = ask("续期程序的代码", program)
    if s.program is None:
        return s
    order, w, hot, rebind, contract, fence = s.program
    s.last = ask("现行批次", newest)
    law = ask("运行登记", lambda: relays(order, json.loads(read(RUNTIME)))); s.law = law
    ask("登记和现场是同一套", lambda: lineage(order, law, contract), law)
    ask("没有停止标记", fences)
    ask("没有失败或停在半路的续期", lambda: untorn(s.last), s.last)
    s.half = ask("查过有没有签到一半的新批", lambda: unswitched(s.last) or None, s.last)
    s.raw = ask("没有别人立的暂停", lambda: leftover(s.last) or b"", s.last)
    def missed():
        gone(); need(s.raw or time.time() > s.last["renew_at"], "还没错过续期，最后一次机会在 "+clock(s.last["renew_at"]), Later)
    ask("续期已经错过，续期程序已经撤下", missed, s.last, s.raw)
    s.new = ask("续期程序的下一个编号", free)
    s.q = law and {"end": int(time.time())+90, "code": law["code"], "return_by": law["locator_until"], "gateway_pids": law["gateway_pids"], "tls_pids": law["tls_pids"], "runs": RUNS}
    s.seen = ask("NODEB 能登录，两端中继是登记的那四个，运行目录读得到", lambda: ends("look", s.q, contract), law)
    if isinstance(s.half, dict):
        print("  注意  签到一半的新批："+"；".join("%s %s" % one for one in s.half.items()))
        ask("两端登记和载入的都没有那一批，可以另签", lambda: untaken(s.half, s.seen), s.seen)
    s.prod = ask("监督器和队列读得到", lambda: production(w, {"go": order["go"], "not_after": int(time.time())+120, "ep_containers": order["ep_containers"]}, s.last["batch"], {}, BATCHES, int(time.time())+1800)[1], law, s.last)
    ask("续期程序的送身份和恢复函数都在", lambda: hot.check_native_recovery(s.prod), s.prod)
    s.before = ask("队列是空的，没有在途的票，历史读得到", lambda: facts(s.prod, s.seen, contract), s.prod, s.seen)
    ask("两站的执行容器里没有作业", lambda: quiet(s.prod), s.prod)
    ask("两站正在用的闸门是全关", lambda: shut(s.prod), s.prod)
    if s.last and not (s.raw and rooms(s.raw)) and time.time() < s.last["transport_stop"]:   # later, or half switched over, no station can say anything
        ask("两站自己也报空闲", lambda: idle(s.prod.supervisor), s.prod)
        ask("续期程序认得长票那一侧现在的样子", lambda: need(unticketed(s.prod, law), "它说有一张长票没完", Later), s.prod, law)
    ask("要改期限的几份文件读得到，是同一个队列的", lambda: dated(s.prod, hot), s.prod)
    ask("启动项换得到新编号", lambda: moved(s.new) and None, s.new)
    ask("原生提交门是平时的样子", lambda: open_gate(s.prod, fence), s.prod)
    for site in SITES:
        ask(site+" 的闸门文件和批准的关门原文一字不差，broker 是登记的那一个", lambda: broker(site, "b000000", int(time.time())+2900, law, True, rebind, contract), law)
    ask("健康检查读得出七项", lambda: health() and None)
    return s


# ---- a run that was cut off while it handed over

def handover(found):
    """What a run of this tool left that was killed once the new renewal program was loaded, or None if it is not that. Four things have to agree, otherwise nobody guesses:
    the papers of that run, the bytes of its pause, what launchd really runs, and the batch on record and loaded at both ends."""
    order, _, _, _, contract, _ = found; go = order["go"]; room = RETRY/("a2-cold-"+go)
    if not (room/"batch.json").is_file() or os.path.lexists(room/"done.json") or agent() is None:
        return None
    def fit(good, words):
        need(good, "冷启动 %s 交接时断了，现场又对不上：%s。什么都没动，先找管家" % (go, words), Unsure)
    try:
        papers, raw, last = json.loads(read(room/"batch.json")), read(room/"pause.json"), newest(); now, pause = agent(), stands(raw, room)
        if pause == "lifted" and last["batch"] != papers["batch"] and last.get("go") == go:
            return None                                      # the program has renewed by itself since, so that run came to its end
        fit(pause != "unsure", "它立的暂停不见了、被换过或读不出")
        fit(now and now[0] and now[1] == OLD.name and not os.path.lexists(OLD/("release/continuity/window-"+go)/"FAILED.json"), "launchd 里跑的不是它装上的 %s，或者它自己记了失败" % OLD.name)
        fit((last["batch"], last.get("go"), last["common_not_after"]) == (papers["batch"], go, papers["until"]) and read(room/"after.json") == read(room/"before.json"), "登记的批次 %s 不是它换上的 %s" % (last["batch"], papers["batch"]))
        if time.time() > last["renew_at"]-5:
            fit(pause == "lifted", "已经到了自动续期的时刻，暂停还在")
            raise Later("正赶上自动续期，过几分钟再看")
        law = relays(order, json.loads(read(RUNTIME))); lineage(order, law, contract)
        q = {"end": int(time.time())+90, "code": law["code"], "return_by": law["locator_until"], "gateway_pids": law["gateway_pids"], "tls_pids": law["tls_pids"], "runs": RUNS}
        seen = ends("look", q, contract); whole(seen, q, papers["batch"], papers["until"])
    except (Unsure, Later):
        raise
    except Exception as error:
        fit(False, safe(error))
    return types.SimpleNamespace(go=go, room=room, raw=raw, paused=pause == "ours", batch=papers["batch"], until=papers["until"], lease=papers["lease"], due=last["renew_at"], law=law, seen=seen,
                                 words="冷启动 %s 交接时断了：新批 %s 已经在用，续期程序 %s 已经加载，%s" % (go, papers["batch"], OLD.name, "暂停还没撤，入口一直关着" if pause == "ours" else "暂停已经撤了，入口开着，只差最后核验"))


def unmoved(found, left):
    """Nothing has moved since that run was cut off. These are the questions of its own end."""
    order, w, _, rebind, contract, fence = found
    try:
        fences(); prod = production(w, {"go": order["go"], "not_after": int(time.time())+120, "ep_containers": order["ep_containers"]}, left.batch, {}, BATCHES, left.lease)[1]
        need(encode(facts(prod, left.seen, contract)) == read(left.room/"before.json"), "队列、历史或运行目录变了")
        quiet(prod); shut(prod); idle(prod.supervisor); open_gate(prod, fence); need(unticketed(prod, left.law), "长票那一侧没回来")
        for site in SITES:
            broker(site, "b000000", int(time.time())+2900, left.law, True, rebind, contract)
    except Exception as error:
        raise Unsure("断下以后现场变了，或者读不出："+safe(error)) from None


# ---- the run

def standing():
    """What is really there now, for the one who reads the failure. Each part is read by itself: one that does not answer does not hide the others."""
    def pause():
        if not os.path.lexists(PAUSE):
            return "没有暂停"
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            raw = PAUSE.read_bytes(); go = re.fullmatch("msg_[0-9a-f]{12}", json.loads(raw)["go"])[0]
            if raw in [read(room/"pause.json") for room in rooms(raw)]:      # to the byte, not only by its looks
                return "暂停还在，是冷启动 %s 立的" % go if (RETRY/("a2-cold-"+go)).is_dir() else "暂停还在，是安装 %s 立的，冷启动接过来了" % go
        return "有暂停，归属不明"
    def loaded():
        now = agent(); return "续期程序没加载" if now is None else "续期程序 %s 加载着，进程 %d" % (now[1], now[0])
    def batch():
        last = newest(); return "登记的批次 %s，到期 %s" % (last["batch"], clock(last["common_not_after"]))
    def stops():
        there = [path.parent.name+"/"+path.name for path in FENCES if os.path.lexists(path)]; return "停止标记 "+"、".join(there) if there else "没有停止标记"
    out = []
    for name, part in (("暂停", pause), ("续期程序", loaded), ("批次", batch), ("停止标记", stops)):
        try:
            out.append(part())
        except Exception:
            out.append(name+"读不出")
    return "现在："+"；".join(out)


def successor(new, go, batch, runtime, order):
    """The same renewal program under the next number, with the new batch as its anchor."""
    temp = new.with_name("."+new.name+"."+go); need(not os.path.lexists(new), "编号被占了："+new.name)
    shutil.copytree(OLD, temp, ignore=shutil.ignore_patterns(*OWN)); os.rename(temp, new)
    need(listing(new) == listing(OLD) and seals(new) == order["code_sha256"], "复制出来的续期程序和原来的不一样")
    swap(new/"release/continuity/authority.json", encode({**order, "go": go, "not_before": int(time.time()), "anchor_batch": batch,
         "anchor_activation_sha256": digest((BATCHES/batch/"activation.json").read_bytes()), "a2_hot_runtime_sha256": digest(runtime)}))


def listing(base):
    """The digest of every file of a renewal program, by its name."""
    names = [path.relative_to(base) for path in base.rglob("*") if not path.is_dir()]
    return {str(name): digest((base/name).read_bytes()) for name in names if not any(fnmatch(part, own) for part in name.parts for own in OWN)}


def moved(new):
    """The agent's file with the new program in the place of the old one."""
    def change(value):
        if isinstance(value, dict):
            return {key: change(one) for key, one in value.items()}
        return [change(one) for one in value] if isinstance(value, list) else value.replace(str(OLD)+"/", str(new)+"/") if isinstance(value, str) else value
    text = plistlib.dumps(change(plistlib.loads(PLIST.read_bytes())))
    need(str(new).encode() in text and str(OLD).encode()+b"/" not in text, "启动项换不到新编号")
    return text


def run(go):
    begun = time.time(); doing = "核对"; held = contextlib.ExitStack(); stood = kept = False; at = 1; raw = new = room = None
    def note(words, following):
        nonlocal doing
        print("%5.1f 秒  %s" % (time.time()-begun, words), flush=True); doing = following
    def guard():
        """Before every step: the pause is the one we stand behind, and nobody has set a STOP."""
        still(raw); fences()
    def taking_over():
        """The new renewal program is loaded: it has to say so itself, stay the same process, and the entry is opened last of all."""
        nonlocal at
        mark = new/("release/continuity/window-"+room.name[8:])
        def taken():
            need(not os.path.lexists(mark/"FAILED.json"), "它自己记了失败")
            now = agent(); return (mark/"resident-controller-started.json").is_file() and now and now[0] and now[1] == new.name and now
        keeper = patiently(90, "新的续期程序没有接手", taken); note("续期程序已接手，进程 %d" % keeper[0], "核对健康")
        patiently(150, "常驻部分没有全绿", lambda: green({"controller", "scheduler", *SITES}))
        need(agent() == keeper, "接手的续期程序不在了，或换了进程"); fences()
        lift(raw, room); at = 4; note("暂停已撤，入口放开", "最后核验")
        return keeper
    def closing(keeper):
        patiently(120, "七项没有全绿", green); need(agent() == keeper, "接手的续期程序没在跑，%s 到期前没人续期，入口会断" % clock(end_at))
        swap(room/"done.json", encode({"at": int(time.time()), "go": go, "pid": keeper[0]})); note("七项健康全绿", "")
        after = json.loads(read(room/"after.json")); last = after["last_job"]
        def told():
            row = json.loads(read(new/("release/continuity/window-"+room.name[8:])/"status.json")); need(row["batch"] == batch and type(row["next_attempt"]) is int, "说的不是新批"); return clock(row["next_attempt"])
        try:
            upcoming = patiently(30, "续期程序还没报", told)
        except Exception:                                    # it runs and all is green. Only this line is missing
            upcoming = "续期程序还没报，过一会儿看 bind_release.py running 的 next_attempt"
        print("新批号 %s，到期 %s\n下次续期 %s\n续期程序 %s\n原生队列 %s\n历史 %s" % (batch, clock(end_at), upcoming, new.name, json.dumps(after["queue"], sort_keys=True), "最后一个作业 %s，启动 %s 次" % tuple(last[:2]) if len(last) == 3 else "是空的"))
        return 0
    try:
        locate(); found = program(); w = found[1]; left = handover(found)
        need(not os.path.lexists(RETRY/("a2-cold-"+go)), "放行号 %s 用过了，换一个新的" % go)
        if left is not None:                                 # only what that run had not come to
            (RETRY/("a2-cold-"+go)).mkdir(mode=0o700); swap(RETRY/("a2-cold-"+go)/"finishes.json", encode({"finishes": left.go, "at": int(begun)}))
            room, raw, new, batch, end_at, kept, stood, at = left.room, left.raw, OLD, left.batch, left.until, True, True, 3 if left.paused else 4
            note(left.words, "续期程序接手" if left.paused else "最后核验")
            if not left.paused:
                return closing(agent())
            with held:
                until = time.monotonic()+12
                for path in LOCKS[:3]:                       # the fourth is the one that the renewal program itself needs
                    held.callback(os.close, lock(path, until))
                need(time.time() < left.due-300, "离自动续期不到 5 分钟，来不及补完")
                unmoved(found, left); note("断下以后现场没有变", "续期程序接手"); keeper = taking_over()
            return closing(keeper)
        gone()
        with held:
            until = time.monotonic()+12
            for path in LOCKS:
                fd = lock(path, until); held.callback(os.close, fd)
            queue_lock = fd                                 # the last of them. The renewal program takes it itself when it starts
            with w["single_operator"]("rotation-window"):   # it holds this one for as long as it runs
                looked = Survey(False); s = survey(looked.ask); order, w, hot, rebind, contract, fence = s.program; law = s.law; new = s.new
                room = RETRY/("a2-cold-"+go); kept = bool(s.raw)
                note("%d 项都核过了，现役还什么都没动" % looked.count, "立暂停")
                room.mkdir(mode=0o700); raw = s.raw or encode({"schema": SCHEMA, "reason": "cold-renewal", "go": go, "anchor": s.last["batch"], "at": int(begun)})
                if TAKE is not None:
                    swap(room/"anchor.json", encode({"anchor": s.last["batch"]}))
                swap(room/"pause.json", raw)
                if not s.raw:
                    claim(raw)
                stood = True; need(facts(s.prod, s.seen, contract) == s.before, "立暂停的时候队列变了")
                due = int(time.time()); batch = w["batch_name"](due); where = BATCHES/batch; need(not os.path.lexists(where), "批号被占了："+batch)
                note("接过安装程序立的暂停" if TAKE is not None else "接着用上次留下的暂停" if s.raw else "暂停已立", "签新批"); guard()
                w["stage"](where, {**order, "go": go, "not_after": w["INFRASTRUCTURE_CEILING"]}, s.last["batch"], due)
                _, release, review, pair, ready, _ = w["controller"]()["staged"](batch); end_at = ready["common_not_after"]; lease = end_at-SHORT
                limit = int(time.time())+WHOLE
                prod = production(w, {"go": go, "not_after": limit, "ep_containers": order["ep_containers"]}, batch, release, where, lease)[1]
                hot.check_native_recovery(prod); swap(room/"before.json", encode(s.before)); swap(room/"batch.json", encode({"batch": batch, "lease": lease, "until": end_at}))
                note("新批 %s 已签，到期 %s" % (batch, clock(end_at)), "两端中继换到新批")
                q = {**s.q, "end": limit, "batch": batch, "pair": pair, "issued_at": release["not_before"], "transport_end": end_at-60}
                with w["single_operator"]("native"), w["single_operator"]("tls"):
                    guard(); at = 3
                    for site, row in ends("select", q, contract).items():
                        swap(room/("pointer-"+site+".json"), encode(row))
                    hot.await_contexts(q, batch, [batch]); note("两端中继已换到新批", "送新身份进两站"); guard()
                    hot.deliver_native(prod, batch, release, review, where)
                    swap(room/"native.json", encode(patiently(60, "两站还不认新身份", lambda: hot.native_permissions(prod)))); note("两站新身份已认", "等两站回来")
                    back(prod.supervisor, lambda words: note(words, doing)); note("两站在，空闲", "两端 broker 换代")
                    pids = {}
                    for site in reversed(SITES):
                        guard(); row = broker(site, batch, lease, law, False, rebind, contract); swap(room/("broker-"+site+".json"), encode(row)); pids[site] = row["pid"]
                    note("两端 broker 已起，到 "+clock(lease), "登记新批和新期限"); guard()
                    runtime = encode({**law, "short_broker_pids": pids})
                    for name, path in (("hot-runtime.json", RUNTIME), ("plan.json", SUP/"plan.json"), ("OPEN.json", SUP/"OPEN.json"), ("live-policy.json", hot.LEGACY/"live-policy.json")):
                        if os.path.lexists(path):
                            swap(room/("prior-"+name), read(path))
                    swap(room/"hot-runtime.json", runtime); swap(RUNTIME, runtime)
                    plan = hot.update_supervisor_plan(prod, lease, True); hot.put(SUP/"plan.json", plan, replace=True)
                    hot.put_whole(where/"activation.json", {"generation": contract.GENERATION, "change_ref": contract.CHANGE, "go": go, "batch": batch, "common_not_after": end_at, "renew_at": end_at-1200,
                                                            "transport_stop": end_at-60, "activated_at": int(time.time()), "hot": True})
                successor(new, go, batch, runtime, order); note("期限和新批已登记，续期程序 "+new.name, "核对两端和队列")
                patiently(60, "长票那一侧还没回来", lambda: unticketed(prod, law))
                def same():
                    seen = ends("look", q, contract); whole(seen, q, batch, end_at); shut(prod); return facts(prod, seen, contract)
                after = patiently(40, "两端或队列还不对", same); swap(room/"after.json", encode(after)); need(after == s.before, "队列、历史或运行目录和开始时不同，看 before.json 和 after.json")
                note("两端只认新批；队列、历史、运行目录和开始时一样", "续期程序接手")
            guard(); swap(room/"agent.plist", PLIST.read_bytes()); fcntl.flock(queue_lock, fcntl.LOCK_UN)
            agent_on(moved(new)); keeper = taking_over()
        return closing(keeper)
    except (Exception, KeyboardInterrupt) as error:
        words, more, code = safe(error), [], at
        now = stands(raw, room) if raw is not None and at != 4 else None          # what is there counts, not how far we think we came
        if now == "ours" and at == 1 and not kept:
            try:
                lift(raw, room); more.append("刚立的暂停已撤")
            except Exception as second:
                more.append("刚立的暂停没撤掉："+safe(second))
            now = stands(raw, room); code = {"lifted": 1, "ours": 3, "unsure": 5}[now]
        elif now == "lifted" and at == 3:                                          # it is only taken away once all is handed over
            code = 4
        elif now == "unsure" and (stood or at == 3) or isinstance(error, Unsure) and at != 4:
            code = 5
        try:
            if code == 3 and new is not None and (agent() or (0, ""))[1] == new.name:
                agent_off(); more.append("新的续期程序没接稳，已撤下")
        except Exception as second:
            more.append("新的续期程序没撤下来："+safe(second))
        if room is not None and room.is_dir():
            with contextlib.suppress(Exception):
                swap(room/"failed.json", encode({"at": int(time.time()), "code": code, "step": doing, "kind": type(error).__name__, "where": [[f.filename, f.lineno] for f in traceback.extract_tb(error.__traceback__)]}))
        print("%s停在「%s」：%s" % ({1: "没有开始，现役什么都没换。", 3: "停在半路，入口关着，作业和数据没动。", 4: "入口已经放开，但最后核验没过。",
                                 5: ("暂停还在，入口关着。" if now == "ours" else "入口可能开着。")+"不要直接重跑，先找管家。"+("这次还没换任何东西。" if at == 1 else "停在半路，后面的都没做。")}[code], doing, "；".join([words, *more])), file=sys.stderr)
        print(standing(), file=sys.stderr)
        return code


def check():
    left = None
    try:
        locate(); left = handover(program())
    except Unsure as error:
        print("%s\n%s" % (error, standing())); return 5
    except Exception:
        pass                                                 # the list below names it
    if left is not None:
        print("%s。\n%s\n%s" % (left.words, "%s 之前换一个放行号跑 run，它只补接手核对和撤暂停，不会再签" % clock(left.due-300) if left.paused else "换一个放行号跑 run，它只补最后核验，不会再签，也不会再换", standing()))
        return 6 if left.paused else 7
    asked = Survey(True); s = survey(asked.ask); last = getattr(s, "last", None)
    if last:
        print("续期程序 %s，现行批次 %s，续期时刻 %s，到期 %s\n要撤下续期程序，就从 %s 起试登录，在续期时刻之前撤成；过了续期时刻不要再撤" % (
            OLD.name, last["batch"], clock(last["renew_at"]), clock(last["common_not_after"]), clock(last["renew_at"]-90)))
    print(standing())
    if not asked.no:
        print("现在就能跑"); return 0
    if all(asked.no):
        print("工具认得现役这一版，只是现在不是时候：上面标“等等”的 %d 项" % len(asked.no)); return 2
    print("不能用。先查上面标“不行”的 %d 项" % asked.no.count(False)); return 1


def main(args):
    global TAKE
    TAKE = None
    if len(args) > 2 and args[-2] == "--pause-sha256":
        need(re.fullmatch("sha256:[0-9a-f]{64}", args[-1]), "--pause-sha256 后面要写 sha256: 加 64 位摘要")
        args, TAKE = args[:-2], args[-1]
    need(args == ["check"] or len(args) == 3 and args[:2] == ["run", "--go"] and re.fullmatch("msg_[0-9a-f]{12}", args[2]), __doc__)
    return check() if args == ["check"] else run(args[2])


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as error:
        print("没有开始，现役什么都没换："+safe(error), file=sys.stderr); sys.exit(1)
