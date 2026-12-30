"""总开关：测试期，还是已经交接。状态只有 Mac 上一份，只由这条命令写。"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from integration import sites
from integration.render import ROOT, Refuse, fill
from integration.resident import Plan, ask, check, digest, site_values, version

SCHEMA = "agent-infra.phase/1"
TRIAL, HANDED_OVER = "trial", "handed-over"
# 正在退回：不派任何新作业，名单里的也不派，等通用作业还完、Mac 上的开发平台重开了才算测试期。
# 不认识这个词的程序按「格式不对」处理，也就是测试期、名单当空的，正好什么都不派。
RETURNING = "returning"
STEP_SECONDS = 120
SSH = ("ssh", "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-o", "ConnectTimeout=10")
# 这一版没有开放交接。三条开放条件写在 integration/README.md「总开关」，都做完、主人同意后，随新版本改成 True。
HAND_OVER_OPEN = False


# 放行方和这条命令共用的那把锁在装到 Mac 上的这个文件里，这里用的是同一份
def configure(profile):
    global STATE, STEPS, phase_switch, DEV_PREFIXES
    STATE = Path(profile.values.get("PHASE_STATE", profile.root / "phase.json")).expanduser()
    STEPS = profile.path / "phase-steps.json"
    steps = sites.read_document(STEPS)
    prefixes = steps.get("dev_slot_key_prefixes", profile.manifest.get("dev_slot_key_prefixes"))
    if prefixes is None:
        prefixes = profile.values.get("DEV_SLOT_KEY_PREFIXES", "").split()
        if not prefixes:
            catalog = sites.read_document(profile.path / "resident/jobs/catalog.json")
            prefixes = sorted({team + "#" for lane in catalog.get("lanes", []) for team in lane["teams"]
                               if "dev-slot-" + team.lower() in profile.manifest.get("places", {})})
    if not isinstance(prefixes, list) or not all(isinstance(p, str) and p for p in prefixes):
        raise Refuse("dev_slot_key_prefixes 必须是前缀列表")
    DEV_PREFIXES = tuple(prefixes)
    path = profile.program("resident/shared/phase_switch.py")
    if path.is_file():
        spec = importlib.util.spec_from_file_location("phase_switch", path)
        phase_switch = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(phase_switch)
    else:
        phase_switch = None


configure(sites.current)


def valid(state):
    return (type(state) is dict and set(state) == {"schema", "phase", "allow", "changed_at", "go"}
            and state["schema"] == SCHEMA and state["phase"] in (TRIAL, HANDED_OVER, RETURNING)
            and type(state["allow"]) is list and all(type(key) is str and key for key in state["allow"])
            and type(state["changed_at"]) is int
            and (type(state["go"]) is str and state["go"] != "" if state["phase"] == HANDED_OVER else state["go"] is None))


def stored(path=None):
    """文件里写的状态；文件不在、读不出、格式不对都是 None。"""
    try:
        state = json.loads((path or STATE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return state if valid(state) else None


def read(path=None):
    """给别的程序用。读不到就当测试期，名单当空的。"""
    return stored(path) or {"schema": SCHEMA, "phase": TRIAL, "allow": [], "changed_at": 0, "go": None}


def write(phase, allow, go=None, version=None):
    # changed_at 是这一期的版本号，席位票和送给远端节点的副本都认它。换一次期变大一次，只改名单不变
    state = {"schema": SCHEMA, "phase": phase, "allow": allow, "changed_at": version or max(int(time.time()), read()["changed_at"] + 1), "go": go}
    draft = STATE.with_name(f".{STATE.name}.{os.getpid()}")
    with open(draft, "w", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(json.dumps(state, ensure_ascii=False) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    # 正好有作业在放行，就等它把放行意向写完，不到一秒
    try:
        with phase_switch.still(STATE, 30):
            os.replace(draft, STATE)
    except TimeoutError:
        draft.unlink()
        raise Refuse("有程序拿着 phase.lock 超过 30 秒没放，总开关没有改。看清是谁，再跑一次") from None


@contextmanager
def alone():
    """同一时刻只有一条命令在改。锁的是状态文件所在的目录，整条命令都拿着；放行作业的程序不碰它，它们用的是 phase_switch.still()。"""
    if not STATE.parent.is_dir():
        raise Refuse(f"没有这个目录：{STATE.parent}")
    folder = os.open(STATE.parent, os.O_RDONLY)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise Refuse("另一条命令正在改总开关，等它做完") from None
    finally:
        os.close(folder)


# ---- 主人的同意 ----

CONSENT = {"schema", "id", "action", "tag", "commit", "steps", "words", "said_at", "not_after"}


def consent(go, steps):
    """主人同意的那份记录，在状态文件旁边的 consents/ 里。每一项都对上才往下走，这里什么都不写。返回它的摘要。"""
    if not re.fullmatch(r"msg_[0-9a-f]{12}", go):
        raise Refuse("记录号要是主人同意的那条消息的号，形如 msg_ 加 12 位")
    path = STATE.parent / "consents" / f"{go}.json"
    try:
        with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
            info, raw = os.fstat(stream.fileno()), stream.read(1 << 16)
        row = json.loads(raw)
    except (OSError, ValueError):
        raise Refuse(f"没有主人的同意记录，或读不出：{path}") from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refuse("同意记录要是本人的普通文件，权限 0600 或 0400")
    if type(row) is not dict or set(row) != CONSENT or row["schema"] != "agent-infra.consent/1" or row["id"] != go:
        raise Refuse("同意记录的格式不对，或记录号和文件名不是同一个")
    if type(row["words"]) is not str or not row["words"].strip():
        raise Refuse("同意记录里没有主人的原话")
    if row["action"] != "hand-over" or row["steps"] != [step["id"] for step in steps]:
        raise Refuse("同意的范围不是这次交接要做的这几步：" + "、".join(step["id"] for step in steps))
    commit, tag = version()
    if tag is None or (row["tag"], row["commit"]) != (tag, commit):
        raise Refuse(f"同意的是 {row['tag']}，现在这份程序是 {tag or '没有打标签的提交'} {commit[:7]}")
    if not (type(row["said_at"]) is type(row["not_after"]) is int and row["said_at"] <= time.time() < row["not_after"]):
        raise Refuse("同意记录还没生效，或已经过期")
    if os.path.lexists(path.with_suffix(".used")):
        raise Refuse(f"{go} 已经用过了。没成功也算用过，再交接要主人重新同意")
    return digest(raw)


def installed(private):
    """同意的是标签，只核仓库这一份不够：线上可能还是不看总开关的旧程序。两端逐个文件和这份比，只读，有一处不同就拒绝。
    文件对了，常驻的程序还要是文件写下以后才起来的，不然内存里仍是旧的。"""
    plan = Plan(private, {})
    found, _ = check(plan, "release", [sites.current.local, "colima", sites.current.remote])
    odd = [line for lines in found.values() for line in lines]
    if odd:
        raise Refuse(f"两端线上装的不是这一版，或没读全，共 {len(odd)} 处，没有交接。先跑 python3 -m integration.resident check --against release 看清楚。第一处：{odd[0]}")
    odd = outdated(plan, json.loads(STEPS.read_text(encoding="utf-8"))["running"])
    if odd:
        raise Refuse("文件是这一版，在跑的程序不是，没有交接。重启它们再来：" + "；".join(odd))


def outdated(plan, programs):
    """常驻的程序里，比自己的文件起得早、该在跑却没跑、或看不清的。"""
    clock, odd = lambda at: time.strftime("%m-%d %H:%M:%S", time.gmtime(at)), []
    for host in (sites.current.local, sites.current.remote):
        mine = {plan.fill(one["unit"], "phase-steps.json 的 running"): one for one in programs if one["host"] == host}
        files = {name: [row["target"] for row in plan.rows if row["host"] == host and row["place"] in one["places"]] for name, one in mine.items()}
        try:
            seen = ask(host, started, plan.values, programs=files) if files else {}
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            odd.append(f"{host} 上在跑的程序看不清：{error}")
            continue
        for name, one in mine.items():
            if type(seen[name]) is str:
                odd.append(f"{host} {name} 停没停看不清：{seen[name]}")
            elif seen[name] is None:
                odd += [f"{host} {name} 没在跑"] if one["always"] else []
            elif seen[name][0] <= seen[name][1]:
                odd.append(f"{host} {name} {clock(seen[name][0])} UTC 起来，不晚于 {seen[name][2]}（{clock(seen[name][1])} 写下）")
    return odd


def started(programs):
    """{服务名: 在跑是 [起来的时刻, 它最后写下的那份文件的时刻, 哪一份]，系统明确说停着是 None，别的都是一句看不清的原因}。时刻都是整秒。
    也会整段发到远端节点上执行，只用标准库。"""
    import calendar, os, re, subprocess, sys, time
    mac, found = sys.platform == "darwin", {}
    for name, files in programs.items():
        ask = ["/bin/launchctl", "print", "gui/%d/%s" % (os.getuid(), name)] if mac else ["/usr/bin/systemctl", "--user", "show", name, "-p", "LoadState,ActiveState,MainPID"]
        try:
            told = subprocess.run(ask, capture_output=True, text=True, timeout=20, env={**os.environ, "XDG_RUNTIME_DIR": "/run/user/%d" % os.getuid()})
            said = dict(re.findall(r"(?m)^\t?(\w+) ?= ?(.+)$", told.stdout))
            if mac:
                none = 'Could not find service "%s" in domain for user gui: %d' % (name, os.getuid())        # 没有载入这个名字：退出 113，原话点名是它
                state = (said.get("state") if told.returncode == 0 and told.stdout.startswith(ask[-1] + " = {\n") else
                         "not running" if (told.returncode, told.stdout) == (113, "") and none in told.stderr.splitlines() else None)
                pid = said.get("pid", "0")
            else:
                state = {(0, "loaded", "active"): "running", (0, "loaded", "inactive"): "not running"}.get((told.returncode, said.get("LoadState"), said.get("ActiveState")))
                pid = said.get("MainPID")
            if (state, pid) == ("not running", "0"):
                found[name] = None
                continue
            if state != "running" or not re.fullmatch("[1-9][0-9]*", pid or ""):
                found[name] = "%s 退出 %d，回答是 %s" % (ask[0], told.returncode, " ".join((told.stderr or told.stdout).split())[:120] or "空的")
                continue
            at = subprocess.run(["/bin/ps", "-p", pid, "-o", "lstart="], capture_output=True, text=True, timeout=20, env={"LC_ALL": "C", "TZ": "UTC"})
            if at.returncode or not at.stdout.strip():
                found[name] = "进程 %s 看着看着就没了，或 ps 没有回答" % pid
                continue
            when, last = max((os.stat(path).st_mtime, path) for path in files)
            found[name] = [calendar.timegm(time.strptime(" ".join(at.stdout.split()), "%a %b %d %H:%M:%S %Y")), int(when), last]
        except (OSError, ValueError, subprocess.SubprocessError) as why:
            found[name] = "%s：%s" % (type(why).__name__, str(why)[:120])
    return found


def spend(go, checked):
    """做第一步之前先记下用掉了。两条命令同时来，只有一条记得上。"""
    path = STATE.parent / "consents" / f"{go}.used"
    with open(path, "x", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o400)) as stream:
        stream.write(json.dumps({"id": go, "sha256": checked, "at": int(time.time())}) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    folder = os.open(path.parent, os.O_RDONLY)
    os.fsync(folder)
    os.close(folder)


# ---- 交接要连带做的事 ----

def load_steps(private):
    """先把每一步都检查、填好，再开始做第一步。"""
    listed = json.loads(STEPS.read_text(encoding="utf-8"))
    values = site_values(sites.current.path, private)
    ready = []
    for step in sorted(listed["steps"], key=lambda one: one["order"]):
        name = step["id"]
        if set(step) != {"id", "host", "order", "hand_over", "back", "verify"} or step["host"] not in (sites.current.local, sites.current.remote):
            raise Refuse(f"phase-steps.json 里 {name} 这一步写得不对")
        commands = {}
        for part in ("hand_over", "back", "verify"):
            if type(step[part]) is not list or not step[part] or not all(type(word) is str for word in step[part]):
                raise Refuse(f"{name} 的 {part} 要写成一条命令")
            commands[part] = [sites.current.command_path(fill(word, values, f"{name} 的 {part}")) for word in step[part]]
        if step["host"] == sites.current.remote and not values.get(sites.current.ssh_key):
            raise Refuse(f"{name} 要在远端节点上做，请给 --private 私有文件")
        commands.update(id=name, ssh=values.get(sites.current.ssh_key) if step["host"] == sites.current.remote else None)
        ready.append(commands)
    if len({step["id"] for step in ready}) != len(ready):
        raise Refuse("phase-steps.json 里有重复的编号")
    words = [sites.current.command_path(fill(word, values, "phase-steps.json 的 tell")) for word in listed.get("tell", [])]
    return ready, {"id": "把总开关告诉远端节点", "ssh": None, "tell": words}


def run(step, part):
    """成了返回空，不成返回原因。"""
    command = step[part]
    if step["ssh"]:
        command = [*SSH, step["ssh"], shlex.join(command)]
    try:
        done = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=STEP_SECONDS)
    except subprocess.TimeoutExpired:
        return f"{step['id']} 的 {part} 超过 {STEP_SECONDS} 秒没做完"
    except OSError as error:
        return f"{step['id']} 的 {part} 没跑起来：{error}"
    if done.returncode:
        words = (done.stderr.strip() or done.stdout.strip()).splitlines()
        return f"{step['id']} 的 {part} 没成，退出码 {done.returncode}" + (f"：{words[-1]}" if words else "")
    return ""


def undo(steps):
    """倒着退，一步退不回也接着退后面的。"""
    return [failed for failed in (run(step, "back") for step in reversed(steps)) if failed]


def tell(teller):
    """远端节点 看不到这份状态，每次写完都送一份副本过去，那边的看门程序只认它。送不到也不要紧：Mac 开发位的程序接着送，远端节点 没收到就当没交接。"""
    return run(teller, "tell") if teller["tell"] else ""


def hand_over(go, private):
    if not HAND_OVER_OPEN:
        raise Refuse("这一版没有开放交接，开放的条件做完、主人同意后随新版本开放")
    state = stored()
    if state is None:
        raise Refuse("总开关的文件不在或读不出，先跑 back-to-trial")
    if state["phase"] == RETURNING:
        raise Refuse("正在退回，先把 back-to-trial 跑完")
    steps, teller = load_steps(private)
    if state["phase"] == HANDED_OVER:
        print(f"已经是交接状态，记录号 {state['go']}，没有再做一遍")
        return told(teller)
    checked, tried, failed = consent(go, steps), [], ""
    installed(private)
    unheard = tell(teller)              #远端节点收到「现在还是测试期」，就把上一次交接留下的开位请求都忘掉
    if unheard:
        raise Refuse(sites.current.remote.upper() + " 没有收下总开关现在的状态，没有交接，同意记录没有用掉：" + unheard)
    signals = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
    for name in signals:
        signal.signal(name, lambda number, frame: sys.exit(128 + number))
    spend(go, checked)
    try:
        for step in steps:
            tried.append(step)
            failed = run(step, "hand_over") or run(step, "verify")
            if failed:
                break
        else:
            write(HANDED_OVER, state["allow"], go)
    except BaseException:              # 中途被打断也要退，不能停在一半；状态已经写成交接的，就是做完了
        for name in signals:
            signal.signal(name, signal.SIG_IGN)
        if read()["phase"] != HANDED_OVER:
            undo(tried)
        raise
    if not failed:
        print(f"已交接，记录号 {go}，连带做了 {len(steps)} 步")
        return told(teller)
    left = undo(tried)
    print("没有交接，还是测试期。" + failed, file=sys.stderr)
    for line in left:
        print("退回时又有一步没成，要人看：" + line, file=sys.stderr)
    return 1


def told(teller):
    failed = tell(teller)
    if failed:
        print(f"已经交接，但 {sites.current.remote.upper()} 还不知道，开发位先不会自动开。Mac 开发位的程序会接着送，也可以再跑一次 hand-over：" + failed, file=sys.stderr)
    return 1 if failed else 0


def back_to_trial(private):
    """先写「正在退回」，所有新派工从这一刻停；再退各步。都退完、资源都还了，才写测试期。没退完就再跑一次。"""
    state = stored()
    if not HAND_OVER_OPEN and state and state["phase"] == TRIAL:
        print("已经是测试期。这一版没有开放交接，没有要退的，什么都没动")
        return 0
    (steps, teller), allow = load_steps(private), read()["allow"]
    write(RETURNING, allow)
    unheard = tell(teller)
    left = [failed for failed in ("远端节点 还没确认收到「正在退回」，Mac 开发位的程序会一直补送：" + unheard if unheard else "", *undo(steps)) if failed]
    if left:
        for line in left:
            print("还没退完，新作业先不派，处理后或等它还完再跑一次：" + line, file=sys.stderr)
        return 1
    write(TRIAL, allow)
    print(f"已退回测试期，退了 {len(steps)} 步")
    return 0


def seat_ctl(word):
    """席位的票账在 Mac 上，这两个词都只读：left 是退回还在等的那个，status 是全部。"""
    return subprocess.run(["/usr/bin/python3", "-IBS", str(STATE.parent / "supervisor-retry-02/a2-v2/lf_seat_ctl.py"), word],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)


def seat_left():
    """远端节点 自动开的席位还剩哪个、最晚几点停。没有就是空的。"""
    try:
        done = seat_ctl("left")
    except (OSError, subprocess.SubprocessError) as error:
        return f"远端节点 席位的票账读不出：{type(error).__name__}"
    return done.stdout.strip() if done.returncode == 0 else "远端节点 席位的票账读不出，要人看"


def mac_left():
    """Mac 上在等谁，由开发位的程序每 20 秒写一次。没有这次退回以后写的记录，又看得到门是它关的，就照实说尚未核实，再附上它最后一次续关和报错。"""
    state, clock = STATE.parent / "dev-slot-mac/state", lambda at: time.strftime("%H:%M:%S UTC", time.gmtime(int(at)))

    def note(name):
        return (state / name).read_text(encoding="utf-8").strip() if os.path.lexists(state / name) else ""
    try:
        if note("waiting") and (state / "waiting").stat().st_mtime_ns > STATE.stat().st_mtime_ns:
            return note("waiting")
        shut, trouble = note("shut"), note("trouble").partition(" ")
        if not shut:                    # 门不是它关的，开发平台照常在领，没有要等的
            return ""
        return ("Mac 上在等谁尚未核实，门还关着，" + (f"最后一次续关在 {clock(shut)}" if shut != "0" else "还没有一次续关成功")
                + (f"，上一次出错在 {clock(trouble[0])}：{trouble[2]}" if trouble[0] else "") + "。开发位的程序 20 秒看一次，过一会儿再看")
    except (OSError, ValueError) as error:
        return f"Mac 上在等谁尚未核实，开发位程序的记录读不出：{type(error).__name__}"


def copy_left():
    """远端节点 收到的是不是总开关现在的状态。"""
    try:
        last = json.loads((STATE.parent / "dev-slot-mac/state/copied.json").read_text(encoding="utf-8"))
        return "" if last["taken"] is True and last["version"] == read()["changed_at"] else "远端节点 还没确认收到总开关现在的状态，一直在补送"
    except FileNotFoundError:
        return "总开关的状态还没有往远端节点送过"
    except (OSError, ValueError, KeyError, TypeError):
        return "远端节点 收没收到总开关现在的状态尚未核实，送副本的记录读不出"


def waiting():
    """退回时在等谁、最晚几点。都只读。"""
    return "；".join(filter(None, (mac_left(), copy_left(), seat_left()))) or "没有在等通用作业和席位，再跑一次 back-to-trial 收尾"


def parked():
    """排好了队、被总开关挡住、还没离开队列的通用单。短票几秒就撤完，长票要等起跑窗过去，最多 15 分钟。"""
    names = []
    for path in sorted((STATE.parent / "jobs/runs").glob("*/state.json")):
        try:
            if "总开关不放行" in (json.loads(path.read_text(encoding="utf-8")).get("reason") or ""):
                names.append(path.parent.name)
        except (OSError, ValueError, AttributeError, TypeError):
            pass
    return "被总开关挡住、正在撤回的通用单：" + "、".join(names) if names else ""


# ---- 从名单里撤下一个业务键 ----

@contextmanager
def no_submission():
    """通用提交核名单、写登记，全程拿着 jobs/submit.lock。这里拿到同一把，就没有哪张单正交到一半，后面来的要等名单改完再核。"""
    fd = os.open(STATE.parent / "jobs/submit.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise Refuse("正有一张单在交，名单没有改。等它交完再跑一次") from None
    finally:
        os.close(fd)


def under_way(key):
    """这个业务键还没收尾的票，逐张写明。哪一处的账读不出都抛错，不当成没有。"""
    def load(path):
        return json.loads(path.read_text(encoding="utf-8"))
    jobs, found, mine = STATE.parent / "jobs", [], None
    # 统一入口：一个键只收一次，登记用键的摘要命名，先于作业目录写下
    name = hashlib.sha256(key.encode()).hexdigest() + ".json"
    if name in os.listdir(jobs / "keys"):
        row = load(jobs / "keys" / name)
        mine, site = row["run"], row["site"]
        if not os.path.lexists(jobs / "runs" / mine):
            found.append(f"{mine}（登记了，还没收完）")
        else:
            state = load(jobs / "runs" / mine / "state.json")["state"] if os.path.lexists(jobs / "runs" / mine / "state.json") else "waiting"
            if state not in ("returned", "failed", "cancelled", "withdrawn"):
                found.append(f"{mine}（{site}，{state}）")
            elif site.casefold() == sites.current.local.casefold():         # Mac 端先写结果再清场，账上那一行是最后去掉的
                node = load(jobs / "code/mac/settings.json")
                if node["prefix"] + mine in load(Path(node["state"]).expanduser() / "ledger.json")["rows"].keys():
                    found.append(f"{mine}（Mac，占用还没归还）")
    # 原来的短票和长票入口：签了还没交的也算。上面那张在这里也有一份，不重复看
    for lane, ends in (("eval-declared", ("finished.json", "unstarted.json")), ("eval-long", ("retired.json",))):
        base = STATE.parent / "supervisor-retry-02" / lane
        for run in sorted({*os.listdir(base / "authority/approvals"), *os.listdir(base / "runs")}):
            if run.startswith(".") or run == mine or any((base / "runs" / run / end).exists() for end in ends):
                continue
            if load(base / "authority/approvals" / run / "request.json")["key"] == key:
                found.append(f"{run}（{'短票' if lane == 'eval-declared' else '长票'}）")
    # 开发位的票账只记席位，不记里面跑的是哪张单，没归还就当里面有
    if key.startswith(DEV_PREFIXES):
        told = seat_ctl("status")
        if told.returncode:
            raise ValueError("开发位的票账读不出，退出 %d" % told.returncode)
        told = json.loads(told.stdout)
        found += [f"开发位 {row['run']}（{row['state']}，看不出里面是哪张单，按有算）" for row in told["open"]]
        found += [f"开发位 {told['prepared']['run']}（单元备好了，还没有票）"] if told["prepared"] else []
    return found


def drop(key, state):
    if key not in state["allow"]:
        print(f"名单里没有 {key}，什么都没动")
        return 0
    with no_submission():
        try:
            found = under_way(key)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError) as error:
            raise Refuse(f"账读不出，不知道 {key} 有没有在途的票，名单没有改：{type(error).__name__}：{error}") from None
        if found:
            raise Refuse(f"{key} 还有在途的票，名单没有改，收尾以后再跑一次：" + "、".join(found))
        write(state["phase"], [one for one in state["allow"] if one != key], state["go"], state["changed_at"])
    print(f"已从名单里撤下 {key}")
    return 0


def business_key(text):
    if not text or text != text.strip() or not text.isprintable():
        raise argparse.ArgumentTypeError("业务键不能是空的，前后不能有空白")
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m integration.phase", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("show", help="现在是哪一期、名单里有谁；文件不在或读不出时退出码是 1")
    first = commands.add_parser("init", help="安装时用：没有状态文件才放一份测试期的，有就不动")
    first.add_argument("--allow", type=business_key, action="append", default=[])
    commands.add_parser("allow", help="测试期名单里加一个业务键").add_argument("key", type=business_key)
    commands.add_parser("drop", help="名单里撤下一个业务键；它还有在途的票，或账读不出，就拒绝").add_argument("key", type=business_key)
    over = commands.add_parser("hand-over", help="交接。这一版锁住了，一律拒绝")
    over.add_argument("--go", type=business_key, required=True, help="主人同意的那条消息的号，记录在状态文件旁边的 consents/ 里")
    back = commands.add_parser("back-to-trial", help="退回测试期：先停新派工和新开位，等 Mac 通用作业和远端节点席位自己还完；可以重复跑")
    for one in (over, back):
        one.add_argument("--private", type=Path, help="仓库外的私有文件，步骤里有占位名或要连远端节点时才需要")
    sites.arguments(parser, commands.choices.values())
    options = parser.parse_args(argv)
    try:
        if options.site_dir or os.environ.get("AGENT_INFRA_SITE_DIR"):
            configure(sites.select(options.site_dir))
        if phase_switch is None and options.command != "show":
            raise Refuse("缺少 resident/shared/phase_switch.py")
        if options.command == "show":
            print(json.dumps(read(), ensure_ascii=False))
            if stored() is None:
                print("文件不在或读不出，按测试期、空名单算", file=sys.stderr)
                return 1
            if read()["phase"] == RETURNING:
                print("正在退回，新作业一律不派。" + waiting(), file=sys.stderr)
            if parked():
                print(parked(), file=sys.stderr)
            return 0
        with alone():
            if options.command == "init":
                if not os.path.lexists(STATE):
                    write(TRIAL, options.allow)
                return 0
            if options.command in ("allow", "drop"):
                state = stored()
                if state is None:
                    raise Refuse("总开关的文件不在或读不出，先跑 back-to-trial")
                if options.command == "drop":
                    return drop(options.key, state)
                if options.key not in state["allow"]:
                    write(state["phase"], state["allow"] + [options.key], state["go"], state["changed_at"])
                return 0
            if options.command == "hand-over":
                return hand_over(options.go, options.private)
            return back_to_trial(options.private)
    except (Refuse, OSError) as error:
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
