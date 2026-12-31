"""交接隔离试验的每一步，在当 Mac 的容器里跑。跑的都是装好的程序和真的命令；每步开头和结尾都核一遍两边的样子。

不写名字就列出有哪些。通过条件见 docs/ACCEPTANCE.md，核不上就停在那一步，不往下做。"""
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import trial_platform

HOME = Path.home()
REPO, NOTES = HOME / "repo", HOME / "trial"
BASE = HOME / ".agent-infra-resident/resident-example-v1"
SEAT = ("/usr/bin/python3", "-IBS", str(BASE / "dev-slot-local/code/mac_seat.py"))
JOB = ("/usr/bin/python3", "-IBS", str(BASE / "jobs/code/job.py"))
STATE = BASE / "dev-slot-local/state"
NODE_B = "acceptance@node-b"
BOX, PLATFORM = "hand-over-trial-node-b", "hand-over-trial-platform"
REAL = trial_platform.WHERE.exists()                  # 接的是真平台，不是替身
FACTS = """cd .agent-infra-resident/resident-example-v1; cat phase-copy.json || echo null
/usr/bin/python3 -IBS eval-long/code/trial_budget.py lifted; echo $?; systemctl --user is-active devslot-watch; true"""
TRIAL = dict(phase="trial", budget="limited", lane="OFF", watch="inactive", gate="resident", row=True)
OVER = dict(phase="handed-over", copy="handed-over", budget="lifted", lane="SEAT", watch="active", gate="resident", row=True)


def say(*words):
    print(time.strftime("%H:%M:%S"), *words, flush=True)


def ask(*words, good=(0,), quiet=False, **more):
    done = subprocess.run(words, capture_output=True, text=True, **more)
    if not quiet:
        say("$", " ".join(words[-4:]), "→", done.returncode, (done.stdout + done.stderr).strip()[-1500:])
    assert good is None or done.returncode in good, done
    return done


def phase(*words, good=(0,)):
    words = [*words, "--private", str(HOME / "private.env")] if words[0] in ("hand-over", "back-to-trial") else words
    done = ask("python3", "-B", "-m", "integration.phase", *words, good=good, cwd=REPO)
    return done.stdout + done.stderr


DOCKER = ("/opt/homebrew/bin/docker", "-H", "unix:///lab/docker.sock")


def docker(*words, **more):
    return ask(*DOCKER, *words, quiet=True, **more).stdout.strip()


def load(path):
    return json.loads(Path(path).read_text())


def lane():
    return (load(BASE / "supervisor/lf-dev/control/state.json").get("seat") or {}).get("lane", "OFF")


def rows():
    return load(HOME / "Library/Application Support/TrialCompute/jobs-mac/ledger.json")["rows"]


def noted(name):
    path = NOTES / name
    return [(float(at), word) for at, word in (line.split() for line in path.read_text().splitlines())] if path.exists() else []


def gate():
    """门的每一次变化，续关也算：[(时刻, resident 或 closed)]。真平台上还没有那一行是 none。"""
    return noted("gate.log")


def spans(name, word):
    """记录里处在 word 的每一段：从几点（UTC）起，多少秒。"""
    found, begun = [], None
    for at, now in [*noted(name), (time.time(), "")]:
        if now == word:
            begun = begun or at
        elif begun:
            found.append("%s 起 %.1f 秒" % (time.strftime("%H:%M:%S", time.gmtime(begun)), at - begun))
            begun = None
    return found


def site(name="site.log"):
    return ask("ssh", NODE_B, "cat trial/%s 2>/dev/null; true" % name, quiet=True).stdout.splitlines()


def seen(far=True):
    now = dict(phase=load(BASE / "phase.json")["phase"], lane=lane(), gate=(gate() or [(0, "resident")])[-1][1], row="devslot-local" in rows())
    if far:
        copy, lifted, watch = ask("ssh", NODE_B, FACTS, quiet=True).stdout.splitlines()
        now.update(copy=(json.loads(copy) or {}).get("phase"), budget="limited" if lifted == "1" else "lifted", watch=watch)
    return now


def same(want, **more):
    want, now = {**want, **more}, seen()
    say("两边现在：", json.dumps(now, ensure_ascii=False))
    assert {name: now[name] for name in want} == want, want
    return now


def until(what, look, seconds):
    begun = time.monotonic()
    while True:
        found = look()
        if found:
            say("等到了：%s，%.0f 秒" % (what, time.monotonic() - begun))
            return found
        assert time.monotonic() - begun < seconds, "%d 秒没等到：%s" % (seconds, what)
        time.sleep(.5)


def work(**more):
    """让哪一边有活等着，或者没有。真平台上是真的建一个任务，返回它的编号。"""
    if REAL:
        (who, many), = more.items()
        return trial_platform.add(who) if many else trial_platform.drop(who)
    path = NOTES / "work.json"
    path.with_suffix(".new").write_text(json.dumps({**load(path), **more}))
    path.with_suffix(".new").replace(path)


def consent():
    """试验自己写的同意记录。格式和核法是真的，话不是主人说的。"""
    git = lambda *words: ask("git", "-C", str(REPO), *words, quiet=True).stdout.strip()
    folder, now = BASE / "consents", int(time.time())
    go = "msg_%012x" % len(list(folder.iterdir()))
    steps = sorted(load(REPO / "config/dual-host-example/phase-steps.json")["steps"], key=lambda one: one["order"])
    path = folder / (go + ".json")
    path.write_text(json.dumps({"schema": "agent-infra.consent/1", "id": go, "action": "hand-over", "tag": git("describe", "--tags", "--exact-match"), "commit": git("rev-parse", "HEAD"),
                                "steps": [one["id"] for one in steps], "words": "隔离试验自己写的，不是主人的同意", "said_at": now, "not_after": now + 1800}))
    return go


def used(go):
    return (BASE / "consents" / (go + ".used")).exists()


def hand_over():
    go = consent()
    phase("hand-over", "--go", go)
    assert used(go)
    same(OVER)
    return go


def back():
    phase("back-to-trial")
    until("远端节点知道已经是测试期", lambda: seen()["copy"] == "trial", 60)
    same(TRIAL, copy="trial")


def broken_off():
    """起一条交接，走到席位那一步就回来，远端节点的看门还没有打开。"""
    same(TRIAL)
    go = consent()
    going = subprocess.Popen(["python3", "-B", "-m", "integration.phase", "hand-over", "--go", go, "--private", str(HOME / "private.env")], cwd=REPO,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    while lane() != "SEAT":
        assert going.poll() is None, going.communicate()
        time.sleep(.01)
    return go, going


def ended(going, code):
    told = going.communicate(timeout=300)[0].strip()
    say("交接那条命令：", going.returncode, told)
    assert going.returncode == code
    assert load(BASE / "phase.json")["phase"] == "trial"
    return told


# ---- 真平台才有的 ----

def generation():
    """平台那个容器的编号、镜像、起来的时刻、重启过几次。"""
    return docker("inspect", "--format", "{{.Id}} {{.Image}} {{.State.StartedAt}} {{.RestartCount}}", PLATFORM)


def remote_side():
    """平台上 远端节点的样子，加行和撤行都不该动它。"""
    row = trial_platform.machine(trial_platform.own(), "node-b")
    return trial_platform.slot("node-b"), {name: row[name] for name in ("id", "name", "ownerUserId", "maxConcurrency", "runLimit")}


def change_row(name):
    rows, told = trial_platform.change_row(DOCKER, "/lab/slot/" + name)
    say(name, "→", told.replace("\n", " | "))
    return rows


def served(one):
    """领得到的正好是它，再领就没有了，做完交回。"""
    first, second = trial_platform.claim("mac"), trial_platform.claim("mac")
    say("领到", first, "，再领一次", repr(second))
    assert (first, second) == (one, "")
    trial_platform.finish("mac", one)


# ---- 每一步 ----

def row_in():
    """真平台：加上 Mac 那一行，不重启就读得到；没有交接时普通任务照常领；非管理员读不到"""
    before = generation(), remote_side()
    mine = trial_platform.own()
    say("加行以前：平台", before[0], "；远端节点", before[1], "；Mac 那台", trial_platform.machine(mine, "mac"), "；主人", mine["owner"])
    assert trial_platform.slot("mac")[0] == 404
    assert change_row("add-mac-slot.sql") == 1
    status, told = trial_platform.slot("mac")
    say("加完读回：", status, told)
    assert (status, told["mode"], told["closedUntil"], told["residentRunnerId"]) == (200, "resident", None, trial_platform.own()["mac"]["runnerId"])
    assert trial_platform.slot("mac", "stranger")[0] == 403
    one = trial_platform.add("mac")
    assert trial_platform.slot("mac")[1]["residentWaitingTasks"] == 1
    served(one)
    assert (generation(), remote_side()) == before
    until("旁边看着的也看到了", lambda: gate()[-1][1] == "resident", 5)


def unattended():
    """真平台：关了门没人续期，到点自己开。关着时新任务排着，那一行撤不掉；开了以后同一个号只领一次"""
    same(TRIAL)
    before = generation()
    hold = load(BASE / "dev-slot-local/code/seat.json")["hold_seconds"]
    say("关门 %d 秒。这个数是我们定的，写在 config/dual-host-example/dev-slot/mac/seat.json 的 hold_seconds；平台只收 60 到 900 秒" % hold)
    begun = int(time.time())
    trial_platform.door("resident", "closed", hold)
    done, due = int(time.time()), trial_platform.slot("mac")[1]["closedUntil"]
    say("平台读回的到期时刻是 %d，关门在 %d 到 %d 之间，差 %d 秒" % (due, begun, done, due - done))
    assert begun + hold <= due <= done + hold                          # 平台按收到的那一秒加我们发的秒数，不多不少
    one = trial_platform.add("mac")
    assert trial_platform.claim("mac") == "" and change_row("remove-mac-slot.sql") == 0
    until("没有人续，门自己开了", lambda: trial_platform.slot("mac")[1]["mode"] == "resident", hold + 30)
    late = time.time() - due
    say("到期以后 %.1f 秒看到门开了" % late)
    assert 0 <= late <= 5
    assert trial_platform.tasks("mac", "queued") == [one]
    served(one)
    assert change_row("remove-mac-slot.sql") == 0                       # 到点自己开的，库里还写着关，要照常开一次门才撤得掉
    trial_platform.row_open(DOCKER)
    assert generation() == before


def row_out():
    """真平台：开好门、没有活以后撤掉那一行，不重启，读回 404，普通任务照常领；这时交接做不成，退得干净"""
    before = generation(), remote_side()
    same(TRIAL)
    trial_platform.row_open(DOCKER)
    assert not [one for who in ("mac", "node-b") for one in trial_platform.tasks(who, "queued", "leased", "running")]
    assert change_row("remove-mac-slot.sql") == 1
    assert trial_platform.slot("mac")[0] == 404
    served(trial_platform.add("mac"))
    assert (generation(), remote_side()) == before
    time.sleep(45)                                                    # 开发位的程序每 20 秒看一次，再看两次也不该报错
    assert not (STATE / "trouble").exists()
    assert "DevSlot has no gate for the Mac" in phase("hand-over", "--go", consent(), good=(1,))
    same(TRIAL, gate="none", copy="trial")


def locked():
    """送审的那一份：交接锁着，一步也不做。已经开放的版本没有锁要试"""
    same(TRIAL)
    if "HAND_OVER_OPEN = True" in ask("git", "-C", str(REPO), "show", "v0.0.0-sent:integration/phase.py", quiet=True).stdout:
        return say("送审的这一份已经开放交接，这一步不用做")
    ask("git", "-C", str(REPO), "checkout", "-q", "v0.0.0-sent")
    try:
        assert "没有开放交接" in phase("hand-over", "--go", consent(), good=(2,))
        assert "什么都没动" in phase("back-to-trial")
    finally:
        ask("git", "-C", str(REPO), "checkout", "-q", "v0.0.0-trial")
    same(TRIAL, copy=None)


def refused():
    """文件新、程序旧，或远端节点没有回应：拒绝，同意不算用掉"""
    go = consent()
    ask("ssh", NODE_B, "touch .agent-infra-resident/resident-example-v1/dev-site/code/lf_site_service.py")
    told = phase("hand-over", "--go", go, good=(2,))
    assert "dev-site.service" in told and "不晚于" in told and "；" not in told and not used(go)
    time.sleep(1.1)
    ask("ssh", NODE_B, "systemctl --user restart dev-site.service")
    docker("pause", BOX)
    try:
        phase("hand-over", "--go", go, good=(2,))
        assert not used(go)
    finally:
        docker("unpause", BOX)
    same(TRIAL, copy=None)


def through():
    """走完一遍交接，远端节点有活就申请开位，五分钟后副本再送一次"""
    hand_over()
    version = load(BASE / "phase.json")["changed_at"]
    first = load(STATE / "copied.json")["written_at"]
    work(**{"node-b": 1})
    wants = until("远端看门申请开位", lambda: [line for line in site() if '"want"' in line], 90)
    assert '"version": %d' % version in wants[-1], wants
    work(**{"node-b": 0})
    until("没活了就撤掉申请", lambda: '"done"' in site()[-1], 60)
    until("副本又送了一次", lambda: load(STATE / "copied.json")["written_at"] >= first + 300, 340)
    same(OVER)


def way_back():
    """没有人要等的退回"""
    back()


def stopped():
    """交接到一半被叫停（TERM）：自己倒着退干净，同意算用掉"""
    go, going = broken_off()
    going.send_signal(signal.SIGTERM)
    ended(going, 128 + signal.SIGTERM)
    assert used(go)
    same(TRIAL, copy="trial")


def killed():
    """交接到一半被强行杀掉：留在一半，远端看门不接活，跑一次退回就干净"""
    _, going = broken_off()
    going.kill()
    ended(going, -signal.SIGKILL)
    before = len(site())
    ask("ssh", NODE_B, "systemctl --user start devslot-watch")         # 最坏的一种：看门已经开了才断
    work(**{"node-b": 1})
    time.sleep(65)
    work(**{"node-b": 0})
    same(TRIAL, copy="trial", budget="lifted", lane="SEAT", watch="active")
    assert len(site()) == before, "没有交接，看门却来申请了开位"
    back()


def cut_off():
    """交接到一半远端节点没了回应：Mac 这边退干净，报出远端没退的，连上以后再退一次"""
    _, going = broken_off()
    docker("pause", BOX)
    try:
        told = ended(going, 1)
        assert "没有交接，还是测试期" in told and told.count("退回时又有一步没成") == 2, told
        now = seen(far=False)
        assert (now["lane"], now["gate"], now["row"]) == ("OFF", "resident", True), now
    finally:
        docker("unpause", BOX)
    say("连上以后：", seen())                        # 断在半路的那条命令可能这时才在远端节点上做完
    back()


def job(number, seconds):
    """一份真的通用作业单，只能在 Mac 上跑。"""
    now, folder = int(time.time()), HOME / "job"
    folder.mkdir(exist_ok=True)
    main = folder / "main.py"
    main.write_text("import time\ntime.sleep(%d)\nopen('/job/out/result.json', 'w').write('{\"ok\": true}')\n" % seconds)
    raw = main.read_bytes()
    spec = load(REPO / "config/dual-host-example/resident/jobs/example.json")
    spec.update(key="trial-%d" % number, run="trial-job-%d-%d" % (number, now), environment="mac-linux-python3", node="Mac", command=["python3", "-IBS", "/job/in/main.py"], variables={},
                authority={**spec["authority"], "not_before": now - 60, "not_after": now + 7200}, finish_by=now + 3600,
                resources={"cpus": 1, "memory_mib": 256, "disk_mib": 96, "minutes": seconds // 60 + 1},
                inputs=[{"path": "main.py", "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "at": "Mac", "source": str(main)}])
    path = folder / (spec["run"] + ".json")
    path.write_text(json.dumps(spec))
    return spec["run"], str(path)


def lend():
    """开发通道闲满 30 分钟才关门，把计时拨早。"""
    (STATE / "last-work").write_text(str(int(time.time()) - 1790))
    until("开发通道的门关上、份额让出来", lambda: gate() and gate()[-1][1] == "closed" and "devslot-local" not in rows(), 60)


def borrowed():
    """开发通道闲着，通用作业借走它的份额，这时断网退回：在跑的跑完，还清了门才开"""
    hand_over()
    lend()
    run, paper = job(1, 240)
    ask(*JOB, "submit", paper)
    name = "ai-job-" + run
    until("作业起跑", lambda: docker("ps", "--filter", "name=" + name, "--format", "{{.Names}}") == name, 150)
    say("容器的限额：", docker("inspect", "--format", "{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NetworkMode}}", name))
    one = work(mac=1)                                                 # 开发平台 来活了，也要等
    assert not REAL or trial_platform.claim("mac") == ""
    docker("exec", BOX, "systemctl", "stop", "ssh.service")
    told = phase("back-to-trial", good=(1,))
    assert "node-b 还没确认收到" in told and run in told and "最晚" in told, told
    assert load(BASE / "phase.json")["phase"] == "returning"
    assert "node-b 还没确认收到" in phase("show")
    refused_one = ask(*JOB, "submit", job(2, 60)[1], good=(2,)).stdout
    assert "测试期，请走原入口" in refused_one
    docker("exec", BOX, "systemctl", "start", "ssh.service")
    until("副本自己补送到了", lambda: seen()["copy"] == "returning", 60)
    assert run in phase("back-to-trial", good=(1,))                   # 没还完，再跑也不算退完
    same(TRIAL, phase="returning", copy="returning", gate="closed", row=False)
    gone = until("作业的容器没了", lambda: not docker("ps", "--all", "--filter", "name=" + name, "--format", "{{.Names}}") and time.time(), 420)
    opened = until("门自己开了", lambda: gate()[-1][1] == "resident" and gate()[-1][0], 60)
    renewals = [at for at, mode in gate() if mode == "closed"]
    say("容器没了到门开 %.0f 秒；关着的时候最久隔 %.0f 秒续一次" % (opened - gone, max(b - a for a, b in zip(renewals, renewals[1:]))))
    assert opened > gone - 1
    same(TRIAL, phase="returning", copy="returning")
    if REAL:
        served(one)
    work(mac=0)
    back()
    until("作业正常交回", lambda: json.loads(ask(*JOB, "status", run, quiet=True).stdout)["state"] == "returned", 90)


HOLD = """import sys; sys.path.insert(0, sys.argv[1]); import phase_switch
with phase_switch.still(sys.argv[2]): print("held", flush=True); sys.stdin.read()"""


def last_moment():
    """放行前一刻退回：容器建好、账也记了，正要写起跑令，总开关先退回了。不起跑，占的都还回去"""
    hand_over()
    lend()
    run, paper = job(3, 60)
    name, program = "ai-job-" + run, str(BASE / "jobs/code/mac/node.py")
    there = lambda: docker("ps", "--all", "--filter", "name=" + name, "--format", "{{.Names}}")
    holder = subprocess.Popen(["/usr/bin/python3", "-IBS", "-c", HOLD, str(BASE / "jobs/code"), str(BASE / "phase.json")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert holder.stdout.readline() == "held\n"                         # 先替它拿着那把锁，它就停在「再看一次、写起跑令」这一步的门口
    ask(*JOB, "submit", paper)
    node = until("容器建好，账也记了，在等锁", lambda: name in rows() and ask("pgrep", "-f", program + " submit", good=(0, 1), quiet=True).stdout.split(), 200)
    for one in node:
        os.kill(int(one), signal.SIGSTOP)                               # 让它停住，好让退回先写。停的是真的执行端，在这个容器里
    try:
        assert docker("inspect", "--format", "{{.State.Status}}", name) == "created"
        going = subprocess.Popen(["python3", "-B", "-m", "integration.phase", "back-to-trial", "--private", str(HOME / "private.env")], cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(3)
        assert going.poll() is None and load(BASE / "phase.json")["phase"] == "handed-over"        # 锁有人拿着：退回等着，不失败，也还没写
        holder.communicate()
        told = going.communicate(timeout=300)[0]
        say("退回那条命令：", going.returncode, told.strip())
        assert going.returncode == 1 and run in told
        same(TRIAL, phase="returning", copy="returning", gate="closed", row=False)
        assert docker("inspect", "--format", "{{.State.Status}}", name) == "created" and name in rows()
    finally:
        for one in node:
            os.kill(int(one), signal.SIGCONT)
    until("没有起跑，容器和账都还了", lambda: name not in rows() and not there(), 60)
    until("门自己开了", lambda: gate()[-1][1] == "resident", 60)
    now = json.loads(ask(*JOB, "status", run).stdout)
    assert now["state"] == "waiting" and not list((HOME / "Library/Application Support/TrialCompute/jobs-mac").rglob(run + "/start.json")), now
    back()
    ask(*JOB, "cancel", run)
    until("撤得掉", lambda: json.loads(ask(*JOB, "status", run, quiet=True).stdout)["state"] == "cancelled", 90)


def seat():
    """带着远端节点的席位退回：等它还，还了才算测试期。席位是往真的票账里记一行，不是真开的"""
    hand_over()
    record = "import sys; sys.path.insert(0, %r)\n" % str(BASE / "supervisor-retry-02/a2-v2") + '''
import time
from lf_home_files import state
with state("control").transaction() as db:
    now = int(time.time())
    db["allocations"]["trial-seat"] = dict(state=sys.argv[1], term_at=now + 600, contract=dict(offer=dict(run_id="trial-seat"), cutoff=now + 600))
'''
    ask("/usr/bin/python3", "-IBS", "-c", record, "ACTIVE", quiet=True)
    assert "席位 trial-seat 还没归还" in phase("back-to-trial", good=(1,))
    same(TRIAL, phase="returning", copy="returning")
    ask("/usr/bin/python3", "-IBS", "-c", record, "RELEASED", quiet=True)
    back()


def restarted():
    """交接期间远端节点重启：重启以后起看门的那段程序这里没有，看门就停着，照样退得回"""
    hand_over()
    docker("restart", BOX)
    until("远端节点又连得上", lambda: subprocess.run(["ssh", "-oConnectTimeout=3", NODE_B, "systemctl --user is-system-running"], capture_output=True).returncode in (0, 1), 90)
    same(OVER, watch="inactive")
    ask("ssh", NODE_B, "systemctl --user start dev-site.service")
    back()


def end():
    """收尾：两边的文件一个没变，撤得掉，没有留下容器"""
    same(TRIAL, copy="trial", gate="none" if REAL else "resident")
    ask("python3", "-B", "-m", "integration.resident", "check", "--private", str(HOME / "private.env"), "--against", "release", cwd=REPO)
    ask(*SEAT, "stop")
    assert "devslot-local" not in rows() and not docker("ps", "--all", "--filter", "label=agent-infra.job=1", "--format", "{{.Names}}")


def halt():
    """真平台：叫它停下，记从 TERM 到退出多久、退出码多少。之后只剩取记录"""
    begun = time.monotonic()
    docker("stop", "--time", "20", PLATFORM)
    say("平台停下用了 %.1f 秒，退出码" % (time.monotonic() - begun), docker("inspect", "--format", "{{.State.ExitCode}}", PLATFORM))


STEPS = ((row_in, unattended) if REAL else ()) + (locked, refused, through, way_back, stopped, killed, cut_off, borrowed, last_moment, seat, restarted) + ((row_out,) if REAL else ()) + (end,) + ((halt,) if REAL else ())


def main(words):
    if Path(__file__).resolve() != Path("/lab/steps.py"):               # 会按程序路径找进程、发 SIGSTOP，绝不能碰到真机上的
        print("只在交接试验的容器里跑（lab.sh 把这份放在 /lab）。这里不是，什么都没做", file=sys.stderr)
        return 2
    if len(words) != 1 or words[0] not in (one.__name__ for one in STEPS):
        print("\n".join("%-11s %s" % (one.__name__, one.__doc__) for one in STEPS))
        return 2
    step, begun = next(one for one in STEPS if one.__name__ == words[0]), time.monotonic()
    say("开始", step.__name__, step.__doc__)
    try:
        step()
        if REAL:
            say("平台容器：", generation(), "；到现在平台断开过：", spans("platform.log", "down") or "没有", "；只停领取：", spans("gate.log", "closed") or "没有")
    except BaseException as why:
        with open(NOTES / "steps.log", "a") as log:
            print(time.strftime("%H:%M:%S"), step.__name__, "没过：%s: %s" % (type(why).__name__, why), file=log)
        raise
    with open(NOTES / "steps.log", "a") as log:
        print(time.strftime("%H:%M:%S"), step.__name__, "过了，%.0f 秒" % (time.monotonic() - begun), file=log)
    say("过了", step.__name__, "%.0f 秒" % (time.monotonic() - begun))
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
