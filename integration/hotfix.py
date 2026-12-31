"""热修安装，在 Mac 上、新标签的干净目录里跑。只换两个标签之间真正不同的文件。步骤见 docs/hotfix-install.md。

    python3 -B -m integration.hotfix prepare --private P --from v2.0.4 --out OUT   两个标签各生成一套，比出差别，再核线上就是旧标签
    python3 -B -m integration.hotfix check   --private P --out OUT                 只看两端：现在能不能装
    python3 -B -m integration.hotfix apply   --private P --out OUT                 装，两端一起
    python3 -B -m integration.hotfix back    --private P --out OUT                 退回，两端一起

装：Mac 先停住会发起新作业的程序，核没有作业，装远端，装 Mac，再放开。退回也先停住，先退 Mac 再退远端。
哪一步不成就照原样退回并放开。断在半路，同一条命令可以再跑。末行说清做好没有，退出 0 才是。"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from integration import cutover_checks as checks, hotfix_far, hotfix_files as files, resident, sites
from integration.hotfix_files import need, steps
from integration.render import ROOT, Refuse, SiteSource, verify_engine_lock

# What has to be done around each folder. PLAIN_FILES lists programs and data used on demand.
QUEUE = "队列"            # the unified supervisor and the development driver load these at their start
MONITOR = "监控"          # mounted into running containers as single files
PROXY = "网页代理"        # mounted into the running proxy container as a single file
PREVIEW = "存储预览"      # a LaunchAgent that launch.py writes
SITE = "site"             # lf-site.service on the remote host seals these
STARTER = "作业启动"      # read anew from the mounted folder by every job: no restart, but no job may be starting meanwhile
SWITCH = "开发位开关"     # sealed by its own MANIFEST.sha256, read when a development seat opens and by its watch service
PLAIN = None              # started anew each time, nothing to stop


def configure(site):
    global SERVICES, PLAIN_FILES
    local, remote = site.hosts
    defaults = {
        local: {"supervisor": QUEUE, "dev-slot-home": QUEUE, "dev-seat-mac": QUEUE, "eval": QUEUE,
                "monitor07": MONITOR, "proxy07": PROXY, "storage-mac": PREVIEW, "jobs": PLAIN,
                "health": PLAIN, "receipts": PLAIN, "reboot-mac": PLAIN, "dev-slot-mac": PLAIN},
        remote: {"lf-site": SITE, "dev-slot-client": SITE, "dev-seat": SITE, "lf-site-authority": SITE,
                 "dev-seat-authority": SITE, "lf-site-eval": SITE, f"{remote}/eval-long/code": SITE,
                 f"{remote}/{remote}-eval/code": SITE, f"{remote}/jobs/code": PLAIN, "dev-slot-ep/code": STARTER,
                 "dev-slot-switch": SWITCH, f"storage-{remote}": PLAIN, f"reboot-{remote}": PLAIN},
    }
    SERVICES = site.manifest.get("hotfix_services", defaults)
    if set(SERVICES) != set(site.hosts) or any(value not in (QUEUE, MONITOR, PROXY, PREVIEW, SITE, STARTER, SWITCH, PLAIN)
                                               for host in SERVICES.values() for value in host.values()):
        raise Refuse("hotfix_services 节点或服务类型无效")
    places = site.manifest.get("places", {})
    extra = {f"{key}/{name}" for key, entry in places.items() if key.startswith("dev-slot-")
             and isinstance(entry, dict) and entry.get("host") == local and "from" in entry
             for name in ("agents.json", "platform-cutover.py", "routing.json")
             if (site.path / "dev-slot" / key.removeprefix("dev-slot-") / name).is_file()}
    PLAIN_FILES = site.manifest.get("hotfix_plain_files", {local: extra, remote: {f"jobs-{remote}/setup.py"}})


configure(sites.current)
WHOLE = {"supervisor/supervisor.py": "续期程序的登记里有它的摘要", "monitor07/prometheus.yml": "要整份重读采集目标",
         "renewal/long_notices.py": "在续期程序的整树封签里", "renewal/peers.py": "在续期程序的整树封签里"}
RENEWAL = "production-identity-window"
SUPERVISOR = "production-supervisor-retry-02"
LIMIT = 15 * 60           # from stopping what begins jobs until it runs again
WAY_BACK = 5 * 60         # of these, kept for going back: no step forward goes on into them
LAST = 90                 # and of those, for starting everything again
SPARE = LIMIT + 5 * 60    # the next renewal is farther away than that
HELD = "held.json"        # in the folder of the backup, as long as it is stopped
KINDS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")


def agent_file(values, name):
    return Path.home() / "Library/LaunchAgents" / f"local.{values['ACCOUNT']}.{sites.current.namespace}.{name}.plist"


def running_renewal(values):
    """The folder of the renewal program in use. Every renewal by a recovery takes a new one, so it is never written down here."""
    program = Path(plistlib.loads(agent_file(values, RENEWAL).read_bytes())["ProgramArguments"][2])
    need(program.parts[-3:] == ("release", "continuity", "window-rotation.py") and re.fullmatch(r"a2-controller-r[0-9]+", program.parts[-4]),
         f"续期启动项指向认不出的目录：{program}")
    return program.parents[1]


def checkout(root, tag, target):
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", tag), "标签格式无效")
    for words in (["clone", "-q", "--shared", "--no-checkout", str(root), str(target)],
                  ["-C", str(target), "checkout", "-q", "--detach", "refs/tags/" + tag]):
        subprocess.run(["git", *words], check=True, stdin=subprocess.DEVNULL, timeout=60)


def tree(tag, private, renewal, scratch, *, ops_tag=None):
    """Render from local immutable snapshots. Verify the lock before running the selected engine."""
    scratch.mkdir()
    source, out = scratch / "engine", scratch / "out"
    site = SiteSource.from_path(sites.current.path)
    site_args = []
    if ops_tag:
        need(site.ops_root and re.fullmatch(r"ops-v[\w.-]+", ops_tag), "需要旧站点仓库标签 ops-v*")
        checkout(site.ops_root, ops_tag, scratch / "ops")
        old = SiteSource.from_path(scratch / "ops" / site.path.relative_to(site.ops_root))
        need(old.engine_lock and old.ops_root == scratch / "ops", "站点标签缺少 ENGINE.lock")
        tag = old.engine_lock["ENGINE_TAG"]
        site_args = ["--site-dir", old.path]
    need(TAG.fullmatch(tag), "ENGINE_TAG 格式无效")
    checkout(ROOT, tag, source)
    if ops_tag:
        meta = verify_engine_lock(old, source)
        need(meta["ops_tag"] == ops_tag, "站点标签不一致")
    module(source, "resident", "render", *site_args, "--private", private, "--out", out, "--place", f"renewal={renewal}")
    return source, out, json.loads((out / "INSTALL.json").read_bytes()), site_args


def module(source, name, *words, codes=(0,)):
    env = os.environ.copy()
    env.pop("AGENT_INFRA_SITE_DIR", None)  # A tag must never read the invoking tree's site.
    done = subprocess.run([sys.executable, "-B", "-m", "integration." + name, *map(str, words)], cwd=source, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
    need(done.returncode in codes, f"{name} {words[0]} 退出 {done.returncode}：" + done.stdout.decode(errors="replace").strip()[-1500:])
    return done.stdout.decode()


def kind(host, name):
    """(known, what to stop) for a listed file or its closest listed folder."""
    if host == sites.current.remote and name == sites.seat_unit(sites.current.manifest):
        return True, SITE
    folder = os.path.dirname(name)
    while folder and folder not in SERVICES[host]:
        folder = os.path.dirname(folder)
    return (bool(folder) or name in PLAIN_FILES.get(host, ())) and name not in WHOLE, SERVICES[host].get(folder)


def compare(old, new):
    """{host: rows} of every target that the two tags fill differently."""
    was, now = ({(row["host"], row["target"]): row for row in index["files"]} for index in (old, new))
    rows, refused = {host: [] for host in sites.current.hosts}, []
    for key in sorted({*was, *now}):
        a, b = was.get(key), now.get(key)
        if a and b and (a["sha256"], a["mode"]) == (b["sha256"], b["mode"]):
            continue
        row = b or a
        name = row["place"] + "/" + row["path"]
        known, service = kind(key[0], name)
        if not known:
            refused.append(f"{key[0]} {name}" + (f"（{WHOLE[name]}）" if name in WHOLE else ""))
        rows[key[0]].append({"name": name, "service": service, "target": key[1], "old": a and a["sha256"], "old_mode": a and a["mode"],
                             "new": b and b["sha256"], "mode": b and b["mode"], "inplace": service in (MONITOR, PROXY)})
        if key[0] == sites.current.remote and name == sites.seat_unit(sites.current.manifest):
            rows[key[0]][-1]["seat_unit"] = True
    need(not refused, "这些文件不能用热修换，要先写好怎么换，或走整版安装：\n  " + "\n  ".join(refused))
    return rows


def write_half(out, host, rows, new_out, old, new):
    folder = out / host
    (folder / "files").mkdir(parents=True)
    for number, row in enumerate(rows):
        if row["new"] is not None:
            row["file"] = "%03d-%s" % (number, Path(row["target"]).name)
            (folder / "files" / row["file"]).write_bytes((new_out / row["name"]).read_bytes())
    table = {"schema": "agent-infra.hotfix/1", "host": host, "from": old, "to": new["tag"], "commit": new["commit"],
             "services": sorted({row["service"] for row in rows if row["service"]}), "rows": rows}
    if new.get("ops_tag"):
        table.update(to=new["ops_tag"], engine_tag=new["tag"], ops_commit=new["ops_commit"])
    (folder / "table.json").write_text(json.dumps(table, ensure_ascii=False, indent=1) + "\n")
    for row in rows:
        if row["new"] is not None:
            files.payload(folder, row)


def prepare(options):
    commit, tag = resident.version()
    site = SiteSource.from_path(sites.current.path)
    metadata = site.verify()
    current_ops = metadata.get("ops_tag")
    need(tag and TAG.fullmatch(tag), "要在新引擎标签上跑")
    if current_ops:
        need(options.ops_from and options.ops_from != current_ops, "双仓热修需要不同的 --ops-from 旧站点标签")
    else:
        need(options.old and TAG.fullmatch(options.old) and tag != options.old, "--from 写线上现在的标签")
    need(options.out.is_absolute() and ROOT not in options.out.parents and not options.out.exists(), "--out 要是仓库外还没有的完整路径")
    values = resident.site_values(sites.current.path, options.private)
    renewal = running_renewal(values)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="hotfix-") as scratch:
        scratch = Path(scratch).resolve()
        source, _, old, old_args = tree(options.old, options.private, renewal, scratch / "before", ops_tag=options.ops_from)
        _, new_out, new, _ = tree(tag, options.private, renewal, scratch / "after", ops_tag=current_ops)
        prior = options.ops_from or options.old
        need((new["commit"], new["tag"], old.get("ops_tag") or old["tag"]) == (commit, tag, prior), "生成的不是这两个标签")
        need(not options.old or options.old == old["tag"], "--from 和旧站点 ENGINE_TAG 不符")
        rows = compare(old, new)
        module(source, "resident", "check", *old_args, "--private", options.private, "--against", "release", "--place", f"renewal={renewal}")
        steps("线上", f"两端和 {prior} 逐个文件一致")
        options.out.mkdir(parents=True)
        for host, some in rows.items():
            write_half(options.out, host, some, new_out, prior, new)
        remote = sites.current.remote
        folder = options.out / remote
        for name, legacy, target in (("hotfix/remote_apply.py", f"hotfix/{remote}.py", hotfix_far.script_name()),
                                     ("resident/remote/eval-long/code/given_back.py",
                                      f"resident/{remote}/eval-long/code/given_back.py", "given_back.py")):
            (folder / target).write_text(sites.current.text(name, legacy, values), encoding="utf-8")
        shutil.copy(ROOT / "integration/hotfix_files.py", folder / "hotfix_files.py")
    for host, some in rows.items():
        print(f"{host}：{len(some)} 个文件")
        for row in some:
            print("  %s  %s" % ("新增" if row["old"] is None else "去掉" if row["new"] is None else "换  ", row["name"]))


class Live:
    """As much of the whole installer's plan as its read-only checks ask for."""

    def __init__(self, options):
        values = resident.site_values(sites.current.path, options.private)
        self.source = resident.Plan(options.private, {"renewal": str(running_renewal(values))})
        self.values = self.source.values
        self.admin = Path(self.source.target["supervisor"]).parent
        self.original = Path(self.source.original["renewal"])
        self.batches = Path(self.source.original["renewal-base"])
        self.roots = {host: Path(self.values[sites.current.homes[host]]) / sites.current.relative
                      for host in sites.current.hosts}
        self.folder = options.out / sites.current.local
        self.table = files.load(self.folder)
        self.far = hotfix_far.Far(self.values, options.out / sites.current.remote, files.load(options.out / sites.current.remote))
        need(self.table["host"] == sites.current.local and self.table["commit"] == resident.version()[0], "OUT 不是这个标签生成的")
        if self.source.metadata:
            for table in (self.table, self.far.table):
                need(table.get("ops_commit") == self.source.metadata["ops_commit"]
                     and table["to"] == self.source.metadata["ops_tag"]
                     and table["commit"] == self.source.metadata["engine_commit"], "OUT 不是本次双仓发布")
        self.store = Path(self.source.target["monitor07"]).parents[2] / "state/agent-infra" / ("backup-" + self.table["to"])
        self.deadline = None
        self.waiting = []         # 16 GiB tickets that have no receipt although the newer programs ask for it
        self.touched, self.done, self.left = False, False, []    # something was replaced; all of it, and it runs again; what is not right after a failure

    def remaining(self, seconds):
        return seconds if self.deadline is None else min(seconds, self.deadline - time.time())

    def has(self, service):
        return service in self.table["services"]

    @property
    def holds(self):
        return self.has(QUEUE) or bool(self.far.rows)


def service(live, verb, name):
    """The same small actions as the whole installation. `off` waits until the process is gone."""
    done = subprocess.run(["/usr/bin/python3", "-IBS", "integration/cutover_services.py", verb, name.removeprefix("production-"), live.values["ACCOUNT"],
                           sites.current.local, live.values[sites.current.homes[sites.current.local]]], cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=150)
    need(done.returncode == 0, f"{name} {verb} 没成：" + done.stderr.decode(errors="replace").strip()[-300:])


def driver(live, verb):
    """The development driver's own installed program. `stop` refuses while a seat or a ticket is open."""
    program = Path(live.source.target["dev-slot-home"]) / "lf_deploy.py"
    done = subprocess.run(["/usr/bin/python3", "-IBS", str(program), verb], stdin=subprocess.DEVNULL, capture_output=True, timeout=150)
    need(done.returncode == 0, f"开发位驱动 {verb} 没成：" + done.stderr.decode(errors="replace").strip()[-300:])


def loaded(live):
    """Whether launchd has the development driver. Its `start` fails if so."""
    program = "import runpy, sys; sys.path.insert(0, sys.argv[1]); m = runpy.run_path(sys.argv[1]+'/lf_deploy.py'); print(m['pid'](m['DRIVER']) is not None)"
    done = subprocess.run(["/usr/bin/python3", "-IBS", "-c", program, live.source.target["dev-slot-home"]], stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    need(done.returncode == 0, "看不出开发位驱动在不在：" + done.stderr.decode(errors="replace").strip()[-300:])
    return done.stdout.strip() == b"True"


def together(live):
    """The driver opens no seat unless the local workload programs are the ones it was made with. It says which."""
    program = Path(live.source.target["supervisor"]) / "lf_eval_pin.py"
    if program.exists():
        late = runpy.run_path(str(program))["differing"](sites.current.local, live.roots[sites.current.local])
        need(not late, "这些作业程序和开发位驱动不是同一版：" + "、".join(late))
        steps("作业程序", "本机的名单全对")


def unfenced(live):
    for path in (live.admin / "STOP", live.admin / "ROTATION-PAUSE", live.admin / "eval-declared/STOP", live.roots[sites.current.local] / "transport/STOP"):
        need(not os.path.lexists(path), f"立着停止或暂停标记：{path.parent.name}/{path.name}")


def quiet(live, supervised=True):
    """No job, ticket or seat anywhere in the unified entry, and no renewal near. Read-only, both machines."""
    unfenced(live)
    checks.quiet_extended(live)
    epoch = checks.wait_read(live, 60, lambda: None, lambda: checks.idle(live, False, 3, require_processes=supervised))["epoch"]
    checks.available(live, epoch, SPARE)
    due = checks.next_attempt(epoch, time.time())
    steps("作业", "两端都空，开发位没开；下次续期 " + time.strftime("%m-%d %H:%M:%S UTC", time.gmtime(due)))


def green(live):
    checks.health(live, int(time.time()))
    steps("健康", "七项都正常")


def look(live, again=False):
    """Read-only, both machines. again: an installation was begun, each file may be of either version."""
    count = files.check(live.folder, either=again)
    steps("文件", f"上次做到一半，Mac {count} 个都是旧版或新版" if again else f"Mac {count} 个都和 {live.table['from']} 一致，新文件摘要对")
    if live.far.rows:
        live.far.files(either=again)
        steps("文件", f"{sites.current.remote.upper()} {len(live.far.rows)} 个也是")
        live.far.clear()
        live.far.unsigned()
        steps("大内存票", "都归还了，也没有还能起跑的")


def history(runs):
    """What the native queue and its history say about these tickets, as bytes for given_back.py. It asks the submit container, which is never stopped, and takes no lock."""
    done = subprocess.run(["/usr/bin/python3", "-IBS", str(hotfix_far.give_program()), "history"], input=json.dumps(runs).encode(), capture_output=True, timeout=120)
    need(done.returncode == 0, "读不到原生作业历史：" + done.stderr.decode(errors="replace").strip()[-300:])
    return done.stdout


def receipts_can(live, go):
    """Read-only, before anything stops: a ticket of 16 GiB that could not get its receipt would hold up the next ones for good."""
    if not live.far.rows:
        return
    runs = live.far.lacking()
    if runs:
        heavy, light = live.far.could(history(runs))
        need(not heavy, "这些 16 GiB 的旧票补不上归还回执，先不装：\n  " + "\n  ".join(heavy))
        steps("归还回执", f"{len(runs)} 张旧短票要补，" + (f"补不上的 {len(light)} 张都是轻票，只记下" if light else "都补得上") + "".join("\n  " + line for line in light))
        need(go is not False, "要补归还回执，请加 --go msg_xxxxxxxxxxxx")


def receipts(live, go, until):
    """After the newer programs are there and before anything can begin. Twice at most, each time from a history that was read anew. Without a receipt
    for every ticket of 16 GiB the newer version does not open: this fails, and both go back. Light ones are only named."""
    for _ in range(2):
        runs, ends = live.far.lacking(), None
        if runs:
            try:
                need(go, "没有给 --go")
                ends = history(runs)
            except Exception as error:
                steps("归还回执", f"这一次没补：{error}")
            if ends is not None:
                live.far.receipts(ends, go, until)
        if strict(live):
            return
    raise files.Refused("补了两次，还有 16 GiB 的旧票没有归还回执")


def strict(live):
    good, said = live.far.given("check")
    live.waiting = [] if good else said.splitlines()[:-1]
    steps("大内存票", "都有归还回执" if good else "还没有归还回执：" + "；".join(live.waiting))
    return good


def ready(live):
    green(live)
    if live.holds:
        running(live)
        quiet(live)


def reload_monitor(live, rules):
    """The files were written in place, so the containers see them. Prometheus reads its rules again, Grafana looks once a minute."""
    from integration import item07_install as item07
    item07.identities(healthy=True)
    wanted = {name: files.seen(row["target"])[0] for row in live.table["rows"] for name in [row["name"]] if name in item07.MOUNTS and files.seen(row["target"])}

    def arrived():
        for name, sha in wanted.items():
            need(item07.mounted_digest(*item07.MOUNTS[name]) == sha, f"容器里看到的还不是这一份：{name}")
    item07.retry(arrived, 20)
    item07.inside("prometheus", "/bin/promtool", "check", "config", "/etc/prometheus/prometheus.yml")
    need(item07.inside("prometheus", "/bin/cat", "/proc/1/comm").strip() == b"prometheus", "容器的主进程不是 Prometheus")
    item07.inside("prometheus", "/bin/kill", "-HUP", "1")
    names = set(re.findall(r"^ +- alert: (\w+)$", rules, re.MULTILINE))

    def loaded():
        groups = json.loads(item07.prom("api/v1/rules?type=alert"))["data"]["groups"]
        need(names and {rule["name"] for group in groups for rule in group["rules"]} == names, "Prometheus 载入的规则和文件不同")
        need(re.search(rb"^prometheus_config_last_reload_successful 1(?:\.0+)?$", item07.prom("metrics"), re.M), "Prometheus 没有确认重载")
    item07.retry(loaded, 40)
    steps("监控", f"已重载，{len(names)} 条告警规则都在")


def rules_now(live):
    return (Path(live.source.target["monitor07"]) / "rules.yml").read_text()


def approval(live, at):
    """When the owner approved the remote login, for the estimate of its end. The program that reads it is not there yet, so nobody else writes it."""
    if at is None:
        return
    need(0 < time.time() - at < 12 * 3600, "--approved-at 要是 12 小时以内的 UTC 秒，是点过的时刻，不是到期时刻")
    folder = Path(live.source.target["health"]) / "item07"
    files.put(folder / "login.json", json.dumps({"approved_at": at}).encode(), "0600")
    steps("登录时刻", "已写进 login.json")


def worker(live, verb):
    """The background round of the generic jobs, by its own installed program. `worker-undo` refuses while a job is under way."""
    done = subprocess.run(["/usr/bin/python3", "-IBS", str(Path(live.source.target["jobs"]) / "setup.py"), verb], stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
    need(done.returncode == 0, f"通用提交的后台 {verb} 没成：" + (done.stderr + done.stdout).decode(errors="replace").strip()[-300:])


def running(live):
    """All three that begin jobs are there, so that starting all three again is leaving it as it was."""
    worker(live, "worker-check")
    driver(live, "running")


def stop(live):
    """What begins new jobs on this Mac. Each can be told again when it is down already."""
    worker(live, "worker-undo")
    worker(live, "worker-absent")
    driver(live, "stop")
    service(live, "off", SUPERVISOR)


def start(live):
    """The other way round. What is up already stays up."""
    service(live, "on", SUPERVISOR)
    if not loaded(live):
        driver(live, "start")
    driver(live, "running")
    worker(live, "worker")
    worker(live, "worker-check")


def version(live):
    """The tag whose files this Mac has, None for a mixture."""
    for installed in (False, True):
        try:
            files.check(live.folder, installed)
            return live.table["to" if installed else "from"]
        except files.Refused:
            pass
    return None


@contextlib.contextmanager
def signals():
    """A signal ends the work the way an error does, so that what was stopped starts again. A second one is not listened to."""
    def told(number, _):
        for one in KINDS:
            signal.signal(one, signal.SIG_IGN)
        raise files.Refused(f"收到 {signal.Signals(number).name}，不往下做了")
    kept = {one: signal.signal(one, told) for one in KINDS}
    try:
        yield
    finally:
        for one, handler in kept.items():
            signal.signal(one, handler)


class Clock:
    """How long each step took, and since when nothing can begin a job."""

    def __init__(self):
        self.begin = self.last = time.time()

    def lap(self, name):
        now = time.time()
        steps("用时", f"{name} {now - self.last:.0f} 秒，停住以来 {now - self.begin:.0f} 秒")
        self.last = now


def hold(live, forward, backward):
    """While nothing on this Mac can begin a job: forward. If it fails, or takes too long, or the remote host is lost: backward. Everything starts again either way.
    That it is stopped is written in the backup, so that the same command finds it after a crash."""
    note = live.store / HELD
    crashed = os.path.lexists(note)
    with checks.locks(live, queue=False), signals():
        if not crashed:
            quiet(live)
        clock, live.touched = Clock(), crashed
        live.deadline = clock.begin + LIMIT - WAY_BACK
        try:
            files.put(note, json.dumps({"at": int(time.time()), "to": live.table["to"]}).encode(), "0400")
            stop(live)
            steps("停住", f"通用提交的后台、开发位驱动、统一监督器都停了，接单入口锁着。最多 {LIMIT // 60} 分钟")
            clock.lap("停住")
            quiet(live, supervised=False)
            clock.lap("再核一遍没有作业")
            forward(clock, live.deadline)
            need(time.time() < live.deadline, "太久了，留给退回的时间不够")
            start(live)
        except BaseException as error:
            live.deadline = None
            for one in KINDS:
                signal.signal(one, signal.SIG_IGN)
            steps("没成", f"{error}")
            try:
                if live.touched:
                    stop(live)
                    backward(clock, clock.begin + LIMIT - LAST)
            except Exception as second:
                steps("退回时", f"{second}")
                live.left.append(str(second))
            need(version(live), "Mac 上的文件有新有旧，不能放开")
            start(live)
            note.unlink(missing_ok=True)
            clock.lap("照原样放开")
            raise
        live.deadline, live.done = None, True
        note.unlink()
        clock.lap("放开")


def preview(live):
    for verb in ("apply", "verify"):
        done = subprocess.run(["/usr/bin/python3", "-B", str(sites.current.program("storage/launch.py")), verb], cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
        need(done.returncode == 0, f"存储预览 {verb} 没成：" + (done.stderr or done.stdout).decode(errors="replace").strip()[-300:])
    steps("存储预览", "启动项已核对，跑过一轮")


def reload_proxy(live):
    """proxy.conf was written in place, so the running proxy container sees it. Check syntax before reload."""
    from integration import item07_install as item07
    item07.identities(healthy=True, only="proxy")
    wanted = {name: files.seen(row["target"])[0] for row in live.table["rows"]
              for name in [row["name"]] if name == "proxy07/proxy.conf" and files.seen(row["target"])}

    def arrived():
        for name, sha in wanted.items():
            need(item07.mounted_digest(*item07.MOUNTS[name]) == sha, f"容器里看到的还不是这一份：{name}")
    item07.retry(arrived, 20)
    item07.inside("proxy", "/usr/sbin/nginx", "-t")
    item07.inside("proxy", "/usr/sbin/nginx", "-s", "reload")
    steps("网页代理", "已核对并重载")


def settle(live):
    if live.has(MONITOR):
        reload_monitor(live, rules_now(live))
    if live.has(PROXY):
        reload_proxy(live)
    green(live)


def replaced(live, approved_at=None):
    live.touched = True
    approval(live, approved_at)
    files.place(live.folder)
    steps("换文件", f"Mac {len(live.table['rows'])} 个已换，读回一致")
    together(live)


def restored(live):
    live.touched = True
    files.restore(live.folder, live.store)
    steps("换文件", "Mac 已放回，读回一致")


def far(live, clock, verb, until):
    if live.far.rows:
        live.touched = True
        live.far.run(verb, until)
        clock.lap({"apply": f"装 {sites.current.remote.upper()}", "back": f"退 {sites.current.remote.upper()}"}[verb])


def after_failure(live):
    """It is the older version again, or what it was: say so only if it also works."""
    try:
        settle(live)
    except Exception as error:
        steps("退回以后", f"{error}")
        live.left.append(str(error))


def apply(live, approved_at=None, go=None):
    need(live.table.get("engine_tag", live.table["to"]) == resident.version()[1], "不是标签，不能装")
    again = files.begun(live.folder, live.store)
    crashed = os.path.lexists(live.store / HELD)
    if again and not crashed and version(live) == live.table["to"] and (not live.far.rows or live.far.installed()):
        live.done = True
        steps("文件", "两端早就装好了，只再核一遍")
        together(live)
        good = not live.far.rows or strict(live)
        settle(live)
        need(good, "新版已经在用，还有 16 GiB 的旧票没有归还回执。不退回，要由人处理")
        return
    if not crashed:                                     # else what is refused here would keep it stopped: it is looked at inside
        look(live, again)
        receipts_can(live, go or False)
        ready(live)
    if not again:
        files.backup(live.folder, live.store)
        steps("备份", str(live.store))
    if not live.holds:
        try:
            replaced(live, approved_at)
        except Exception:
            restored(live)
            after_failure(live)
            raise
        live.done = True
    else:
        if live.far.rows and not crashed:
            live.far.send()

        def forward(clock, until):
            if crashed:
                look(live, True)
                if live.far.rows:
                    live.far.send()
            far(live, clock, "apply", until)
            if live.far.rows:
                receipts(live, go, until)
                clock.lap("补归还回执")
            replaced(live, approved_at)
            clock.lap("装 Mac")

        def backward(clock, until):
            restored(live)
            if live.far.asked or crashed:
                far(live, clock, "back", until)
        try:
            hold(live, forward, backward)
        except Exception:
            if live.touched:
                after_failure(live)
            raise
    if live.has(PREVIEW):
        preview(live)
    settle(live)


def open_ends(live):
    """Short runs that only the newer programs can close. Withdrawn after the remote host had said no: the older ones would wait for them for ever. A start that was sent
    and has no answer yet: the older ones do not read that paper and would send it a second time."""
    runs = live.admin / "eval-declared/runs"
    names = {run.name: set(os.listdir(run)) for run in sorted(runs.iterdir()) if run.is_dir()} if live.has(QUEUE) and runs.is_dir() else {}
    late = [run for run, there in names.items() if not {"gate97-closed.json", "finished.json"} & there and (
        {"cancel-intent.json", "arm-intent.json"} <= there and "release-intent.json" not in there or "start-intent.json" in there and "payload-started.json" not in there)]
    entry = shlex.join(["/usr/bin/python3", "-IBS", str(live.admin / "eval-declared/code/entry.py"), "reconcile", sites.current.values.get("SHORT_WORKLOAD", f"eval-{sites.current.remote}-declared-v1")])
    need(not late, "这些短票还没收尾，旧程序接不了。先用现在的程序逐张收尾，再退：\n  " + "\n  ".join(f"{entry} {run}" for run in late))


def back(live):
    need(files.begun(live.folder, live.store), f"没有备份，没装过：{live.store}")
    crashed = os.path.lexists(live.store / HELD)
    new = not crashed and version(live) == live.table["to"]
    if not crashed:
        files.check(live.folder, either=True)
        if live.far.rows:
            live.far.files(either=True)
            live.far.clear()
        if live.holds:
            open_ends(live)
            quiet(live, supervised=False)
    if not live.holds:
        restored(live)
        live.done = True
    else:
        if live.far.rows and not crashed:
            live.far.send()

        def forward(clock, until):
            if live.far.rows and crashed:
                live.far.send()
            restored(live)
            clock.lap("退 Mac")
            far(live, clock, "back", until)

        def backward(clock, until):
            if not new:
                restored(live)
                return
            if live.far.started:                        # it may have gone back already. If it is lost, this Mac stays with the older one like it
                far(live, clock, "apply", until)
            replaced(live)
        try:
            hold(live, forward, backward)
        except Exception:
            if live.touched:
                after_failure(live)
            raise
    settle(live)
    if any(row["name"].endswith("/bookings.py") and row["old"] is None for row in live.far.rows):
        steps("预约表", "旧程序不会自己续这张表，现在这张 10 分钟就过期。要由人出一张新的：站点的预约表恢复命令，先看，再加 --go 放行号")


def ending(live, verb):
    """What it is like now that it did not work."""
    again = f"原因处理好以后同一条 {verb} 可以再跑" + (f"。这些 16 GiB 的旧票没有归还回执：{'；'.join(live.waiting)}" if live.waiting else "")
    if os.path.lexists(live.store / HELD):
        return "没做完，这台 Mac 的收单还停着，没有放开。马上重跑同一条命令，或跑 back。两条都认得现在的状态"
    if live.done:
        return f"文件都换好了，Mac 现在是 {live.table['to' if verb == 'apply' else 'from']}，收单也放开了，但后面的核对没过。" + ("要退就跑 back。" if verb == "apply" else "") + again
    if not live.touched:
        return f"{'没装' if verb == 'apply' else '没退'}，这一次什么都没换。{again}"
    now = version(live)
    if now is None:
        return f"没做完，Mac 上的文件有新有旧，收单没有停。{again}"
    far = {"lost": f"{sites.current.remote.upper()} 那一半做到哪一步不知道，", "failed": f"{sites.current.remote.upper()} 那一半没弄好，"}.get(live.far.state, "")
    return f"{'没装好' if verb == 'apply' else '没退好'}，已经放开收单。Mac 现在是 {now}，{far}" + ("还有没弄好的，见上面。" if live.left or far else "两边都照原样。") + again


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -B -m integration.hotfix", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    verbs = parser.add_subparsers(dest="verb", required=True)
    for name in ("prepare", "check", "apply", "back"):
        one = verbs.add_parser(name)
        one.add_argument("--private", type=Path, required=True)
        one.add_argument("--out", type=Path, required=True)
    sites.arguments(parser, verbs.choices.values())
    verbs.choices["prepare"].add_argument("--from", dest="old")
    verbs.choices["prepare"].add_argument("--ops-from", help="旧站点仓库标签，按其 ENGINE.lock 选择旧引擎")
    verbs.choices["apply"].add_argument("--approved-at", type=int, help="主人最近一次点过远端登录的 UTC 秒")
    verbs.choices["apply"].add_argument("--go", help="给旧短票补归还回执的放行号，msg_ 加 12 位。没有要补的就不用")
    options = parser.parse_args(argv)
    if getattr(options, "go", None) and not re.fullmatch("msg_[0-9a-f]{12}", options.go):
        parser.error("--go 要写成 msg_ 加 12 位")
    try:
        site = sites.select(options.site_dir)
        configure(site)
        checks.configure(site)
    except Refuse as error:
        print(error, file=sys.stderr)
        return 2
    os.environ["PATH"] = site.tool_path
    os.umask(0o077)
    if options.verb == "prepare":
        return files.report(lambda: prepare(options), f"预备好了，在 {options.out}。线上什么都没动", lambda: "没预备好，线上什么都没动")
    try:
        live = Live(options)
    except (OSError, ValueError, KeyError, Refuse) as error:
        print(f"原因：{error}\n什么都没动", flush=True)
        return 1
    run = {"check": lambda: (look(live), receipts_can(live, None), ready(live)), "apply": lambda: apply(live, options.approved_at, options.go), "back": lambda: back(live)}[options.verb]
    done = {"check": f"可以装 {live.table['to']}，什么都没动", "apply": f"两端都装好了 {live.table['to']}", "back": f"两端都已退回 {live.table['from']}"}[options.verb]
    if options.verb in ("apply", "back") and files.changes_seat_unit(live.far.rows):
        done += f"。{site.remote.upper()} 请核对 NeedDaemonReload，若为 yes，手工重载用户级 systemd 后才能开位"
    return files.report(run, done, lambda: "现在不能装，什么都没动" if options.verb == "check" else ending(live, options.verb))


if __name__ == "__main__":
    sys.exit(main())
