"""部署目录、发布，以及能扛中断的安装、升级和退回。

动手前先把“这次动哪几个、每个退回到哪”写进 operation.json。每动一个容器，先记下再动。
所以断在任何位置都能继续，也都能退回。`current` 只在全部就绪后才改。
"""
import contextlib
import copy
import fcntl
import json
import os
import subprocess
import time
from pathlib import Path

from . import compare, jobs
from .effective import BEHIND
from .jobs import unfinished
from .render import ROOT, Refuse, digest, is_oneshot, module_of

CONFIG_CHECKS = {
    "prometheus": ["promtool", "check", "config", "/etc/prometheus/prometheus.yml"],
    "alertmanager": ["amtool", "check-config", "/etc/alertmanager/alertmanager.yml"],
    "proxy": ["nginx", "-t"],
    # prometheus-query 在我们的现场监听固定地址，离开那条网络就检查不了，由健康等待兜底
}


# ---- 仓库版本 ----

def repository_version(root=ROOT, site_source=None):
    """返回 (版本, 是否正好是打了标签的提交)。"""
    if site_source is not None:
        site_source.verify(engine_root=root)
    base = (root / "VERSION").read_text(encoding="utf-8").strip()

    def git(*args):
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()

    try:
        commit = git("rev-parse", "--short=12", "HEAD")
        clean = not git("status", "--porcelain")
        tagged = "v" + base in git("tag", "--points-at", "HEAD").split()
    except (OSError, subprocess.CalledProcessError):
        return base + "-dev.nogit", False
    if clean and tagged:
        return base, True
    return f"{base}-dev.{commit}" + ("" if clean else ".dirty"), False


# ---- 部署目录 ----

class Release:
    def __init__(self, name, manifest, compose):
        self.name = name
        self.manifest = manifest
        self.compose = compose

    @property
    def services(self):
        return self.manifest["services"]

    @property
    def expected(self):
        """给 compare 用的样子。"""
        return {"compose": self.compose, "files": self.manifest["files"],
                "hashes": {name: row["hash"] for name, row in self.services.items()}}


def private(path, flags):
    return os.open(path, flags, 0o600)


class Home:
    def __init__(self, path):
        self.path = Path(path).expanduser().absolute()

    def _write(self, path, text, mode=0o600):
        """先写新文件并落盘，再改名。断电时要么是旧的，要么是新的。文件从创建那一刻起就只有自己能读。"""
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fresh = path.with_name(path.name + ".new")
        fresh.unlink(missing_ok=True)       # 上次断在改名之前留下的可能是只读的，直接打开会失败
        with open(fresh, "xb", opener=private) as stream:
            stream.write(text if isinstance(text, bytes) else text.encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(fresh, mode)
        os.replace(fresh, path)
        folder = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)

    def _read_json(self, path):
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None

    @contextlib.contextmanager
    def lock(self):
        """同一时间只让一个命令改这个部署目录。给出锁的文件号。

        锁也交给 docker 进程拿着：命令被 kill -9 时，它启动的 docker compose 还会接着跑，
        这时马上重跑会两个一起动手。让锁等到它也结束。
        """
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path.chmod(0o700)
        with open(self.path / "lock", "w", encoding="utf-8", opener=private) as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refuse("另一个命令，或者它留下的 docker 进程，正在改这个部署目录。等它做完再试")
            yield stream.fileno()

    # 部署绑定：哪台 Docker、哪个项目、哪个现场。第一次动手时写下，以后不变
    def binding(self):
        return self._read_json(self.path / "engine.json")

    def bind(self, engine, identity):
        """一个项目只认一个部署目录：先在 Docker 上登记，登记不到就不动手。"""
        me = os.path.realpath(self.path)
        engine.claim(me)
        if engine.owner() != me:
            raise Refuse(f"项目 {engine.project} 刚刚归了另一个部署目录。没有做任何事")
        if not self.binding():
            self._write(self.path / "engine.json", json.dumps(identity, ensure_ascii=False, indent=1))

    # 发布
    def current(self):
        path = self.path / "current"
        return self.load(path.read_text(encoding="utf-8").strip()) if path.exists() else None

    def set_current(self, name):
        if name is None:
            with contextlib.suppress(FileNotFoundError):
                (self.path / "current").unlink()
        else:
            self._write(self.path / "current", name + "\n")

    def compose_path(self, name):
        return self.path / "releases" / name / "compose.json"

    def load(self, name):
        folder = self.path / "releases" / name
        manifest, compose = self._read_json(folder / "manifest.json"), self._read_json(folder / "compose.json")
        if not manifest or not compose:
            raise Refuse(f"发布 {name} 的文件不完整")
        return Release(name, manifest, compose)

    def save(self, release, contents):
        for path, content in contents.items():
            target = Path(path)
            if target.exists():
                if target.read_bytes() != content:
                    raise Refuse(f"部署目录里的 {target.parent.name}/{target.name} 被改过，和它的指纹对不上")
            else:
                self._write(target, content, 0o444)
        folder = self.path / "releases" / release.name
        self._write(folder / "compose.json", json.dumps(release.compose, ensure_ascii=False, indent=1, sort_keys=True))
        self._write(folder / "manifest.json", json.dumps(release.manifest, ensure_ascii=False, indent=1, sort_keys=True))

    def intact(self, release):
        """发布用到的文件还在，内容也没变。"""
        for path, wanted in release.manifest["files"].items():
            content = compare.read_host(path)
            if content is None or digest(content) != wanted:
                raise Refuse(f"发布 {release.name} 的文件 {Path(path).name} 不见了或被改过，不能用它")

    # 操作记录
    def operation(self):
        return self._read_json(self.path / "operation.json")

    def record(self, operation):
        self._write(self.path / "operation.json", json.dumps(operation, ensure_ascii=False, indent=1))

    def finish(self, operation, state):
        operation["state"] = state
        operation["finished_at"] = now()
        self.record(operation)
        with open(self.path / "history.jsonl", "a", encoding="utf-8", opener=private) as stream:
            stream.write(json.dumps(operation, ensure_ascii=False) + "\n")


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---- 发布的内容 ----

def as_release(model, version, compose_version, name=None):
    services = {service: {"hash": value, "module": module_of(model.compose["services"][service]),
                          "image": model.compose["services"][service]["image"]}
                for service, value in model.hashes.items()}
    manifest = {
        "version": version, "site": model.values["SITE"], "project": model.values["PROJECT"],
        "modules": model.modules, "services": services, "compose_version": compose_version,
        "files": {path: digest(content) for path, content in model.files.items()},
    }
    if getattr(model.values, "metadata", None):
        manifest.update(model.values.metadata, engine_version=version)
    if model.host_files:
        manifest["host_files"] = sorted(model.host_files)
    return Release(name or f"v{version}-{model.fingerprint}", manifest, model.compose)


def in_order(services, compose):
    """先启动被依赖的。Submit 排在最后：它一启动就会派作业，这时别的都要已经就绪。"""
    ordered, pending = [], sorted(services, key=lambda name: (jobs.is_submit(name), name))
    while pending:
        for name in pending:
            needs = set(compose["services"][name].get("depends_on") or {})
            if not needs & (set(pending) - {name}):
                ordered.append(name)
                pending.remove(name)
                break
        else:
            raise Refuse("服务之间循环依赖：" + "、".join(pending))
    return ordered


def ready(container, wanted):
    """在运行、健康，而且就是这份定义。"""
    state = container["State"]
    return (compare.label_hash(container) == wanted and state["Running"]
            and (state.get("Health") or {}).get("Status", "healthy") == "healthy")


# ---- 线上现在的样子 ----

def compared(engine, release, names, containers, known, method):
    """线上和一份发布的对比，只看这几个服务。和 compare 命令是同一套判断。"""
    expected = dict(release.expected, hashes={name: release.services[name]["hash"] for name in names})
    return compare.compare(engine, expected, containers, known, method) if names else []


def data_mounts(release, name):
    """一个服务的持久挂载：{位置: (卷名或目录, 子路径, 能不能写)}。配置文件不算，它们跟着发布走。"""
    volumes = release.compose.get("volumes") or {}
    return {mount["target"]: (volumes[mount["source"]]["name"] if mount["type"] == "volume" else mount["source"],
                              (mount.get("volume") or {}).get("subpath", ""), not mount.get("read_only", False))
            for mount in release.compose["services"][name].get("volumes") or []
            if mount["source"] not in release.manifest["files"]}


def gate(engine, before, after, containers, names):
    """接管、升级和退回共用的放行条件。返回不能动手的原因。before 是操作前的发布，第一次安装时没有。

    持久挂载按两份发布的记录逐个比，容器在不在都比。容器在的，实际镜像和持久挂载还要和其中一份相同：
    标签可以照抄，不能证明它是谁做出来的。
    """
    def unlike(release, name):
        return [item for item in compare.differences(engine, name, release.compose["services"][name], release.compose,
                                                     containers[name], release.manifest["files"])
                if item.key == "镜像" or item.key.startswith("挂载 ")]

    found = []
    for name in names:
        records = [release for release in (before, after) if release and name in release.services]
        if len(records) == 2:
            old, new = (data_mounts(release, name) for release in records)
            places = sorted(target for target in {*old, *new} if old.get(target) != new.get(target))
            if places:
                found.append(f"{name} 的数据挂载 {'、'.join(places)} 会变。迁移数据不在这一版里做")
            if any(writable for _, _, writable in old.values()) and not compare.same_image(
                    *(release.compose["services"][name]["image"] for release in records)):
                found.append(f"{name} 有数据，又要换镜像。这一版不支持：退回旧镜像时可能读不了新格式的数据")
        if name in containers and all(unlike(release, name) for release in records):
            found.append(f"{name} 现在的镜像或数据挂载，和操作前后的发布都对不上。先弄清是谁换的")
    for kind, label in (("networks", "网络"), ("volumes", "数据卷")) if before else ():
        old, new = before.compose.get(kind) or {}, after.compose.get(kind) or {}
        found += [f"{label} {key} 的定义变了。Compose 会重建它，牵连别的服务，这一版不支持"
                  for key in sorted(set(old) & set(new)) if old[key] != new[key]]
    gone = sorted(set(before.services) - set(after.services)) if before else []
    if gone:
        found.append("这些服务在新版里没有了：" + "、".join(gone) + "。这一版不会自动删除")
    return found


def frozen(home, engine, model, release, current, names, containers, method):
    """退回的目标：把这几个服务现在的样子冻结成一份发布。返回 (发布, 它的文件)。

    调用前已经核过它们和候选版一样，所以定义照抄候选版。用到的静态文件从容器里读出来另存一份，
    线上那份以后再怎么改、删都不影响退回。网络和数据卷只记名字。
    """
    wanted = {release.services[name]["module"] for name in names}
    compose = copy.deepcopy(current.compose if current else dict(model.compose, services={}))
    compose["services"].update({name: copy.deepcopy(row) for name, row in model.compose["services"].items()
                                if name in names or name not in compose["services"] and module_of(row) in wanted})
    for kind in ("networks", "volumes"):
        compose[kind] = {**(model.compose.get(kind) or {}), **(compose.get(kind) or {})}
    manifest = copy.deepcopy(current.manifest if current else dict(release.manifest, version="live", services={}, files={}))
    if not current:
        manifest.pop("host_files", None)    # 从容器上看不出 Mac 上的程序原来用的是哪一份
    contents = {}
    for name in names:
        for mount in compose["services"][name].get("volumes") or []:
            if mount["source"] in model.files:
                content = compare.read_inside(engine, containers[name], mount["target"], method)
                mount["source"] = str(home.path / "files" / digest(content)[:16] / Path(mount["source"]).name)
                contents[mount["source"]] = content
                manifest["files"][mount["source"]] = digest(content)
    hashes = engine.compose_hashes(compose)
    for name in names:
        manifest["services"][name] = dict(release.services[name], hash=hashes[name])
    manifest["modules"] = [module for module in model.modules if module in wanted or module in manifest["modules"]]
    mark = digest(json.dumps(compose, sort_keys=True).encode())[:8]
    return Release(f"{current.name}+live-{mark}" if current else f"live-{mark}", manifest, compose), contents


# ---- 计划 ----

class Plan:
    """一次安装、升级或退回要做什么、为什么不能做。只读，算完可以直接丢掉。"""

    def __init__(self):
        self.release = None       # 要变成的发布
        self.contents = {}        # 它的文件，还有退回目标的文件
        self.origin = None        # 操作前实际的样子，退回时照它恢复容器
        self.back_to = None       # 操作前归这个部署目录管的发布，退回后仍归它管
        self.targets = ()         # 这次点名的模块
        self.named = []           # 这些模块里的服务
        self.services = []        # 按顺序要动的服务
        self.disturbed = []       # 其中正在用、会被停掉、删掉或重建的
        self.awake = set()        # 做完以后应该在运行的
        self.containers = {}      # 核对时看到的容器，动手前要还是它们
        self.new_modules = []     # 要先生成密钥的模块
        self.resume = None        # 没做完、可以继续的操作
        self.operation = None     # 要退回的操作
        self.steps = []           # 退回要做的 [(服务, 说明)]
        self.blocks = []          # 不能执行的原因
        self.notes = []
        self.reasons = {}         # 服务: 为什么动它


def plan(kind, home, engine, seen, model, version, tagged, targets, accept=(), adopt=None, known=(), method="exec"):
    """seen 是刚看到的 Docker，见 engine.Seen。targets 是点名的模块，只动它们。"""
    result = Plan()
    values, blocks = model.values, result.blocks
    result.release = release = as_release(model, version, seen.compose_version)
    result.contents = dict(model.files)
    current, operation, containers = home.current(), home.operation(), seen.containers
    result.containers = containers

    if values["REQUIRE_TAG"] == "yes" and (not tagged or "-rc." in version):
        blocks.append(f"这个现场只接受打了标签的正式版，现在是 {version}")
    if values["VERIFIED"] != "yes":
        blocks.append("这个平台没有验证过，不支持")

    if unfinished(operation):
        if operation["state"] == "forward" and operation["to"] == release.name:
            result.resume = operation
            targets = operation["targets"]
        elif operation["state"] == "back":
            blocks.append("上一次退回还没做完。先执行：agent-infra rollback --yes")
        else:
            blocks.append(f"上一次操作（到 {operation['to']}）没做完。用那一版的仓库重跑同一条命令，或者先退回：agent-infra rollback --yes")
    elif kind == "up" and current and current.manifest["version"] != version:
        blocks.append(f"装着的是 {current.manifest['version']}，仓库是 {version}。换版本请用 upgrade")
    elif kind == "upgrade" and not current:
        blocks.append("还没有装过。第一次安装请用 up")
    result.targets = [module for module in model.modules if module in targets]
    result.named = [name for name, row in release.services.items() if row["module"] in result.targets]

    managed = dict(current.services) if current else {}
    if result.resume:
        managed.update({name: release.services[name] for name in operation["services"]})
    strangers = sorted(set(containers) & set(release.services) - set(managed))
    if strangers and not adopt:
        blocks.append("这些容器不是用这个部署目录装的：" + "、".join(strangers)
                      + "。要接管它们，加 --adopt，做法见 docs/RELEASING.md")

    # 要动哪些。只看点名的模块；别的模块也会变的话，要一起点名
    also = sorted({row["module"] for name, row in release.services.items()
                   if name not in result.named and managed.get(name, row)["hash"] != row["hash"]})
    if also:
        blocks.append(f"这次也会改到 {'、'.join(also)}。请一起写上：{' '.join(result.targets + also)}")
    before = operation["restore"] if result.resume else {}
    for name in result.named:
        row, container = release.services[name], containers.get(name)
        was = before[name] if name in before else container and {"running": container["State"]["Running"]}
        if kind == "up" or not was or was["running"]:
            result.awake.add(name)
        if not container:
            result.reasons[name] = "新建"
        elif compare.label_hash(container) != row["hash"]:
            result.reasons[name] = "交给仓库管，重建" if name in strangers else "定义或配置变了，重建"
            result.disturbed.append(name)
        elif not container["State"]["Running"]:
            if name in result.awake:        # 升级时，停着的不带起来
                result.reasons[name] = "没在运行，启动"
        elif not ready(container, row["hash"]):
            if result.resume or container["State"]["Health"]["Status"] == "starting":
                result.reasons[name] = "还没就绪，再等一次"
            else:
                blocks.append(f"{name} 在运行但不健康，这次又不会动它。先看日志找原因")
    if any(jobs.is_scheduler(name, model.compose) for name in result.disturbed):
        for name in filter(jobs.is_submit, result.awake):
            result.reasons.setdefault(name, "先停下，等别的就绪再启动")
    result.services = in_order(result.reasons, model.compose)
    result.new_modules = [module for module in result.targets
                          if not current or module not in current.manifest["modules"]]
    blocks += jobs.blocks(values["SITE"], engine, operation, containers, model.compose, result.named, result.disturbed, known)
    result.origin = current
    if result.resume:
        result.origin = home.load(operation["from"]) if operation["from"] else None
    blocks += gate(engine, result.origin, release, containers, result.named)
    if result.resume:
        # 退回的依据以第一次动手前记下的为准，不重新判断
        extra = set(result.services) - set(operation["services"])
        if extra:
            blocks.append("名单以外的服务也变了：" + "、".join(sorted(extra)) + "。先退回再重来")
        return result

    result.back_to = current.name if current else None
    if current:
        if current.manifest["compose_version"] != seen.compose_version:
            blocks.append(f"上次用 Compose {current.manifest['compose_version']} 装的，现在是 {seen.compose_version}。"
                          "指纹算法可能变了，会误判成全部要重建")
        accepted, accept = set(), set(accept)
        rows = compared(engine, current, [name for name in result.named if name in current.services], containers, known, method)
        # 只有这个服务已经和候选版完全一样，才能接纳：那样候选版的定义就是它现在的样子，退回时照抄
        same = {row.service for row in compared(engine, release, [row.service for row in rows if row.items], containers, known, method)
                if all(item.key == "指纹" for item in row.items)}
        for row in rows:
            if kind == "upgrade" and release.services[row.service]["module"] == "monitoring" and compare.UNCHECKED in row.verdicts:
                blocks.append(f"{row.service} 有没核到的项目，不能升级：{'；'.join(row.notes)}。"
                              f"先用装着的那一版（{current.manifest['version']}）的仓库执行 up，启动好再升级")
                continue
            for item in row.items:
                number, line = compare.item_id(item), f"{item.service} 的{item.key}：{item.detail}"
                if item.live is None:       # up 要能把停了的服务重新启动，只在要重建它时才必须核到
                    if kind == "upgrade" or row.service in result.disturbed:
                        blocks.append(f"{line}，没法确认线上有没有被改过")
                    elif row.service == "prometheus-query" and BEHIND not in item.detail:
                        blocks.append(f"{line}。它在运行，却没法确认它放行哪些访问，这次又不会动它。先看日志，或者先 stop 再 up")
                    else:
                        result.notes.append(f"没核到：{line}。这次不动它")
                elif row.service not in same:
                    blocks.append(f"线上被改过 {number}　{line}。候选版和线上现在的样子还有不同，不能接纳。"
                                  "先弄清是谁改的；要收进来，就先发一个只含这处改动的版本")
                elif number in accept:
                    accepted.add(row.service)
                    accept.discard(number)
                    result.notes.append(f"接纳线上改动 {number}　{line}")
                else:
                    blocks.append(f"线上被改过 {number}　{line}。候选版里是同样的内容，确认后加 --accept {number}")
        if accept:
            blocks.append("没有这些编号：" + "、".join(sorted(accept)))
        if accepted and not blocks:
            result.origin, contents = frozen(home, engine, model, release, current, accepted, containers, method)
            result.back_to = result.origin.name
            result.contents.update(contents)
    if strangers and adopt:
        # 要接管的容器必须和仓库算出来的完全对得上，三栏都核过
        blocks += [f"{row.service} 和仓库对不上，不能接管：" + "；".join(row.notes or ["有没核到的项目"])
                   for row in compared(engine, release, strangers, containers, known, adopt) if not compare.passed([row])]
        if not blocks:
            result.origin, contents = frozen(home, engine, model, release, current, strangers, containers, adopt)
            result.contents.update(contents)
            result.notes.append("接管 " + "、".join(strangers) + f"。现在的样子冻结成 {result.origin.name}，"
                                "退回时照它恢复，并且不再归这个部署目录管")
    return result


# ---- 执行 ----

def same_container(operation, name, container, *releases):
    """现在的容器还是动手前那一个，或者是这次操作做出来的。都不是，就是别人换的。实际镜像和数据由 gate 核。"""
    before = operation["restore"][name]
    return not container or bool(before) and container["Id"] == before["id"] or name in operation["touched"] and \
        compare.label_hash(container) in {release.services[name]["hash"] for release in releases
                                          if release and name in release.services}


def execute(kind, home, engine, planned, values, known=(), say=print):
    """安装或升级。调用前已经拿到锁，并确认过没有 blocks。"""
    release, previous = planned.release, home.operation()
    path = home.compose_path(release.name)
    only_start = planned.origin and planned.origin.name == release.name and not planned.resume
    if planned.resume:
        operation = planned.resume
    else:
        operation = {
            "kind": kind, "state": "forward", "started_at": now(), "to": release.name,
            "from": planned.origin.name if planned.origin else None, "back_to": planned.back_to,
            "targets": planned.targets, "services": planned.services, "touched": [],
            "submit": (previous or {}).get("submit"),       # 上次 stop 停下的 Submit，这次仍算是我们停的
            "restore": {name: planned.containers.get(name) and {"id": planned.containers[name]["Id"],
                                                                "running": planned.containers[name]["State"]["Running"]}
                        for name in planned.named},
        }

    def bring_up():
        for name in planned.services:
            container = engine.containers().get(name)
            if not same_container(operation, name, container, planned.origin, release):
                raise Refuse(f"{name} 在这期间被别人换掉了，没有动它")
            say(f"启动 {name}")
            start = name in planned.awake
            if only_start:
                engine.up(path, name, start=start)
                continue
            submit = start and jobs.is_submit(name)     # 它要先建好、认准编号，再启动
            replace(home, engine, operation, path, name, container, start and not submit)
            if submit:
                jobs.start(home, engine, operation, path, name)
        settle(engine, {name: release.services[name]["hash"] for name in planned.awake})

    if only_start:
        # 发布没变，只是把停着的容器启动起来。不写操作记录，免得盖掉上一次升级的退回依据
        home.intact(release)
        bring_up()
        return
    if planned.origin and not planned.resume:
        home.save(planned.origin, {path: planned.contents[path] for path in planned.origin.manifest["files"]
                                   if path in planned.contents})
        home.intact(planned.origin)
    home.save(release, {path: planned.contents[path] for path in release.manifest["files"]})
    prepare(engine, planned, values, say)
    # 下载可能要很久，这期间也许又有人动了容器或提交了作业，所以再核一遍
    containers = engine.containers()
    late = gate(engine, planned.origin, release, containers, planned.named) + jobs.blocks(
        values["SITE"], engine, previous, containers, release.compose, planned.named, planned.disturbed, known)
    if late:
        raise Refuse("；".join(late))
    jobs.halt(home, engine, operation, release.compose, planned.disturbed, containers)
    tidy(engine, say)
    home.record(operation)
    for module in planned.new_modules:
        if "init-" + module in release.compose["services"]:
            say(f"准备密钥 {module}")
            engine.run_once(path, "init-" + module)
    bring_up()
    home.set_current(release.name)
    home.finish(operation, "done")


def prepare(engine, planned, values, say):
    """下载镜像，检查配置。写错的配置在这里就拦下，这时还没有动任何容器。"""
    services = planned.release.compose["services"]
    wanted = [services[name]["image"] for name in planned.services]
    wanted += [row["image"] for name, row in services.items() if is_oneshot(name) and module_of(row) in planned.new_modules]
    for image in engine.missing_images(wanted):
        say(f"下载 {image.partition('@')[0]}")
        engine.pull(image, values["PLATFORM"])
    for name in planned.services:
        if name in CONFIG_CHECKS:
            say(f"检查配置 {name}")
            engine.check_config(services[name], CONFIG_CHECKS[name])


def replace(home, engine, operation, path, name, container, start):
    """先记下要动哪个服务、换掉哪个编号，再动它。断在半路时，靠这条记录认出 Compose 留下的那个。"""
    if name not in operation["touched"]:
        operation["touched"].append(name)
    operation["replacing"] = engine.replacing = container and {
        "service": name, "id": container["Id"], "name": f"{engine.project}-{name}-1"}
    home.record(operation)
    engine.up(path, name, start=start)


def replacing(operation):
    """没做完的操作正在换哪个容器。已经做完或退回了，就不再有“换到一半”的。"""
    return operation.get("replacing") if unfinished(operation) else None


def tidy(engine, say):
    """清掉上次换到一半留下的容器。它没有启动过，数据卷留着。"""
    for number in engine.leftovers:
        say(f"清掉上次换到一半留下的容器 {number[:12]}")
        engine.remove(number)


def settle(engine, hashes):
    """都就绪了，而且每个服务只有一个容器。"""
    containers = engine.containers()
    if engine.leftovers:
        raise Refuse("还有换到一半留下的容器：" + "、".join(number[:12] for number in engine.leftovers))
    bad = [name for name, wanted in sorted(hashes.items())
           if name not in containers or not ready(containers[name], wanted)]
    if bad:
        raise Refuse("这些服务没有就绪：" + "、".join(bad))
    engine.replacing = None     # 都换完了，再多出来的就说不清了


def rollback_blocks(home, engine, planned, containers, known):
    """能不能退回。看计划时查一遍，下载完镜像、动手之前再查一遍。"""
    operation = planned.operation
    return gate(engine, planned.origin, planned.release, containers, operation["touched"]) + jobs.blocks(
        (home.binding() or planned.release.manifest)["site"], engine, operation, containers, planned.release.compose,
        operation["restore"], planned.disturbed, known)


def rollback_plan(home, engine, known=()):
    result = Plan()
    operation = result.operation = home.operation()
    if not operation:
        result.blocks.append("还没有做过安装或升级")
        return result
    if operation["state"] == "undone":
        return result
    if operation["state"] == "done" and operation["from"] is None:
        result.blocks.append("这是第一次安装，没有更早的发布可退。要停下来请用 stop")
        return result
    release = result.release = home.load(operation["to"])
    origin = result.origin = home.load(operation["from"]) if operation["from"] else None
    if origin:
        try:
            home.intact(origin)
        except Refuse as reason:
            result.blocks.append(str(reason))
    containers = result.containers = engine.containers()
    for name in operation["touched"]:
        before, container = operation["restore"][name], containers.get(name)
        if not same_container(operation, name, container, origin, release):
            result.blocks.append(f"{name} 后来被别人换掉了，不是这次操作留下的那个。先弄清是谁换的")
        elif before is None:
            if container:
                result.steps.append((name, "删掉容器，数据卷留着"))
                result.disturbed.append(name)
        elif not container or container["Id"] != before["id"] and compare.label_hash(container) != origin.services[name]["hash"]:
            result.steps.append((name, f"恢复到 {origin.name}"))
            result.disturbed += [name] if container else []
        elif container["State"]["Running"] != before["running"] or (
                before["running"] and not ready(container, compare.label_hash(container))):
            result.steps.append((name, "启动" if before["running"] else "停下，操作前它就没在运行"))
            if not before["running"] or compare.label_hash(container) != origin.services[name]["hash"]:
                result.disturbed.append(name)
    if any(jobs.is_scheduler(name, release.compose) for name in result.disturbed):
        result.steps += [(name, "先停下，等别的就绪再启动") for name, before in operation["restore"].items()
                         if jobs.is_submit(name) and before and before["running"] and name not in dict(result.steps)]
    result.blocks += rollback_blocks(home, engine, result, containers, known)
    return result


def execute_rollback(home, engine, planned, platform, known=(), say=print):
    """照操作记录恢复，不看 current。断了可以再跑，重复跑结果不变。"""
    operation, origin = planned.operation, planned.origin
    if operation["state"] == "undone":
        return
    names = [name for name, _ in planned.steps]
    # 旧镜像可能被清理过。先补齐，补不齐就停在这里，什么都还没动
    for image in engine.missing_images([origin.compose["services"][name]["image"] for name in names
                                        if operation["restore"][name]]):
        say(f"下载 {image.partition('@')[0]}")
        engine.pull(image, platform)
    containers = engine.containers()
    late = rollback_blocks(home, engine, planned, containers, known)
    if late:
        raise Refuse("；".join(late))
    operation["state"] = "back"
    jobs.halt(home, engine, operation, planned.release.compose, planned.disturbed, containers)
    home.record(operation)
    tidy(engine, say)

    def current(name):
        container = engine.containers().get(name)
        if (container or {}).get("Id") != planned.containers.get(name, {}).get("Id"):
            raise Refuse(f"{name} 在这期间被别人换掉了，没有动它")
        return container

    # 先删新加的，顺序和启动相反；再按启动顺序恢复旧的
    kept = {name for name in names if operation["restore"][name]}
    for name in reversed(in_order(set(names) - kept, planned.release.compose)):
        say(f"删除 {name}")
        engine.remove(current(name)["Id"])
    for name in in_order(kept, origin.compose) if kept else []:
        running = operation["restore"][name]["running"]
        say(f"恢复 {name}")
        replace(home, engine, operation, home.compose_path(origin.name), name, current(name), running)
        if not running:
            container = engine.containers()[name]
            if container["State"]["Running"]:
                engine.stop(container["Id"])
    # 没有要恢复的那些，动过又没换，保持原样
    settle(engine, {name: origin.services[name]["hash"] for name in kept if operation["restore"][name]["running"]})
    home.set_current(operation["back_to"])
    home.finish(operation, "undone")


def stop_plan(home, engine, modules, known=()):
    """返回 (要停的 [(服务, 容器)], 不能执行的原因)。"""
    current, operation = home.current(), home.operation()
    if unfinished(operation):
        return [], ["上一次操作没做完。先重跑那条命令，或者 rollback --yes"]
    if not current:
        return [], ["这个部署目录里还没有装过东西"]
    absent = sorted(set(modules) - set(current.manifest["modules"]))
    if absent:
        return [], ["没有装这些模块：" + "、".join(absent)]
    containers = engine.containers()
    named = [name for name, row in current.services.items() if not modules or row["module"] in modules]
    names = [name for name in named if name in containers and containers[name]["State"]["Running"]]
    names = in_order(names, current.compose)[::-1]
    blocks = [f"{name} 不是这份发布装的那个容器，先弄清是谁换的" for name in names
              if compare.label_hash(containers[name]) != current.services[name]["hash"]]
    return ([(name, containers[name]) for name in names],
            blocks + jobs.blocks((home.binding() or current.manifest)["site"], engine, operation, containers,
                                 current.compose, named, names, known))


def execute_stop(home, engine, steps, say=print):
    jobs.halt(home, engine, home.operation(), home.current().compose, dict(steps), dict(steps))
    for name, container in steps:
        say(f"停止 {name}")
        engine.stop(container["Id"])
