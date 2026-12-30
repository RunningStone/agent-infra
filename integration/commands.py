"""安装与核对命令。会改东西的默认只预览，加 --yes 才执行。"""
import argparse
import json
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

from . import compare, jobs, preflight, release
from .engine import DEFAULT_URL, Engine, Seen
from .render import CONFIG, MODULES, Refuse, build, load_settings, render_bundle

DEFAULT_HOME = "~/Library/Application Support/AgentInfra"
LLM_READY = ("select count(*) from llm_settings where enabled and "
             "(api_key <> '' or (provider = 'openai-codex' and model <> ''))")

WRITE_TOKEN = """sh -c 'umask 077; tr -d "\\r\\n" > /alertmanager/akmatori.bearer'"""


class Context:
    def __init__(self, args, home, hold=()):
        self.home = home
        self.values = load_settings(home.path, getattr(args, "site_dir", None))
        self.source = self.values.source
        if args.docker_host:
            self.values["DOCKER_HOST_URL"] = args.docker_host
        record = home.binding()
        url = self.values["DOCKER_HOST_URL"] or (record["url"] if record else DEFAULT_URL)
        self.engine = Engine(url, self.values["PROJECT"], hold)
        self.engine.replacing = release.replacing(home.operation())
        self.known = known_differences(self.values["SITE"], self.source.path)

    def repository_version(self):
        if self.source.ops_root:
            return release.repository_version(site_source=self.source)
        return release.repository_version()

    def look(self):
        """看一眼 Docker，并确认就是这个部署目录第一次用的那台、那个项目、那个现场。"""
        self.seen = Seen(self.engine)
        self.identity = {"url": self.engine.url, "id": self.seen.info["ID"], "name": self.seen.info["Name"],
                         "project": self.values["PROJECT"], "site": self.values["SITE"]}
        record = self.home.binding()
        if not record and (self.home.operation() or self.home.current()):
            raise Refuse("部署绑定 engine.json 不见了，没法确认这里装的是哪个项目。没有做任何事")
        for key, label in (("id", "Docker 编号"), ("project", "项目"), ("site", "现场")):
            if record and record.get(key) != self.identity[key]:
                raise Refuse(f"这个部署目录绑定的{label}是 {record.get(key)}，现在是另一个 {self.identity[key]}。没有做任何事")
        for number in self.engine.leftovers:
            print(f"有一个上次换到一半留下的容器 {number[:12]}，没有启动过。接着做或退回时会先清掉它")

    def look_to_change(self):
        """要改东西的命令再多查一条：这个项目有没有归别的部署目录管。"""
        self.look()
        owner = self.engine.owner()
        if owner and owner != os.path.realpath(self.home.path):
            raise Refuse(f"项目 {self.values['PROJECT']} 归另一个部署目录管：{owner}。没有做任何事")

    def installed(self):
        """没做完的操作要装哪些模块，否则已经装了哪些。"""
        operation = self.home.operation()
        if release.unfinished(operation) and operation["state"] == "forward":
            return self.home.load(operation["to"]).manifest["modules"]
        current = self.home.current()
        return current.manifest["modules"] if current else []

    def model(self, modules):
        return build(self.home.path, self.engine, self.values, modules, self.seen.containers)

    def checks(self, model):
        return preflight.check(self.home, self.engine, model, self.seen, not self.home.binding())


def pad(text, width):
    shown = sum(2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)
    return text + " " * max(0, width - shown)


def bad(rows):
    return [f"{name}：{detail}" for verdict, name, detail in rows if verdict in (preflight.BAD, preflight.UNKNOWN)]


def print_checks(rows, everything=True):
    for verdict, name, detail in rows:
        if everything or verdict != preflight.OK:
            print(f"  {pad(verdict, 5)}{pad(name, 20)}{detail}")


# ---- 只读命令 ----

def cmd_check(context, args):
    context.look()
    model = context.model(args.modules or context.installed() or MODULES)
    rows = context.checks(model)
    print(f"模块：{'、'.join(model.modules)}")
    print_checks(rows)
    print("配置内容在 up 和 upgrade 动手前检查，要用到镜像。")
    return 1 if bad(rows) else 0


def cmd_status(context, args):
    context.look()
    current, operation = context.home.current(), context.home.operation()
    containers = context.seen.containers
    if current:
        print(f"发布 {current.name}")
        services = {name: row["module"] for name, row in current.services.items()}
    elif containers:
        print("不归仓库管。下面是同名项目里在跑的容器：")
        rows = release.as_release(context.model(MODULES), "", "").services
        services = {name: row["module"] for name, row in rows.items() if name in containers}
    else:
        print("还没有安装。先看预览：agent-infra up")
        services = {}
    if release.unfinished(operation):
        doing = "退回" if operation["state"] == "back" else f"换到 {operation['to']}"
        print(f"有一次操作没做完：{doing}。重跑那条命令继续，或者 agent-infra rollback --yes")
    healthy = True
    for name in sorted(services, key=lambda name: (MODULES.index(services[name]), name)):
        container = containers.get(name)
        state = container["State"] if container else None
        if not state:
            text = "没有容器"
        elif not state["Running"]:
            text = "停着"
        else:
            text = {"healthy": "健康", "starting": "正在启动", "unhealthy": "不健康"}[
                (state.get("Health") or {}).get("Status", "healthy")]
        healthy = healthy and text == "健康"
        print(f"  {pad(services[name], 12)}{pad(name, 20)}{text}")
    for line in notices(context, set(services.values()), containers):
        print(line)
    return 0 if services and healthy and not release.unfinished(operation) else 1


def notices(context, modules, containers):
    """只看容器健康看不出来的事。"""
    engine, lines = context.engine, []
    if "scheduler" in modules:
        try:
            found = jobs.in_flight(engine, containers)
            lines.append(f"在途作业 {len(found)} 个" + ("：" + "、".join(number for number, _ in found) if found else ""))
        except Refuse:
            lines.append("在途作业：没查到")
        if "monitoring" in modules and "proxy" not in modules:
            lines.append("调度告警会响：没有装 proxy，监控取不到调度指标")
    if "operations" in modules:
        try:
            count = engine.exec(containers["postgres"]["Id"], "psql", "-U", "akmatori", "-d", "akmatori", "-Atc", LLM_READY)
            lines.append("智能运维未接通：还没有配置模型。做法见 docs/AFTER_INSTALL.md" if count.strip() == "0" else
                         "智能运维：模型已配置。这里只看配置，没有试调用")
        except (Refuse, KeyError):
            lines.append("智能运维有没有接通：没查到")
    if "monitoring" in modules:
        receiver = (containers.get("akmatori-api") or {}).get("State", {})
        if not context.values.get("AKMATORI_ALERT_SOURCE"):
            lines.append("告警没有接收方：只在本机页面能看到，不会通知任何人。做法见 docs/AFTER_INSTALL.md")
        elif not receiver.get("Running") or (receiver.get("Health") or {}).get("Status", "healthy") != "healthy":
            lines.append("告警的接收服务停了：Akmatori 没有装、没在运行或不健康，现在的告警送不出去")
        else:
            lines.append("告警的接收方已配置。有没有真的送到，这里看不出来，要试送一次。做法见 docs/AFTER_INSTALL.md")
    return lines


def known_differences(site, site_dir=None):
    path = Path(site_dir or CONFIG / site) / "known-differences.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def cmd_compare(context, args):
    context.look()
    current = context.home.current()
    if current and not set(args.modules) - set(current.manifest["modules"]):
        target, source = current, f"发布 {current.name}"
    else:
        version, _ = context.repository_version()
        target = release.as_release(context.model(args.modules or MODULES), version, "")
        source = f"仓库 {version}"
    expected = target.expected
    if args.modules:
        expected["hashes"] = {name: value for name, value in expected["hashes"].items()
                              if target.services[name]["module"] in args.modules}
    rows = compare.compare(context.engine, expected, context.seen.containers, context.known, args.read_containers)
    where = context.identity
    print(f"对比 {source} 和 {where['name']}（{where['url']}）上的项目 {where['project']}，现场 {where['site']}\nDocker 编号 {where['id']}")
    print(f"  {pad('服务', 20)}{pad('指纹', 8)}{pad('运行态', 8)}{pad('容器内', 8)}容器编号")
    for name, verdicts, notes, _ in rows:
        number = context.seen.containers.get(name, {}).get("Id", "没有")
        print(f"  {pad(name, 20)}{''.join(pad(verdict, 8) for verdict in verdicts)}{number[:12]}")
        for note in notes:
            print(f"      {note}")
    if compare.passed(rows):
        print("通过")
        return 0
    wrong, unread = ([row.service for row in rows if verdict in row.verdicts] for verdict in (compare.DIFFERENT, compare.UNCHECKED))
    if wrong or not unread:
        print(f"不通过：{'、'.join(wrong)} 和发布不一致" if wrong else "不通过：没有可以核的服务")
        return 1
    print(f"没有不一致。{'、'.join(unread)} 有没核到的，看上面写“未核”的那一栏" +
          ("" if args.read_containers else "。加 --read-containers exec 才会进容器读配置文件"))
    return 3


# ---- 会改东西的命令 ----

def confirm(args, blocks):
    """返回要不要真的执行。"""
    if blocks:
        print("现在不能执行：", *blocks, sep="\n  - ")
    elif not args.yes:
        print("这是预览，什么都没改。加 --yes 执行。")
    return args.yes and not blocks


def prepare_local(home, site_dir=None):
    """第一次用时放一份带说明的 local.env，已有的不动。"""
    path = home.path / "local.env"
    if not path.exists():
        example = Path(site_dir or CONFIG / "single-host") / "local.env.example"
        home._write(path, example.read_bytes() if example.exists() else f"SITE={example.parent.name}\n".encode())


def cmd_change(context, args):
    """up 和 upgrade。upgrade 不能点名，装了哪些就换哪些。"""
    kind, named = args.command, getattr(args, "modules", ())
    context.look_to_change()
    installed = context.installed()
    model = context.model(set(named) | set(installed) or MODULES)
    version, tagged = context.repository_version()
    planned = release.plan(kind, context.home, context.engine, context.seen, model, version, tagged,
                           named or model.modules, known=context.known, accept=getattr(args, "accept", ()),
                           adopt=getattr(args, "adopt", None), method=getattr(args, "read_containers", "exec"))
    rows = context.checks(model)
    blocks = bad(rows) + planned.blocks

    print(f"仓库 {version}　装到 {context.identity['name']}（{context.engine.url}）")
    print(f"发布 {planned.release.name}　模块 {'、'.join(model.modules)}")
    print_checks(rows, everything=False)
    for note in planned.notes:
        print(note)
    if planned.resume:
        print(f"接着做 {planned.resume['started_at']} 没做完的操作")
    if planned.services:
        print(f"会动这 {len(planned.services)} 个容器，按顺序：")
        for name in planned.services:
            print(f"  {pad(name, 20)}{planned.reasons[name]}")
        print("别的容器都不动")
    else:
        print("没有要动的容器")
    if not confirm(args, blocks):
        return 1 if blocks else 0

    prepare_local(context.home, context.source.path)
    context.home.bind(context.engine, context.identity)
    try:
        release.execute(kind, context.home, context.engine, planned, context.values, context.known)
    except (Refuse, KeyboardInterrupt) as reason:
        print(f"没有做完：{str(reason) or '被打断'}")
        if release.unfinished(context.home.operation()):
            print("继续：把同一条命令再跑一次。退回：agent-infra rollback --yes")
        else:
            print("没有开始换版本，退回依据也没变。看上面停在哪一步，处理后把同一条命令再跑一次。")
        return 1
    print("完成")
    after(context, model)
    return 0


def after(context, model):
    """装完要告诉使用者的事。口令只给读写的方法，不打印。"""
    containers, values, modules = context.engine.containers(), context.values, model.modules

    def inside(service, what, how=""):
        return f"docker --host '{context.engine.url}' exec {how}{containers[service]['Name'].lstrip('/')} {what}"

    print(f"设置在 {context.home.path / 'local.env'}")
    volumes = model.compose.get("volumes", {})
    external = any((volumes.get(name) or {}).get("external") for name in ("web-auth", "admin"))
    if external:
        print("登录凭据沿用外部凭据卷与宿主 state/access，本次操作未改动现有凭据")
    if "proxy" in modules and model.compose["services"]["proxy"].get("ports"):
        for module, title, port, where in (("monitoring", "看板", "OPS_PORT", ("proxy", "cat /auth/password")),
                                           ("operations", "Akmatori", "AKMATORI_PORT", ("akmatori-api", "cat /secret/password"))):
            if module in modules:
                url = f"{title} http://127.0.0.1:{values[port]}/"
                print(url if external else f"{url}　用户 admin，口令用这条命令看：{inside(*where)}")
    if "monitoring" in modules and not values.get("AKMATORI_ALERT_SOURCE"):
        print("接告警时用这条命令写口令：" + inside("alertmanager", WRITE_TOKEN, "-i "))
    for line in notices(context, set(modules), containers):
        print(line)


def cmd_init(context, args):
    context.look_to_change()
    model = context.model(args.modules or context.installed() or MODULES)
    rows = context.checks(model)
    services = ["init-" + module for module in model.modules if "init-" + module in model.compose["services"]]
    print("为这些模块准备数据卷和密钥，已有的不动：" + "、".join(model.modules))
    print_checks(rows, everything=False)
    blocks = bad(rows)
    if not services:
        blocks.append(f"{context.values['SITE']} 这个现场的密钥不由仓库生成")
    if not confirm(args, blocks):
        return 1 if blocks else 0
    prepare_local(context.home, context.source.path)
    context.home.bind(context.engine, context.identity)
    version, _ = context.repository_version()
    prepared = release.as_release(model, version, context.seen.compose_version)
    context.home.save(prepared, model.files)
    for image in context.engine.missing_images([model.compose["services"][name]["image"] for name in services]):
        context.engine.pull(image, context.values["PLATFORM"])
    for name in services:
        context.engine.run_once(context.home.compose_path(prepared.name), name)
    print(f"完成。设置在 {context.home.path / 'local.env'}，下一步：agent-infra up")
    return 0


def cmd_rollback(context, args):
    context.look_to_change()
    planned = release.rollback_plan(context.home, context.engine, context.known)
    operation = planned.operation
    if operation:
        target = operation["from"] or "安装之前"
        if operation["state"] == "undone":
            print(f"已经退回到 {target}，没有要做的")
            return 0
        print(f"从 {operation['to']} 退回到 {target}")
        for name, text in planned.steps:
            print(f"  {pad(name, 20)}{text}")
        if operation["back_to"] != operation["from"]:
            print("接管的服务不再归这个部署目录管")
    if not confirm(args, planned.blocks):
        return 1 if planned.blocks else 0
    try:
        release.execute_rollback(context.home, context.engine, planned, context.values["PLATFORM"], context.known)
    except (Refuse, KeyboardInterrupt) as reason:
        print(f"没有退完：{str(reason) or '被打断'}")
        print("继续：把 rollback --yes 再跑一次")
        return 1
    print("已退回")
    return 0


def cmd_stop(context, args):
    context.look_to_change()
    steps, blocks = release.stop_plan(context.home, context.engine, args.modules, context.known)
    print("会停下这些容器，数据都留着：" + "、".join(name for name, _ in steps) if steps else "没有要停的容器")
    if not confirm(args, blocks):
        return 1 if blocks else 0
    release.execute_stop(context.home, context.engine, steps)
    print("完成。重新启动：agent-infra up --yes")
    return 0


# ---- 命令行 ----

def parser():
    top = argparse.ArgumentParser(prog="agent-infra", description="安装、查看、升级和退回一套本机的 Agent-Infra。",
                                  epilog="会改东西的命令默认只预览，加 --yes 才执行。")
    shared = argparse.ArgumentParser(add_help=False)
    top.add_argument("--site-dir", type=Path, help="外部站点目录，默认读取 AGENT_INFRA_SITE_DIR")
    shared.add_argument("--site-dir", type=Path, default=argparse.SUPPRESS, help="外部站点目录")
    shared.add_argument("--home", help="部署目录，默认 " + DEFAULT_HOME)
    shared.add_argument("--docker-host", help="Docker 地址，默认是 Colima 的默认虚拟机")
    commands = top.add_subparsers(dest="command", required=True, metavar="命令")
    for name, action, text in (
        ("render", None, "离线渲染挂载文件和清单，无需运行 Docker"),
        ("init", cmd_init, "只准备数据卷和密钥。直接 up 也会做这一步"),
        ("check", cmd_check, "检查这台机器能不能装"),
        ("up", cmd_change, "安装，或者把停着的启动起来。可以只写要装的模块"),
        ("status", cmd_status, "看装了什么、健康不健康、哪些还没接通"),
        ("stop", cmd_stop, "停下来，数据都留着"),
        ("upgrade", cmd_change, "换到仓库现在的版本"),
        ("rollback", cmd_rollback, "退回到上一次操作之前"),
        ("compare", cmd_compare, "线上和发布逐项对比"),
    ):
        sub = commands.add_parser(name, parents=[shared], help=text, description=text)
        sub.set_defaults(action=action)
        if name == "render":
            sub.add_argument("--out", required=True, type=Path, help="新的输出目录")
        if name in ("init", "check", "up", "stop", "compare", "render"):
            sub.add_argument("modules", nargs="*", metavar="模块", help="、".join(MODULES) + "。不写就是全部")
        if name in ("init", "up", "stop", "upgrade", "rollback"):
            sub.add_argument("--yes", action="store_true", help="真的执行")
        if name == "upgrade":
            sub.add_argument("--accept", action="append", default=[], metavar="编号",
                             help="接纳一处和新版内容相同的线上改动。可以写多次")
        if name == "up":
            sub.add_argument("--adopt", choices=("cp", "exec"),
                             help="接管已经在跑、不是这个部署目录装的容器。要写明用哪种方法读容器里的文件")
        if name in ("compare", "upgrade"):
            sub.add_argument("--read-containers", choices=("cp", "exec"), default="exec" if name == "upgrade" else None,
                             help="用哪种方法进容器读配置文件。compare 不写就不读，报“未核”；upgrade 默认 exec")
    return top


def main(argv):
    args = parser().parse_args(argv)
    unknown = sorted(set(getattr(args, "modules", [])) - set(MODULES))
    try:
        if unknown:
            raise Refuse(f"没有 {'、'.join(unknown)} 这个模块。可以写：{'、'.join(MODULES)}")
        home = release.Home(args.home or os.environ.get("AGENT_INFRA_HOME") or DEFAULT_HOME)
        if args.command == "render":
            result = render_bundle(home.path, args.out, args.modules or MODULES, args.site_dir)
            print(f"已生成 {len(result['files'])} 个文件，清单在 {args.out / 'RENDER_MANIFEST.json'}")
            return 0
        if not getattr(args, "yes", False):
            return args.action(Context(args, home), args)
        with home.lock() as held:       # 先拿锁再读设置，核对的和执行的是同一份
            return args.action(Context(args, home, (held,)), args)
    except (Refuse, OSError, subprocess.TimeoutExpired, ValueError) as reason:
        print(f"拒绝：{reason}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("被打断。用 agent-infra status 看现在的样子", file=sys.stderr)
        return 130
