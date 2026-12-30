"""假的 Docker。容器只是字典，但形状和 docker inspect 一样，并且能在任意一步“断电”。"""
import contextlib
import copy
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from integration import commands
from integration.effective import BEHIND
from integration.engine import one_each
from integration.render import Refuse


class PowerCut(BaseException):
    """模拟进程在这里被杀掉。不是 Exception，所以不会被当成普通失败处理。"""


class Fuse:
    """数到第 n 步就断电。n 为 None 时从不断。"""

    def __init__(self, blow_at=None):
        self.blow_at = blow_at
        self.count = 0

    def step(self):
        self.count += 1
        if self.blow_at is not None and self.count == self.blow_at:
            raise PowerCut


def tarball(content, name="file"):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
    return stream.getvalue()


SERVICES = {
    # 名称: (模块, 依赖, 有没有可写的数据卷)
    "cm": ("scheduler", [], "cm-state"),
    "execute": ("scheduler", ["cm"], None),
    "submit": ("scheduler", ["cm"], "submit-state"),
    "prometheus": ("monitoring", [], "prom-data"),
    "alertmanager": ("monitoring", [], "alert-data"),
    "grafana": ("monitoring", [], None),
    "postgres": ("operations", [], "pg-data"),
    "akmatori-api": ("operations", ["postgres"], None),
    "proxy": ("proxy", [], None),
}


# 假 Docker 报告 aarch64，渲染时也用这台假机器的镜像锁。
ARM64_PLATFORM = SimpleNamespace(machine=lambda: "arm64")


class FakeEngine:
    url = "unix:///fake.sock"
    project = "agent-infra"

    def __init__(self):
        self.fuse = Fuse()
        self.projects = {}           # 项目: {服务: 容器}，同一台 Docker 上可以有几个项目
        self.spare = {}              # 服务: 换到一半时，用临时名建好的那个新容器
        self.replacing = None        # 这两个和真的 Engine 一样
        self.leftovers = []
        self.owners = {}             # 项目: 登记的部署目录
        self.keys = {}
        self.jobs = []
        self.queue_broken = False
        self.queue_reply = None      # 直接指定 condor_q 的回答
        self.unhealthy = set()       # 这些镜像起来以后不健康
        self.sick = lambda service, definition: False    # 或者照定义判断
        self.bad_config = False
        self.absent = set()          # 本机没有的镜像
        self.on_pull = lambda: None  # 下载期间发生的事
        self.images = {}             # 服务: 镜像，默认 example/<服务>
        self.edit = lambda compose: None    # 改仓库算出来的定义，当作新版
        self.not_loaded = {}         # 服务: 程序没在用现在这份配置的说法。None 是没有办法问
        self.silent = set()          # 这些服务问了不答
        self.behind = set()          # 这些服务自己好好的，是后面的 Prometheus 没应答
        self.extra_networks = {}     # 服务: [网络]，仓库新版里多出来的网络
        self.inside = {}             # 容器内路径，或者 服务:路径: 内容。默认和 Mac 上的来源文件相同
        self.serial = 0
        self.changes = []            # 每一次会改东西的调用

    @property
    def items(self):
        return self.projects.setdefault(self.project, {})

    @items.setter
    def items(self, value):
        self.projects[self.project] = value

    # ---- 只读 ----

    def info(self):
        return {"ID": "ENGINE-A", "Name": "fake", "ServerVersion": "29.5.2", "Architecture": "aarch64",
                "NCPU": 8, "MemTotal": 16 * 1024 ** 3}

    def compose_version(self):
        return "5.6.0"

    def compose_config(self, files, env, profiles):
        services, networks, volumes = {}, {"edge": {"name": "agent-infra_edge"}}, {}
        for name, (module, needs, volume) in SERVICES.items():
            if module not in profiles:
                continue
            mounts = []
            if name == "prometheus":
                mounts.append({"type": "bind", "source": env["FILE_MONITORING_RULES_YML"],
                               "target": "/etc/prometheus/rules.yml", "read_only": True})
            if name == "alertmanager":
                mounts.append({"type": "bind", "source": env["FILE_MONITORING_ALERTMANAGER_YML"],
                               "target": "/etc/alertmanager/alertmanager.yml", "read_only": True})
            if name == "prometheus-query":      # 平时不在上面的名单里，要用的测试自己加
                mounts.append({"type": "bind", "source": env["FILE_MONITORING_PROMETHEUS_QUERY_CONF"],
                               "target": "/etc/nginx/prometheus-query.conf", "read_only": True})
            if name == "proxy":
                mounts.append({"type": "bind", "source": env["FILE_PROXY_DEFAULT_CONF"],
                               "target": "/etc/nginx/conf.d/default.conf", "read_only": True})
            if volume:
                volumes[volume] = {"name": "agent-infra_" + volume}
                mounts.append({"type": "volume", "source": volume, "target": "/data"})
            services[name] = {
                "profiles": [module], "image": self.images.get(name, f"example/{name}@sha256:1"),
                "networks": {"edge": None}, "depends_on": {need: {} for need in needs}, "volumes": mounts,
                "cpus": 0.5, "mem_limit": "1000", "memswap_limit": "1000", "pids_limit": 160,
                "restart": "unless-stopped",
            }
            if name == "proxy":
                services[name]["ports"] = [{"host_ip": "127.0.0.1", "published": "18760", "target": 8080}]
            for network in self.extra_networks.get(name, []):
                networks[network] = {"name": "agent-infra_" + network}
                services[name]["networks"][network] = None
        for module in ("scheduler", "monitoring", "operations", "proxy"):
            if "init-" + module in profiles:
                services["init-" + module] = {"profiles": ["init-" + module], "image": "example/init@sha256:1",
                                              "volumes": []}
        compose = {"name": self.project, "services": services, "networks": networks, "volumes": volumes}
        self.edit(compose)
        return compose

    def compose_hashes(self, compose):
        return {name: hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
                for name, row in compose["services"].items()}

    def containers(self):
        found, self.leftovers = one_each(copy.deepcopy([*self.items.values(), *self.spare.values()]), self.replacing)
        return found

    def neighbours(self, containers=None):
        return 0

    def owner(self):
        return self.owners.get(self.project)

    def image_id(self, reference):
        return "" if reference in self.absent else "id of " + reference

    def missing_images(self, references):
        return sorted(self.absent & set(references))

    def loaded(self, service, container, files):
        """程序正在用的是不是这几份配置。真的那一套问法在 test_effective.py 里测。"""
        if service in self.silent:
            raise Refuse("没有回答")
        if service in self.behind:
            raise Refuse(BEHIND)
        return self.not_loaded.get(service, "")

    def exec(self, container, *command, timeout=30):
        item = next(item for items in self.projects.values() for item in items.values() if item["Id"] == container)
        if not item["State"]["Running"]:
            raise Refuse("容器没在运行")
        if command[0] == "condor_q":
            if self.queue_broken or item["State"]["Health"]["Status"] != "healthy":
                raise Refuse("queue")
            if self.queue_reply is not None:
                return self.queue_reply
            if "-totals" in command:
                return json.dumps([{"MyType": "Summary", "Jobs": len(self.jobs)}])
            # 真的 condor_q 在队列为空时什么都不输出
            return json.dumps([{"ClusterId": number, "ProcId": 0, "JobStatus": state}
                               for number, state in self.jobs]) if self.jobs else ""
        if command[0] == "psql":
            return "0\n"
        if command[0] == "cat":
            with tarfile.open(fileobj=io.BytesIO(self.copy_out(container, command[1]))) as archive:
                return archive.extractfile(archive.next()).read().decode()
        return ""

    def copy_out(self, container, target):
        service, item = next(pair for pair in self.items.items() if pair[1]["Id"] == container)
        for key in (f"{service}:{target}", target):
            if key in self.inside:
                return tarball(self.inside[key], Path(target).name)
        for mount in item["Mounts"]:
            if mount["Destination"] == target:
                return tarball(Path(mount["Source"]).read_bytes(), Path(target).name)
        raise Refuse("docker cp 失败：容器里没有这个文件")

    # ---- 会改东西 ----

    def _changing(self, *what):
        self.fuse.step()
        self.changes.append(what)

    def claim(self, owner):
        self.owners.setdefault(self.project, owner)

    def pull(self, reference, platform):
        self._changing("pull", reference)
        self.on_pull()
        self.absent.discard(reference)

    def check_config(self, definition, command):
        if self.bad_config:
            raise Refuse("rules.yml: could not parse expression")

    def run_once(self, file, service):
        self._changing("init", service)
        self.serial += 1
        self.keys.setdefault(service, self.serial)
        self.fuse.step()

    def up(self, file, service, start=True):
        self._changing("up" if start else "create", service)
        compose = json.loads(Path(file).read_text(encoding="utf-8"))
        definition = compose["services"][service]
        wanted = self.compose_hashes(compose)[service]
        old = self.items.get(service)
        if not old or old["Config"]["Labels"]["com.docker.compose.config-hash"] != wanted:
            fresh = self.make(service, definition, compose, wanted)
            if old:     # 真的 Compose 先用临时名建好新的，再停旧的、删旧的、改名。每两步之间都可能断
                assert service not in self.spare, "上次留下的还没清掉就又换"
                name, fresh["Name"] = fresh["Name"], f"/{old['Id'][:12]}_agent-infra-{service}-1"
                self.spare[service] = fresh
                self.fuse.step()
                old["State"]["Running"] = False
                self.fuse.step()
                del self.items[service]
                self.fuse.step()
                del self.spare[service]
                fresh["Name"] = name
            self.items[service] = fresh
            self.fuse.step()
        state = self.items[service]["State"]
        if start and not state["Running"]:
            self.serial += 1
            state.update(Running=True, StartedAt=f"2090-01-01T00:00:{self.serial % 60:02d}Z")
            broken = definition["image"] in self.unhealthy or self.sick(service, definition)
            state["Health"] = {"Status": "unhealthy" if broken else "healthy"}
        self.fuse.step()
        if start and state["Health"]["Status"] != "healthy":
            raise Refuse(f"container {service} is unhealthy")

    def stop(self, container):
        self._changing("stop", container)
        (item,) = [item for item in [*self.items.values(), *self.spare.values()] if item["Id"] == container] or [None]
        if not item:
            raise Refuse("docker stop 失败：找不到")
        item["State"]["Running"] = False
        self.fuse.step()

    def remove(self, container):
        self._changing("remove", container)
        self.items = {name: item for name, item in self.items.items() if item["Id"] != container}
        self.spare = {name: item for name, item in self.spare.items() if item["Id"] != container}
        self.fuse.step()

    def make(self, service, definition, compose, wanted):
        self.serial += 1
        mounts = []
        for mount in definition["volumes"]:
            row = {"Type": mount["type"], "Destination": mount["target"], "RW": not mount.get("read_only", False)}
            if mount["type"] == "volume":
                row["Name"] = compose["volumes"][mount["source"]]["name"]
            else:
                row["Source"] = mount["source"]
            mounts.append(row)
        return {
            "Id": f"{service}-{self.serial}", "Name": f"/agent-infra-{service}-1",
            "Image": self.image_id(definition["image"]),
            "Config": {"Image": definition["image"],
                       "Labels": {"com.docker.compose.service": service, "com.docker.compose.config-hash": wanted}},
            "State": {"Running": False, "StartedAt": "0001-01-01T00:00:00Z", "Health": {"Status": "starting"}},
            "HostConfig": {"NanoCpus": round(definition["cpus"] * 1e9), "Memory": int(definition["mem_limit"]),
                           "MemorySwap": int(definition["memswap_limit"]), "PidsLimit": definition["pids_limit"],
                           "RestartPolicy": {"Name": definition["restart"]}, "Tmpfs": None,
                           "PortBindings": {f"{port['target']}/tcp": [{"HostIp": port["host_ip"], "HostPort": port["published"]}]
                                            for port in definition.get("ports") or []}},
            "NetworkSettings": {"Networks": {compose["networks"][key]["name"]: {"Aliases": [service]}
                                             for key in definition["networks"]}},
            "Mounts": mounts,
        }

    # ---- 给断言用 ----

    def picture(self):
        """每个服务的定义指纹、是否在运行。编号和时间另外比。"""
        return {name: (item["Config"]["Labels"]["com.docker.compose.config-hash"], item["State"]["Running"])
                for name, item in [*self.items.items(), *((f"多出来的 {name}", item) for name, item in self.spare.items())]}


class CommandCase(unittest.TestCase):
    """跑真的命令行，底下换成假 Docker。"""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.home = self.folder / "home"
        self.engine = FakeEngine()
        self.version = "2.0.0"

        def connect(url, project, hold=()):
            self.engine.project = project
            return self.engine

        for target, value in (
            ("integration.commands.Engine", connect),
            ("integration.render.platform", ARM64_PLATFORM),
            ("integration.preflight.check", lambda *args: []),
            ("integration.release.repository_version", lambda *args: (self.version, True)),
        ):
            patch = mock.patch(target, value)
            patch.start()
            self.addCleanup(patch.stop)

    def call(self, command, *more, home=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = commands.main([command, "--home", str(home or self.home), *more])
        return code, out.getvalue()

    def done(self, *argv, **options):
        code, text = self.call(*argv, **options)
        self.assertEqual(code, 0, text)
        return text

    def refused(self, *argv, **options):
        """没有执行，也没有碰任何容器。返回说出的原因。"""
        before = {name: copy.deepcopy(items) for name, items in self.engine.projects.items() if items}
        code, text = self.call(*argv, **options)
        self.assertNotEqual(code, 0, text)
        self.assertEqual({name: items for name, items in self.engine.projects.items() if items}, before, text)
        return text

    def settings(self, home=None, **values):
        path = (home or self.home) / "local.env"
        path.parent.mkdir(exist_ok=True)
        path.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")
        path.chmod(0o600)

    def running(self, project="agent-infra"):
        return {name for name, item in self.engine.projects.get(project, {}).items() if item["State"]["Running"]}
