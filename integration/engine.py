"""调用 Docker。每一条命令都写明地址和项目名，不看环境变量里的 DOCKER_HOST 和 context。"""
import json
import os
import re
import subprocess
import textwrap
from pathlib import Path

from . import effective
from .render import Refuse

DEFAULT_URL = f"unix://{Path.home()}/.colima/default/docker.sock"
WAIT_SECONDS = 300
OURS = "agent-infra："        # initialize.sh 自己说的话，里面没有配置内容

NOT_FOUND = "找不到"

# Docker 的报错会照抄配置内容，所以只认出位置和这几种原因，其余不显示
REASONS = (
    (r"Cannot connect to the Docker daemon|connection refused", "连不上 Docker"),
    (r"port is already allocated|address already in use", "端口被占用"),
    (r"No such file|Could not find the file", "容器里没有这个文件"),
    (r"No such (container|image|object|network|volume)|manifest unknown|not found", NOT_FOUND),
    (r"is unhealthy", "起来以后不健康"),
    (r"no space left", "磁盘满了"),
    (r"permission denied|unauthorized", "没有权限"),
    (r"i/o timeout|deadline exceeded|timed out", "超时"),
    (r"no matching manifest", "没有这个平台的镜像"),
    (r"parse|unmarshal|syntax|unknown directive|unexpected", "内容写错了"),
)
PLACE = re.compile(r"([\w-]+\.(?:ya?ml|conf|json|py|sh))(?:\W+yaml)?\W{0,3}(?:line )?(\d+)")


def explain(said):
    """把 docker 的报错换成位置和原因，不带配置里的值。"""
    ours = [line for line in said.splitlines() if line.startswith(OURS)]
    if ours:
        return ours[-1][len(OURS):]
    found = [f"{name} 第 {line} 行" for name, line in PLACE.findall(said)[-1:]] or \
        [f"第 {line} 行" for line in re.findall(r"\bline (\d+)", said)[-1:]]
    found += [f"缺少设置 {name}" for name in re.findall(r"required variable (\w+)", said)[:1]]
    found += [reason for pattern, reason in REASONS if re.search(pattern, said, re.I)][:1]
    return "，".join(found) or "原因没有照抄，里面可能有配置内容。照上面的步骤手工跑一次能看到"


def never_ran(container):
    return container["State"]["StartedAt"].startswith("0001-")


def one_each(items, replacing):
    """返回 ({服务: 容器}, [换到一半留下的容器编号])。replacing 是没做完的操作正在换的那一个，见 release.replacing。

    Compose 换容器时，先用“旧编号前 12 位_正式名”建好新的，再停旧的、删旧的、改名、启动。断在中间，就会留下
    那个临时名的。同一个服务、名字一字不差、没有启动过，才算是它。除此以外，一个服务有两个容器就拒绝，由人决定留哪个。
    """
    halfway = replacing and (replacing["service"], f"/{replacing['id'][:12]}_{replacing['name']}")
    found, leftovers = {}, []
    for item in items:
        service = item["Config"]["Labels"]["com.docker.compose.service"]
        if halfway == (service, item["Name"]) and never_ran(item):
            leftovers.append(item["Id"])
        elif service in found:
            both = (f"{each['Id'][:12]}（数据卷 {'、'.join(mount['Name'] for mount in each['Mounts'] if mount['Type'] == 'volume') or '无'}）"
                    for each in (found[service], item))
            raise Refuse(f"{service} 有两个容器：{'，'.join(both)}。先弄清该留哪个，删掉另一个再来")
        else:
            found[service] = item
    if len(leftovers) > 1:
        raise Refuse(f"换到一半留下的容器不止一个：{'、'.join(number[:12] for number in leftovers)}。先弄清是怎么来的")
    return found, leftovers


class Engine:
    def __init__(self, url, project, hold=()):
        self.url = url
        self.project = project
        self.hold = hold    # 执行锁的文件号，传给每个 docker 进程，见 Home.lock
        self.replacing = None   # 没做完的操作正在换哪个容器
        self.leftovers = []     # 最近一次查看时，换到一半留下的容器
        self.ids = {}       # 已经查到的镜像编号。锁里的镜像都带摘要，同一个名字不会变

    # ---- 底层 ----

    def run(self, *args, data=None, timeout=60, env=None, text=True):
        command = ["docker", "--host", self.url, *map(str, args)]
        clean = {key: os.environ[key] for key in ("PATH", "HOME", "DOCKER_CONFIG") if key in os.environ}
        clean.update(env or {})
        try:
            done = subprocess.run(command, input=data, capture_output=True, text=text, timeout=timeout, env=clean,
                                  pass_fds=self.hold)
        except FileNotFoundError:
            raise Refuse("找不到 docker 命令。安装方法见 README.md")
        except subprocess.TimeoutExpired:
            raise Refuse(f"docker {args[0]} 超过 {timeout} 秒没有返回")
        if done.returncode:
            said = done.stderr or done.stdout
            raise Refuse(f"docker {args[0]} 失败：" + explain(said if text else said.decode(errors="replace")))
        return done.stdout

    def compose(self, file, *args, **options):
        return self.run("compose", "--project-name", self.project, "--env-file", os.devnull,
                        "--profile", "*", "-f", file, *args, **options)

    # ---- 只读 ----

    def info(self):
        found = json.loads(self.run("info", "--format", "{{json .}}", timeout=20))
        if not found.get("ID"):
            raise Refuse(f"连不上 {self.url} 上的 Docker。它在运行吗？")
        return found

    def compose_version(self):
        return self.run("compose", "version", "--short", timeout=20).strip().lstrip("v")

    def compose_config(self, files, env, profiles):
        args = ["compose", "--project-name", self.project, "--env-file", os.devnull]
        for profile in profiles:
            args += ["--profile", profile]
        for file in files:
            args += ["-f", file]
        return json.loads(self.run(*args, "config", "--format", "json", env=env))

    def compose_hashes(self, compose):
        lines = self.compose("-", "config", "--hash", "*", data=json.dumps(compose)).splitlines()
        return dict(line.split() for line in lines if line.strip())

    def containers(self):
        """{服务: docker inspect 的原文}，只含本项目的常驻容器。"""
        ids = self.run("ps", "-aq", "--no-trunc", "--filter",
                       f"label=com.docker.compose.project={self.project}").split()
        items = json.loads(self.run("inspect", *ids)) if ids else []
        found, self.leftovers = one_each(
            [item for item in items if item["Config"]["Labels"].get("com.docker.compose.oneoff") != "True"], self.replacing)
        return found

    def neighbours(self, containers):
        """这台引擎上不属于本项目、正在运行的容器数。"""
        every = set(self.run("ps", "-q", "--no-trunc").split())
        return len(every - {item["Id"] for item in containers.values()})

    def owner(self):
        """这个项目登记给了哪个部署目录。登记写在一个空数据卷的标签里，跟着这台 Docker 走。"""
        try:
            return self.run("volume", "inspect", "--format", '{{index .Labels "agent-infra.home"}}', self.claim_name).strip()
        except Refuse as reason:
            if NOT_FOUND in str(reason):
                return None
            raise

    @property
    def claim_name(self):
        return self.project + ".deployment"

    def image_id(self, reference):
        """这个镜像在本机的编号，本机没有就是空的。"""
        if not self.ids.get(reference):
            try:
                self.ids[reference] = self.run("image", "inspect", "--format", "{{.Id}}", reference).strip()
            except Refuse:
                return ""
        return self.ids[reference]

    def missing_images(self, references):
        return [reference for reference in sorted(set(references)) if not self.image_id(reference)]

    def loaded(self, service, container, files):
        return effective.loaded(self, service, container, files)

    def read_yaml(self, *texts):
        """借 docker compose 把 YAML 读成数据：x- 开头的段落它原样放行。不连 Docker。"""
        document = "services: {x: {image: x}}\n" + "".join(
            f"x-{number}:\n{textwrap.indent(text, '  ')}\n" for number, text in enumerate(texts))
        found = json.loads(self.run("compose", "--project-name", "x", "--env-file", os.devnull, "-f", "-",
                                    "config", "--no-interpolate", "--format", "json", data=document))
        return [found[f"x-{number}"] for number in range(len(texts))]

    def exec(self, container, *command, timeout=30):
        return self.run("exec", container, *command, timeout=timeout)

    def copy_out(self, container, path):
        """用 docker cp 读容器里的一个文件，返回 tar 原文。"""
        return self.run("cp", "-L", f"{container}:{path}", "-", timeout=30, text=False)

    # ---- 会改东西，只在 --yes 之后调用 ----

    def claim(self, owner):
        """把项目登记给这个部署目录。已经登记过的不会被改，所以两个目录同时来也只有一个成功。"""
        self.run("volume", "create", "--label", "agent-infra.home=" + owner, self.claim_name)

    def pull(self, reference, platform):
        self.run("pull", "--quiet", "--platform", platform, reference, timeout=1800)

    def check_config(self, definition, command):
        """用这个服务自己的镜像检查它的配置文件。容器不联网，不挂数据卷，查完就删。"""
        args = ["run", "--rm", "--network", "none", "--pull", "never", "--entrypoint", command[0]]
        for mount in definition.get("volumes", []):
            if mount["type"] == "bind":
                args += ["--mount", f"type=bind,source={mount['source']},target={mount['target']},readonly"]
        self.run(*args, definition["image"], *command[1:], timeout=60)

    def run_once(self, file, service):
        self.compose(file, "run", "--rm", "--no-deps", "--quiet-pull", "-T", service, timeout=120)

    def up(self, file, service, start=True):
        """只动这一个服务，不顺依赖启动或重建别的。"""
        how = ["-d", "--wait", "--wait-timeout", WAIT_SECONDS] if start else ["--no-start"]
        self.compose(file, "up", *how, "--no-deps", "--no-build", "--pull", "never", service,
                     timeout=WAIT_SECONDS + 60)

    def stop(self, container):
        self.run("stop", container, timeout=120)

    def remove(self, container):
        """只删容器，数据卷留着。"""
        self.stop(container)
        self.run("rm", container)


class Seen:
    """某一刻这台 Docker 的样子。检查、预览和执行前的判断都用同一份，不各查各的。"""

    def __init__(self, engine):
        self.info = engine.info()
        self.compose_version = engine.compose_version()
        self.containers = engine.containers()
        self.others = engine.neighbours(self.containers)
