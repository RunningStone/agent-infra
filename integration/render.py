"""把仓库里的模板和现场的值合成一次部署的全部内容。render_bundle 只写新的输出目录。"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config"
DEPLOY = ROOT / "deploy"
GENERIC = "single-host"
MODULES = ("scheduler", "monitoring", "operations", "proxy")
PLACEHOLDER = re.compile(r"@@([A-Z0-9_]+)@@")


class Refuse(Exception):
    """给人看的拒绝原因。命令打印它，然后以非 0 退出。"""


# ---- 现场的值 ----

def read_env(path):
    """只认 KEY=VALUE、空行和 # 开头的说明。值里不做任何替换。"""
    values = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, equals, value = line.partition("=")
        if not equals or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise Refuse(f"{path.name} 第 {number} 行看不懂，应该写成 名称=值")
        if key in values:
            raise Refuse(f"{path.name} 第 {number} 行重复写了 {key}")
        values[key] = value.strip()
    return values


def image_lock():
    machine = {"x86_64": "amd64", "AMD64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
    path = DEPLOY / f"images.{machine}.env"
    if not path.exists():
        raise Refuse(f"没有 {machine} 平台的镜像锁")
    return read_env(path)


@dataclass(frozen=True)
class SiteSource:
    name: str
    path: Path
    ops_root: Path = None
    engine_lock: dict = None

    @classmethod
    def from_path(cls, site_dir):
        path = Path(site_dir).expanduser().resolve()
        if not path.is_dir():
            raise Refuse(f"找不到站点目录：{path}")
        for root in (path, *path.parents):
            lock = root / "ENGINE.lock"
            if lock.is_file():
                data = read_env(lock)
                if (data.get("SITE_SCHEMA") != "agent-infra.site-package/1"
                        or not all(data.get(key) for key in ("ENGINE_REPO", "ENGINE_TAG", "ENGINE_COMMIT", "DEFAULT_SITE"))):
                    raise Refuse("ENGINE.lock 格式不正确或字段不完整")
                return cls(path.name, path, root, data)
            if (root / ".git").exists():
                break
        return cls(path.name, path)

    @property
    def source_root(self):
        """未锁定的演示包也能按各自仓库核对文件。"""
        if self.ops_root:
            return self.ops_root
        fallback = self.path.parent.parent if self.path.parent.name == "sites" else self.path
        return next((p for p in (self.path, *self.path.parents) if (p / ".git").exists()), fallback)

    def resolve(self, source, engine_root=ROOT):
        if source.startswith("@engine/"):
            base, name = engine_root, source[8:]
        else:
            base, name = self.path, source.removeprefix("@site/")
        if not name or Path(name).is_absolute() or ".." in Path(name).parts:
            raise Refuse(f"来源路径无效：{source}")
        if base == self.path and not (base / name).exists():
            base = self.source_root
        path = base / name
        if path.resolve() != path:
            raise Refuse(f"来源不能经过符号链接：{source}")
        return path

    def verify(self, offline=False, engine_root=ROOT, require_tag=False):
        """未锁定的离线示例和内置配置不要求另一个 Git 仓。"""
        settings = self.path / "site.env"
        required = require_tag or (settings.exists() and read_env(settings).get("REQUIRE_TAG") == "yes")
        if self.ops_root is None and self.path.parent == engine_root / "config":
            return {}
        if offline and not required:
            return self.metadata(engine_root)
        return verify_engine_lock(self, engine_root)

    def metadata(self, engine_root=ROOT):
        if not self.ops_root:
            return {}

        def git(root, *words):
            result = subprocess.run(["git", "-C", str(root), *words], capture_output=True, text=True)
            return result.stdout.strip() if result.returncode == 0 else ""

        ops_tag = git(self.ops_root, "describe", "--tags", "--exact-match", "--match", "ops-v*", "HEAD")
        return {"engine_commit": git(engine_root, "rev-parse", "HEAD"),
                "engine_tag": git(engine_root, "describe", "--tags", "--exact-match", "HEAD"),
                "ops_commit": git(self.ops_root, "rev-parse", "HEAD"), "ops_version": ops_tag, "ops_tag": ops_tag}


def verify_engine_lock(site_dir, engine_root=ROOT):
    source = site_dir if isinstance(site_dir, SiteSource) else SiteSource.from_path(site_dir)
    if not source.engine_lock:
        raise Refuse("外部站点缺少 ENGINE.lock")
    for root in (engine_root, source.ops_root):
        status = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all"],
                                capture_output=True)
        if not (root / ".git").exists() or status.returncode or status.stdout:
            raise Refuse(f"需要干净的 Git 仓库：{root}")
    meta = source.metadata(engine_root)
    lock = source.engine_lock
    if (not re.fullmatch("[0-9a-f]{40}", lock["ENGINE_COMMIT"]) or lock["ENGINE_COMMIT"] != meta["engine_commit"]
            or lock["ENGINE_TAG"] != meta["engine_tag"]):
        raise Refuse("当前引擎与 ENGINE_TAG / ENGINE_COMMIT 不一致")
    if not meta["ops_tag"] or not meta["ops_commit"]:
        raise Refuse("站点仓库必须位于 ops-v* 标签")
    tracked = subprocess.run(["git", "-C", str(source.ops_root), "ls-files", "--error-unmatch", "ENGINE.lock"],
                             capture_output=True)
    if tracked.returncode:
        raise Refuse("ENGINE.lock 必须受版本控制")
    return meta


class Settings(dict):
    """保留来源，避免把仓库路径或版本当成 Compose 环境变量。"""

    def __init__(self, source, **values):
        super().__init__(values)
        self.source = source


def local_values(home):
    local = home / "local.env"
    private = {}
    if local.exists():
        if local.stat().st_mode & 0o077:
            raise Refuse(f"local.env 别人也能读。先执行：chmod 600 '{local}'")
        private = read_env(local)
    return private


def resolve_site(home, site_dir=None, *, private=None):
    private = local_values(home) if private is None else private
    site_dir = site_dir or os.environ.get("AGENT_INFRA_SITE_DIR")
    if site_dir:
        source = site_dir if isinstance(site_dir, SiteSource) else SiteSource.from_path(site_dir)
        if private.get("SITE", source.name) != source.name:
            raise Refuse("local.env 的 SITE 与 --site-dir 不一致")
    else:
        site = private.get("SITE", GENERIC)
        if not re.fullmatch(r"[\w-]+", site):
            raise Refuse("SITE 必须是现场名称，外部目录请用 --site-dir")
        source = SiteSource(site, CONFIG / site)
    if not (source.path / "site.env").is_file():
        raise Refuse(f"仓库里没有叫 {source.name} 的现场配置")
    return source


def load_settings(home, site_dir=None, *, offline=False):
    """后面的盖过前面的：镜像锁、工具版本、通用默认、现场默认、本机私有值。"""
    private = local_values(home)
    source = resolve_site(home, site_dir, private=private)
    values = Settings(source, SITE=source.name, DOCKER_HOST_URL="")
    values.update(image_lock())
    values.update(read_env(DEPLOY / "tools.env"))
    values.update(read_env(CONFIG / GENERIC / "site.env"))
    values.update(read_env(source.path / "site.env"))
    example = source.path / "local.env.example"
    known = set(values) | (set(read_env(example)) if example.exists() else set())
    unknown = sorted(set(private) - known)
    if unknown:
        raise Refuse("local.env 里有不认识的名称：" + "、".join(unknown))
    values.update(private)
    if values["SITE"] != source.name:
        raise Refuse("site.env 的 SITE 与目录名不一致")
    values.metadata = source.verify(offline, require_tag=values.get("REQUIRE_TAG") == "yes")
    return values


# ---- 挂进容器的文件 ----

def fill(text, values, name):
    """替换 @@名称@@。缺值或空值都报错，不留半成品。"""
    missing = sorted({key for key in PLACEHOLDER.findall(text) if not values.get(key)})
    if missing:
        raise Refuse(f"{name} 需要的值没有填：" + "、".join(missing))
    return PLACEHOLDER.sub(lambda match: values[match.group(1)], text)


def variable(module, name):
    return "FILE_" + re.sub(r"[^A-Z0-9]", "_", f"{module}_{name}".upper())


def templates(site, module):
    """{文件名: 路径}。现场目录里有同名文件就用现场的，否则用通用的。"""
    found = {}
    base = site.path if isinstance(site, SiteSource) else CONFIG / site
    for folder in (CONFIG / GENERIC / module, base / module):
        if folder.is_dir():
            found.update({path.name: path for path in sorted(folder.iterdir()) if path.is_file()})
    return found


def is_variant(name):
    """prometheus.scheduler.yml 是片段，alertmanager.connected.yml 是替换版。"""
    parts = name.split(".")
    return len(parts) == 3 and (parts[1] in MODULES or parts[1] == "connected")


def render_files(values, modules, site_source=None):
    """返回 {变量名: (文件名, 内容)}。片段只接在同一个目录的主文件后面。"""
    rendered = {variable("init", "initialize.sh"):
                ("initialize.sh", (DEPLOY / "init" / "initialize.sh").read_bytes())}
    for module in MODULES:
        for name, path in templates(site_source or getattr(values, "source", values["SITE"]), module).items():
            if is_variant(name):
                continue
            stem, _, suffix = name.partition(".")
            connected = path.with_name(f"{stem}.connected.{suffix}")
            if connected.exists() and values.get("AKMATORI_ALERT_SOURCE"):
                path = connected
            text = path.read_text(encoding="utf-8")
            for other in MODULES:
                fragment = path.with_name(f"{stem}.{other}.{suffix}")
                if other in modules and fragment.exists():
                    text += fragment.read_text(encoding="utf-8")
            rendered[variable(module, name)] = (name, fill(text, values, name).encode())
    return rendered


def digest(content):
    return hashlib.sha256(content).hexdigest()


# ---- 合成 ----

def compose_files(values, home, site_source=None):
    source = site_source or getattr(values, "source", None)
    site = source.path if source else CONFIG / values["SITE"]
    chosen = []
    for module in MODULES:
        own = site / "compose" / f"{module}.yaml"
        chosen.append(own if own.exists() else DEPLOY / "compose" / f"{module}.yaml")
    chosen.append(site / "compose.yaml")
    if values["MODEL_EGRESS"] not in ("yes", "no"):
        raise Refuse("MODEL_EGRESS 只能写 yes 或 no")
    if values["MODEL_EGRESS"] == "yes":
        chosen.append(site / "compose.model-egress.yaml")
        if not chosen[-1].exists():
            raise Refuse(f"{values['SITE']} 这个现场没有 MODEL_EGRESS=yes 的写法")
    if (home / "local.compose.yaml").exists():
        chosen.append(home / "local.compose.yaml")
    return chosen


class Model:
    """一次部署的全部内容，还没有写到任何地方。"""

    def __init__(self, values, modules, files, compose, hashes, host_files=None):
        self.values = values
        self.modules = modules          # 装了哪些模块
        self.host_files = host_files or {}  # 其中不挂进容器、给 Mac 上的程序用的
        self.files = {**files, **self.host_files}   # {部署目录里的绝对路径: 内容}
        self.compose = compose          # 算好的 Compose 配置
        self.hashes = hashes            # {服务: 配置指纹}，不含一次性容器

    @property
    def services(self):
        return sorted(self.hashes)

    @property
    def fingerprint(self):
        identity = [self.compose, self.modules]
        if self.host_files:     # 容器定义不变、只有它变了，也是另一个发布
            identity.append({Path(path).name: digest(content) for path, content in self.host_files.items()})
        whole = json.dumps(identity, sort_keys=True).encode()
        return digest(whole)[:8]


def is_oneshot(service):
    return service.startswith("init-")


def module_of(definition):
    return definition["profiles"][0].replace("init-", "", 1)


def file_paths(home, values, modules, site_source=None):
    """返回 ({变量名: 部署目录里的路径}, {路径: 内容})。"""
    variables, contents = {}, {}
    for key, (name, content) in render_files(values, modules, site_source).items():
        path = str(home / "files" / digest(content)[:16] / name)
        variables[key] = path
        contents[path] = content
    return variables, contents


def host_files(home, values, modules, site_source=None):
    """给 Mac 上的程序用的文件：和发布一起封存、一起退回，不挂进容器。现场在 site.env 里列出。"""
    source = site_source or getattr(values, "source", None)
    site = source.path if source else CONFIG / values["SITE"]
    found = {}
    for module in modules:
        for name in values.get(f"HOST_FILES_{module.upper()}", "").split():
            if Path(name).is_absolute() or ".." in Path(name).parts:
                raise Refuse("HOST_FILES 必须是相对路径")
            if name.startswith(("@engine/", "@site/")):
                path = (source or SiteSource(site.name, site)).resolve(name)
            else:
                candidates = [ROOT / "integration" / name, ROOT / "runtime" / name, site / name]
                path = next((p for p in candidates if p.is_file()), None)
            if path is None or not path.is_file() or path.resolve() != path:
                raise Refuse(f"HOST_FILES 来源无效：{name}")
            name, content = path.name, path.read_bytes()
            found[str(home / "files" / digest(content)[:16] / name)] = content
    return found


def build(home, engine, values, modules, others, site_source=None):
    """合成并算出指纹。engine 只用来调用 docker compose config。others 是同一个项目现有的容器。"""
    modules = [module for module in MODULES if module in modules]
    files = compose_files(values, home, site_source)
    variables, contents = file_paths(home, values, modules, site_source)
    if others:
        # 同一个项目里别的模块已经在跑，哪怕不归这个部署目录管，监控也要照看到
        every = engine.compose_config(files, dict(values, **variables), MODULES)["services"]
        present = set(modules) | {module_of(every[name]) for name in others if name in every}
        variables, contents = file_paths(home, values, present, site_source)
    profiles = modules + ["init-" + module for module in modules]
    compose = engine.compose_config(files, dict(values, **variables), profiles)
    compose = {key: value for key, value in compose.items() if not key.startswith("x-")}
    used = {mount["source"] for service in compose["services"].values()
            for mount in service.get("volumes", []) if mount["type"] == "bind"}
    files = {path: content for path, content in contents.items() if path in used}
    hashes = {name: value for name, value in engine.compose_hashes(compose).items() if not is_oneshot(name)}
    return Model(values, modules, files, compose, hashes, host_files(home, values, modules, site_source))


def offline_compose(files, env, modules):
    """只调用本地 Compose 解析器，隔离用户的 Docker 连接配置。"""
    clean = {key: os.environ[key] for key in ("PATH", "HOME", "DOCKER_CONFIG") if key in os.environ}
    clean["DOCKER_HOST"] = "unix:///dev/null"
    for command in (["docker", "compose"], ["docker-compose"]):
        if shutil.which(command[0]) and subprocess.run([*command, "version"], env=clean, capture_output=True,
                                                      timeout=20).returncode == 0:
            break
    else:
        return None
    args = [*command, "--project-name", env["PROJECT"], "--env-file", os.devnull]
    for module in modules:
        args += ["--profile", module, "--profile", "init-" + module]
    for path in files:
        args += ["-f", str(path)]
    done = subprocess.run([*args, "config", "--no-consistency", "--format", "json"],
                          env={**clean, **env, "DOCKER_HOST": clean["DOCKER_HOST"]}, capture_output=True, timeout=60)
    if done.returncode:
        from .engine import explain
        raise Refuse("Compose 离线解析失败：" + explain(done.stderr.decode(errors="replace")))
    return {k: v for k, v in json.loads(done.stdout).items() if not k.startswith("x-")}


def render_bundle(home, out, modules=MODULES, site_dir=None):
    """输出所有挂载文件和宿主文件。即使未安装 Compose 也能生成清单。"""
    values = load_settings(home, site_dir, offline=True)
    modules = [name for name in MODULES if name in modules]
    out = Path(out).expanduser().absolute()
    if out.exists() or out.is_symlink():
        raise Refuse(f"输出目录已经存在：{out}")
    variables, contents = file_paths(out, values, modules)
    host = host_files(out, values, modules)
    compose = offline_compose(compose_files(values, home), dict(values, **variables), modules)
    contents.update(host)
    manifest = {"schema": "agent-infra.render/1", "site": values["SITE"], "modules": modules,
                "variables": variables, "host_files": sorted(host),
                "files": {path: digest(data) for path, data in contents.items()}, **values.metadata}
    out.mkdir(mode=0o700, parents=True)
    for name, data in contents.items():
        target = Path(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o444)
    if compose is not None:
        (out / "compose.json").write_text(json.dumps(compose, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "RENDER_MANIFEST.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    return manifest
