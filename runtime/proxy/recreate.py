#!/usr/bin/env python3
"""只重建本机上的 proxy 容器，打开 127.0.0.1:18760 和 18761，强校验外部凭据卷与 /auth/users 摘要不变，支持重复执行和退回。"""
import argparse
import contextlib
import copy
import fcntl
import http.client
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from integration import preflight, render
from integration.engine import DEFAULT_URL
from integration.render import CONFIG, DEPLOY, GENERIC, Refuse

SERVICE = "proxy"
OPS_PORT = 18760
OPS_PATH = "/ops/"
AKMATORI_PORT = 18761
AKMATORI_PATH = "/"
CONF_TARGET = "/etc/nginx/conf.d/default.conf"
AUTH_TARGET = "/auth"
AUTH_USERS = "/auth/users"
AUTH_VOLUME_KEY = "web-auth"
DEFAULT_AUTH_VOLUME = "agent-infra-dual-example_web-auth"
ENDPOINTS_8099 = ("/healthz", "/resident", "/pool", "/scratch")
WAIT_SECONDS = 120
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def resolve_site_dir(site_dir=None):
    raw = site_dir or os.environ.get("AGENT_INFRA_SITE_DIR")
    if raw:
        path = Path(raw).expanduser().resolve()
        if not (path / "site.env").is_file():
            raise Refuse(f"站点目录缺少 site.env：{path}")
        return path
    for candidate in ("dual-host-example", GENERIC):
        path = (CONFIG / candidate).resolve()
        if (path / "site.env").is_file():
            return path
    raise Refuse(f"找不到默认站点目录，请用 --site-dir 指定")


class SiteContext:
    """从 --site-dir 读取项目名、Compose 层、预期 proxy 配置与默认状态目录。"""

    def __init__(self, site_dir=None):
        self.site_dir = resolve_site_dir(site_dir)
        self.site_name = self.site_dir.name
        self.values = {}
        self.values.update(render.image_lock())
        self.values.update(render.read_env(DEPLOY / "tools.env"))
        self.values.update(render.read_env(CONFIG / GENERIC / "site.env"))
        self.values.update(render.read_env(self.site_dir / "site.env"))
        self.site_vars = (
            render.read_env(self.site_dir / "site-vars.env")
            if (self.site_dir / "site-vars.env").is_file()
            else {}
        )
        self.project = (
            self.values.get("PROJECT")
            or self.site_vars.get("COMPOSE_PROJECT")
            or "agent-infra"
        )
        self.container = f"{self.project}-{SERVICE}-1"
        self.entry_network = f"{self.project}_entry"
        own_conf = self.site_dir / "proxy/default.conf"
        self.repo_conf = own_conf if own_conf.is_file() else (CONFIG / GENERIC / "proxy/default.conf")
        dotdir = self.site_vars.get("RESIDENT_DOTDIR", ".agent-infra")
        generation = self.site_vars.get("GENERATION", "resident")
        self.default_state = Path.home() / dotdir / generation / "proxy-ports"

    def compose_files(self, values):
        chosen = []
        for module in render.MODULES:
            own = self.site_dir / "compose" / f"{module}.yaml"
            chosen.append(own if own.exists() else DEPLOY / "compose" / f"{module}.yaml")
        site_compose = self.site_dir / "compose.yaml"
        if not site_compose.is_file():
            raise Refuse(f"站点目录缺少 compose.yaml：{site_compose}")
        chosen.append(site_compose)
        if values.get("MODEL_EGRESS", "no") not in ("yes", "no"):
            raise Refuse("MODEL_EGRESS 只能写 yes 或 no")
        if values.get("MODEL_EGRESS") == "yes":
            egress = self.site_dir / "compose.model-egress.yaml"
            if not egress.is_file():
                raise Refuse(f"{self.site_name} 这个现场没有 MODEL_EGRESS=yes 的写法")
            chosen.append(egress)
        return chosen


def private_open(path, flags):
    return os.open(path, flags, 0o600)


def write_private(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fresh = path.with_name(path.name + ".new")
    fresh.unlink(missing_ok=True)
    with open(fresh, "xb", opener=private_open) as stream:
        stream.write(text if isinstance(text, bytes) else text.encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(fresh, mode)
    os.replace(fresh, path)


@contextlib.contextmanager
def state_lock(state_dir):
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state_dir, 0o700)
    with open(state_dir / "lock", "w", encoding="utf-8", opener=private_open) as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refuse("另一个 proxy 安装进程正在运行，等它做完再试")
        yield stream.fileno()


class Docker:
    def __init__(self, url, project, hold=()):
        self.url = url
        self.project = project
        self.hold = hold

    def run(self, *args, data=None, timeout=60, env=None):
        command = ["docker", "--host", self.url, *map(str, args)]
        clean = {key: os.environ[key] for key in ("PATH", "HOME", "DOCKER_CONFIG") if key in os.environ}
        clean.update(env or {})
        try:
            done = subprocess.run(
                command, input=data, capture_output=True, text=True, timeout=timeout,
                env=clean, pass_fds=self.hold,
            )
        except FileNotFoundError:
            raise Refuse("找不到 docker 命令")
        except subprocess.TimeoutExpired:
            raise Refuse(f"docker {args[0]} 超时（{timeout} 秒）")
        if done.returncode:
            detail = (done.stderr or done.stdout).strip().splitlines()
            raise Refuse(f"docker {args[0]} 失败：" + (detail[-1] if detail else f"退出 {done.returncode}"))
        return done.stdout

    def inspect_proxy(self):
        ids = self.run(
            "ps", "-aq", "--no-trunc",
            "--filter", f"label=com.docker.compose.project={self.project}",
            "--filter", f"label=com.docker.compose.service={SERVICE}",
        ).split()
        if not ids:
            raise Refuse(f"找不到项目 {self.project} 的 {SERVICE} 容器")
        if len(ids) > 1:
            raise Refuse(f"{SERVICE} 有多个容器（{'、'.join(cid[:12] for cid in ids)}），先清理再来")
        items = json.loads(self.run("inspect", ids[0]))
        if len(items) != 1:
            raise Refuse(f"读取 {SERVICE} 容器信息失败")
        return items[0]

    def inspect_optional(self, name):
        try:
            items = json.loads(self.run("inspect", name, timeout=20))
            return items[0] if items else None
        except Refuse:
            return None

    def network_inventory(self, name=None):
        filters = ["--filter", f"name={name}"] if name else []
        ids = self.run("network", "ls", "--quiet", "--no-trunc", *filters, timeout=20).split()
        if not ids:
            return []
        try:
            rows = json.loads(self.run("network", "inspect", *ids, timeout=20))
            if set(ids) != {row["Id"] for row in rows}:
                raise ValueError("网络列表已变化")
            return rows
        except (ValueError, TypeError, KeyError) as error:
            raise Refuse(f"读不了 Docker 网络清单：{error}") from error

    def remove_network(self, name):
        self.run("network", "rm", name, timeout=20)

    def image_platform(self, reference):
        try:
            return self.run("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", reference, timeout=20).strip()
        except Refuse:
            return ""

    def compose_config(self, files, env, profiles):
        args = ["compose", "--project-name", self.project, "--env-file", os.devnull]
        for profile in profiles:
            args += ["--profile", profile]
        for file in files:
            args += ["-f", file]
        return json.loads(self.run(*args, "config", "--format", "json", env=env))

    def compose_hashes(self, compose):
        lines = self.run(
            "compose", "--project-name", self.project, "--env-file", os.devnull,
            "--profile", "*", "-f", "-", "config", "--hash", "*", data=json.dumps(compose),
        ).splitlines()
        return dict(line.split() for line in lines if line.strip())

    def up_proxy(self, compose_file, force=False):
        extra = ["--force-recreate"] if force else []
        self.run(
            "compose", "--project-name", self.project, "--env-file", os.devnull, "--profile", "*",
            "-f", compose_file, "up", "-d", *extra, "--no-deps", "--no-build", "--pull", "never",
            "--wait", "--wait-timeout", WAIT_SECONDS, SERVICE,
            timeout=WAIT_SECONDS + 60,
        )

    def exec(self, container_id, *command, timeout=15):
        return self.run("exec", container_id, *command, timeout=timeout)

    def check_nginx_config(self, image, conf_source):
        self.run(
            "run", "--rm", "--network", "none", "--pull", "never", "--entrypoint", "nginx",
            "--mount", f"type=bind,source={conf_source},target={CONF_TARGET},readonly",
            image, "-t", timeout=30,
        )


def auth_volume_binding(container):
    """校验容器的 /auth 必须来自只读外部命名卷（默认 agent-infra-dual-example_web-auth）且未关闭 nocopy。"""
    mounts = [m for m in (container.get("Mounts") or []) if m.get("Destination") == AUTH_TARGET]
    if len(mounts) != 1:
        raise Refuse(f"容器缺少唯一的 {AUTH_TARGET} 凭据卷挂载")
    mount = mounts[0]
    if mount.get("Type") != "volume" or not mount.get("Name"):
        raise Refuse(f"容器的 {AUTH_TARGET} 不是命名数据卷挂载")
    if mount.get("RW", True):
        raise Refuse(f"容器的 {AUTH_TARGET} 凭据卷必须是只读挂载")
    for hm in ((container.get("HostConfig") or {}).get("Mounts") or []):
        if hm.get("Target") == AUTH_TARGET:
            vol_opts = hm.get("VolumeOptions") or {}
            if "NoCopy" in vol_opts and not vol_opts["NoCopy"]:
                raise Refuse(f"容器的 {AUTH_TARGET} 凭据卷禁止关闭 nocopy")
    return mount["Name"]


def auth_users_sha256(docker, container_id):
    """在容器内计算 /auth/users 的 SHA-256 摘要，绝不读取或打印凭据明文/哈希条目内容。"""
    output = docker.exec(
        container_id, "sh", "-ec",
        f"test -s {AUTH_USERS} && sha256sum {AUTH_USERS}",
    ).strip()
    digest_hex = (output.split() or [""])[0]
    if not SHA256_RE.fullmatch(digest_hex):
        raise Refuse(f"无法读取容器内 {AUTH_USERS} 的有效 SHA-256 摘要")
    return "sha256:" + digest_hex


def verify_target_auth_binding(target, expected_volume_name):
    """重建前硬约束校验：目标 Compose 不得含 init-proxy，且 web-auth 必须保持 external:true、同名、只读、nocopy。"""
    services = target.get("services") or {}
    if list(services) != [SERVICE] or any(name.startswith("init-") for name in services):
        raise Refuse(f"目标 Compose 只能包含 {SERVICE}，严禁包含初始化重置服务：{sorted(services)}")
    vol_def = (target.get("volumes") or {}).get(AUTH_VOLUME_KEY) or {}
    if vol_def.get("external") is not True or vol_def.get("name") != expected_volume_name:
        raise Refuse(
            f"目标 Compose 的 {AUTH_VOLUME_KEY} 必须保持 external=True 且绑定 {expected_volume_name}，"
            f"实际为 {vol_def!r}"
        )
    auth_mounts = [
        m for m in (services[SERVICE].get("volumes") or [])
        if m.get("target") == AUTH_TARGET
    ]
    if len(auth_mounts) != 1:
        raise Refuse(f"目标 Compose 的 {SERVICE} 缺少唯一的 {AUTH_TARGET} 卷挂载")
    item = auth_mounts[0]
    if item.get("type") != "volume" or item.get("source") != AUTH_VOLUME_KEY or item.get("read_only") is not True:
        raise Refuse(f"目标 Compose 的 {AUTH_TARGET} 必须是只读 {AUTH_VOLUME_KEY} 数据卷挂载")
    vol_opts = item.get("volume") or {}
    if "nocopy" in vol_opts and vol_opts["nocopy"] is not True:
        raise Refuse(f"目标 Compose 的 {AUTH_TARGET} 严禁关闭 nocopy")


def duration_str(ns):
    if not ns:
        return None
    if ns % 1_000_000_000 == 0:
        return f"{ns // 1_000_000_000}s"
    return f"{ns // 1_000_000}ms"


def short_key(name, project, used):
    base_prefix = project.rsplit("-", 1)[0]
    prefixes = "|".join(sorted({re.escape(project), re.escape(base_prefix)}, key=len, reverse=True))
    key = re.sub(rf"^(?:{prefixes})_", "", name)
    candidate = key
    index = 2
    while candidate in used:
        candidate = f"{key}_{index}"
        index += 1
    used.add(candidate)
    return candidate


def custom_labels(container):
    return {
        key: value for key, value in (container["Config"].get("Labels") or {}).items()
        if not key.startswith(("com.docker.compose.", "org.opencontainers.image.")) and key != "maintainer"
    }


def conf_mount_source(container):
    for mount in container.get("Mounts") or []:
        if mount.get("Destination") == CONF_TARGET:
            if mount.get("Type") != "bind":
                raise Refuse(f"旧容器的 {CONF_TARGET} 不是 bind 挂载")
            return mount.get("Source", "")
    raise Refuse(f"旧容器没有挂载 {CONF_TARGET}")


def compose_from_container(docker, container, project):
    """按现场容器的 docker inspect 还原出一份可重复启动的 Compose 定义。"""
    config = container["Config"]
    host = container["HostConfig"]
    image = config["Image"]
    platform = docker.image_platform(image) or "linux/arm64"
    svc = {
        "image": image,
        "platform": platform,
        "profiles": ["proxy"],
        "pull_policy": "never",
        "restart": (host.get("RestartPolicy") or {}).get("Name") or "unless-stopped",
        "stop_grace_period": f"{config.get('StopTimeout') or 25}s",
        "pids_limit": host.get("PidsLimit") or 160,
        "cpus": round((host.get("NanoCpus") or 0) / 1e9, 6),
        "mem_limit": str(host.get("Memory") or 0),
        "memswap_limit": str(host.get("MemorySwap") or 0),
    }
    if host.get("SecurityOpt"):
        svc["security_opt"] = list(host["SecurityOpt"])
    log_cfg = host.get("LogConfig") or {}
    if log_cfg.get("Type"):
        svc["logging"] = {"driver": log_cfg["Type"], "options": dict(log_cfg.get("Config") or {})}
    labels = custom_labels(container)
    if labels:
        svc["labels"] = labels
    tmpfs = host.get("Tmpfs") or {}
    if tmpfs:
        svc["tmpfs"] = [f"{path}:{opts}" if opts else path for path, opts in sorted(tmpfs.items())]
    hc = config.get("Healthcheck") or {}
    if hc.get("Test"):
        svc["healthcheck"] = {"test": list(hc["Test"])}
        for src, dst in (("Interval", "interval"), ("Timeout", "timeout"), ("StartPeriod", "start_period")):
            val = duration_str(hc.get(src))
            if val:
                svc["healthcheck"][dst] = val
        if hc.get("Retries") is not None:
            svc["healthcheck"]["retries"] = hc["Retries"]

    used_nets = set()
    networks_top, svc_nets = {}, {}
    cname = container["Name"].lstrip("/")
    cid_short = container["Id"][:12]
    for net_name, info in sorted((container.get("NetworkSettings") or {}).get("Networks", {}).items()):
        key = short_key(net_name, project, used_nets)
        networks_top[key] = {"external": True, "name": net_name}
        entry = {}
        ip = (info.get("IPAMConfig") or {}).get("IPv4Address")
        if ip:
            entry["ipv4_address"] = ip
        aliases = sorted({a for a in (info.get("Aliases") or []) if a not in (SERVICE, cname, cid_short)})
        if aliases:
            entry["aliases"] = aliases
        svc_nets[key] = entry
    svc["networks"] = svc_nets

    host_mounts = {m.get("Target"): m for m in (host.get("Mounts") or [])}
    used_vols = set()
    volumes_top, svc_vols = {}, []
    for mount in container.get("Mounts") or []:
        target = mount["Destination"]
        ro = not mount.get("RW", True)
        if mount["Type"] == "bind":
            item = {"type": "bind", "source": mount["Source"], "target": target, "read_only": ro}
            bind_opts = (host_mounts.get(target) or {}).get("BindOptions") or {}
            if "CreateHostPath" in bind_opts:
                item["bind"] = {"create_host_path": bind_opts["CreateHostPath"]}
            svc_vols.append(item)
        elif mount["Type"] == "volume":
            vol_name = mount["Name"]
            key = short_key(vol_name, project, used_vols)
            volumes_top[key] = {"external": True, "name": vol_name}
            item = {"type": "volume", "source": key, "target": target, "read_only": ro}
            vol_opts = (host_mounts.get(target) or {}).get("VolumeOptions") or {}
            extras = {}
            if vol_opts.get("NoCopy"):
                extras["nocopy"] = True
            if vol_opts.get("Subpath"):
                extras["subpath"] = vol_opts["Subpath"]
            if extras:
                item["volume"] = extras
            svc_vols.append(item)
    svc["volumes"] = svc_vols

    ports = []
    for container_port, bindings in sorted((host.get("PortBindings") or {}).items()):
        target_port, _, proto = container_port.partition("/")
        for binding in bindings or []:
            ports.append({
                "host_ip": binding.get("HostIp") or "",
                "published": str(binding["HostPort"]),
                "target": int(target_port),
                "protocol": proto or "tcp",
                "mode": "host",
            })
    if ports:
        svc["ports"] = ports

    raw_compose = {"name": project, "services": {SERVICE: svc}, "networks": networks_top, "volumes": volumes_top}
    return normalize_compose(docker, raw_compose, project)


def normalize_compose(docker, compose, project):
    return json.loads(docker.run(
        "compose", "--project-name", project, "--env-file", os.devnull, "--profile", "*",
        "-f", "-", "config", "--format", "json", data=json.dumps(compose),
    ))


def detect_edge_ip(container, project):
    nets = (container.get("NetworkSettings") or {}).get("Networks") or {}
    base_prefix = project.rsplit("-", 1)[0]
    for candidate in (f"{project}_edge", f"{base_prefix}_edge", DEFAULT_AUTH_VOLUME.replace("_web-auth", "_edge")):
        ip = ((nets.get(candidate) or {}).get("IPAMConfig") or {}).get("IPv4Address")
        if ip:
            return ip
    for net_name, info in sorted(nets.items()):
        if net_name.endswith("_edge"):
            ip = ((info or {}).get("IPAMConfig") or {}).get("IPv4Address")
            if ip:
                return ip
    return None


def target_compose(docker, container, ctx):
    """用通用 proxy + 站点 Compose 模板生成只含 proxy 的目标定义，保留现场标签、edge IP 和挂入路径。"""
    conf_source = conf_mount_source(container)
    conf_path = Path(conf_source)
    if not conf_path.is_file():
        raise Refuse(f"找不到现场的 proxy 配置文件：{conf_source}")
    if conf_path.read_bytes() != ctx.repo_conf.read_bytes():
        raise Refuse(f"现场配置文件 {conf_source} 与站点配置 {ctx.repo_conf} 不一致，先同步或跑热修")

    values = dict(ctx.values, SITE=ctx.site_name, MODEL_EGRESS="no")
    compose_list = ctx.compose_files(values)
    env = {}
    for path in compose_list:
        for var in re.findall(r"\$\{([A-Z0-9_]+):\?", path.read_text(encoding="utf-8")):
            env.setdefault(var, "unused")
    env.update(values)
    env["FILE_PROXY_DEFAULT_CONF"] = conf_source

    override_svc = {}
    labels = custom_labels(container)
    if labels:
        override_svc["labels"] = labels
    edge_ip = detect_edge_ip(container, ctx.project)
    if edge_ip:
        override_svc["networks"] = {"edge": {"ipv4_address": edge_ip}}

    with tempfile.TemporaryDirectory(prefix="proxy-ports-") as tmp:
        override_file = Path(tmp) / "override.json"
        override_file.write_text(json.dumps({"services": {SERVICE: override_svc}}), encoding="utf-8")
        full = docker.compose_config([*compose_list, override_file], env, ["proxy"])

    proxy_def = copy.deepcopy(full["services"][SERVICE])
    used_nets = set(proxy_def.get("networks") or {})
    used_vols = {m["source"] for m in proxy_def.get("volumes") or [] if m.get("type") == "volume"}
    return {
        "name": full["name"],
        "services": {SERVICE: proxy_def},
        "networks": {k: v for k, v in (full.get("networks") or {}).items() if k in used_nets},
        "volumes": {k: v for k, v in (full.get("volumes") or {}).items() if k in used_vols},
    }


def entry_subnet(target):
    try:
        config, = target["networks"]["entry"]["ipam"]["config"]
        return ipaddress.IPv4Network(config["subnet"])
    except (KeyError, TypeError, ValueError) as error:
        raise Refuse("Compose 的 entry 必须登记一个固定的 IPv4 网段") from error


def network_subnets(network):
    try:
        return [ipaddress.ip_network(row["Subnet"]) for row in (network["IPAM"]["Config"] or []) if row.get("Subnet")]
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise Refuse(f"读不了 Docker 网络 {network['Name']} 的网段") from error


def ensure_entry_network(docker, entry_network, wanted):
    present = False
    for network in docker.network_inventory():
        name, subnets = network["Name"], network_subnets(network)
        if name == entry_network:
            if present:
                raise Refuse(f"Docker 中有多个同名网络 {name}")
            if subnets != [wanted]:
                actual = "、".join(map(str, subnets)) or "没有网段"
                raise Refuse(f"同名网络 {name} 网段不符（现有 {actual}，要求 {wanted}）")
            present = True
        else:
            for subnet in subnets:
                if subnet.version == wanted.version and subnet.overlaps(wanted):
                    raise Refuse(f"entry 网段 {wanted} 与 Docker 网络 {name} 的 {subnet} 重叠")
    return present


def bound_ports(container):
    return sorted(
        (bind.get("HostIp", ""), str(bind["HostPort"]), port)
        for port, binds in ((container.get("HostConfig") or {}).get("PortBindings") or {}).items()
        for bind in binds or []
    )


def http_get(host, port, path, host_header, method="GET", extra_headers=None):
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        headers = {"Host": host_header, **(extra_headers or {})}
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status, dict(resp.getheaders())
    finally:
        conn.close()


def web_probe_ports():
    return (OPS_PORT, AKMATORI_PORT)


def web_probe_targets():
    ops_port, akmatori_port = web_probe_ports()
    return ((ops_port, OPS_PATH), (akmatori_port, AKMATORI_PATH))


def check_web_ports():
    for port, path in web_probe_targets():
        url = f"http://127.0.0.1:{port}{path}"
        try:
            status, headers = http_get("127.0.0.1", port, path, f"127.0.0.1:{port}")
        except OSError as error:
            raise Refuse(f"{url} 连不上：{error}")
        if status != 401:
            raise Refuse(f"{url} 未输入口令应回 401，实际回 {status}")
        auth_header = next((v for k, v in headers.items() if k.lower() == "www-authenticate"), "")
        if "basic" not in auth_header.lower():
            raise Refuse(f"{url} 缺少 Basic 认证头")

        bad_status, _ = http_get("127.0.0.1", port, path, f"localhost:{port}")
        if bad_status != 403:
            raise Refuse(f"{url} 错误 Host 应回 403，实际回 {bad_status}")

    _, akmatori_port = web_probe_ports()
    akmatori_host = f"127.0.0.1:{akmatori_port}"
    for blocked in ("/webhook", "/mcp", "/setup", "/auth/setup"):
        blocked_url = f"http://127.0.0.1:{akmatori_port}{blocked}"
        blocked_status, _ = http_get("127.0.0.1", akmatori_port, blocked, akmatori_host)
        if blocked_status != 403:
            raise Refuse(f"{blocked_url} 应拦截回 403，实际回 {blocked_status}")
    bad_origin_status, _ = http_get(
        "127.0.0.1", akmatori_port, "/auth/login", akmatori_host,
        method="POST", extra_headers={"Origin": "http://example.com"},
    )
    if bad_origin_status != 403:
        raise Refuse(f"http://127.0.0.1:{akmatori_port}/auth/login 跨源 Origin 应回 403，实际回 {bad_origin_status}")
    write_api_status, _ = http_get("127.0.0.1", akmatori_port, "/api/incidents", akmatori_host, method="POST")
    if write_api_status != 403:
        raise Refuse(f"http://127.0.0.1:{akmatori_port}/api/incidents 写方法应回 403，实际回 {write_api_status}")


def check_8099(docker, project, container_id):
    for path in ENDPOINTS_8099:
        body = docker.exec(container_id, "wget", "-qO-", "-T", "5", f"http://127.0.0.1:8099{path}")
        if path == "/healthz" and body.strip() != "ok":
            raise Refuse(f"8099 {path} 返回异常：{body!r}")
        if not body.strip():
            raise Refuse(f"8099 {path} 返回空内容")
    prom = docker.inspect_optional(f"{project}-prometheus-1")
    if prom and (prom.get("State") or {}).get("Running"):
        reply = docker.exec(prom["Id"], "/bin/wget", "-qO-", "-T", "3", "http://proxy:8099/healthz")
        if reply.strip() != "ok":
            raise Refuse(f"Prometheus 访问 proxy:8099/healthz 返回异常：{reply!r}")


def wait_healthy(docker, container_name, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        container = docker.inspect_proxy()
        state = container.get("State") or {}
        health = (state.get("Health") or {}).get("Status")
        if state.get("Running") and health == "healthy":
            return container
        if time.monotonic() >= deadline:
            raise Refuse(f"{container_name} 未健康（running={state.get('Running')}, health={health}）")
        time.sleep(2)


def verify_auth_invariants(docker, container, expected_auth_volume=None, expected_auth_sha256=None):
    actual_volume = auth_volume_binding(container)
    if expected_auth_volume and actual_volume != expected_auth_volume:
        raise Refuse(f"{AUTH_TARGET} 外部凭据卷绑定发生变化：{actual_volume} != {expected_auth_volume}")
    actual_sha = auth_users_sha256(docker, container["Id"])
    if expected_auth_sha256 and actual_sha != expected_auth_sha256:
        raise Refuse(f"{AUTH_USERS} 凭据文件 SHA-256 摘要发生变化（{actual_sha[:19]} != {expected_auth_sha256[:19]}），严禁重置个人登录凭据")
    return actual_volume, actual_sha


def expected_networks_for(ctx, target=None):
    if target and target.get("networks"):
        return {net["name"] for net in target["networks"].values() if net.get("name")}
    base_prefix = ctx.project.rsplit("-", 1)[0]
    return {f"{base_prefix}_edge", f"{ctx.project}_telemetry", f"{ctx.project}_web", ctx.entry_network}


def verify_new_proxy(
    docker,
    ctx,
    expected_hash=None,
    *,
    target=None,
    expected_auth_volume=None,
    expected_auth_sha256=None,
):
    container = wait_healthy(docker, ctx.container)
    if container["Name"].lstrip("/") != ctx.container:
        raise Refuse(f"容器名不对：{container['Name']}")
    if expected_hash:
        actual_hash = (container["Config"].get("Labels") or {}).get("com.docker.compose.config-hash", "")
        if actual_hash != expected_hash:
            raise Refuse(f"新容器配置指纹对不上：{actual_hash[:12]} != {expected_hash[:12]}")
    wanted_ports = [("127.0.0.1", str(OPS_PORT), "8080/tcp"), ("127.0.0.1", str(AKMATORI_PORT), "8081/tcp")]
    if bound_ports(container) != wanted_ports:
        raise Refuse(f"端口映射不对：{bound_ports(container)}")
    nets = set((container.get("NetworkSettings") or {}).get("Networks", {}))
    needed = expected_networks_for(ctx, target)
    if not needed <= nets:
        raise Refuse(f"缺少网络：{'、'.join(sorted(needed - nets))}")
    verify_auth_invariants(
        docker, container,
        expected_auth_volume=expected_auth_volume,
        expected_auth_sha256=expected_auth_sha256,
    )
    check_web_ports()
    check_8099(docker, ctx.project, container["Id"])
    return container


def verify_old_proxy(
    docker,
    ctx,
    expected_hash=None,
    *,
    expected_auth_volume=None,
    expected_auth_sha256=None,
):
    container = wait_healthy(docker, ctx.container)
    if expected_hash:
        actual_hash = (container["Config"].get("Labels") or {}).get("com.docker.compose.config-hash", "")
        if actual_hash != expected_hash:
            raise Refuse(f"退回后配置指纹对不上：{actual_hash[:12]} != {expected_hash[:12]}")
    if bound_ports(container):
        raise Refuse(f"退回后仍有端口映射：{bound_ports(container)}")
    nets = set((container.get("NetworkSettings") or {}).get("Networks", {}))
    if ctx.entry_network in nets:
        raise Refuse(f"退回后仍接在 {ctx.entry_network}")
    verify_auth_invariants(
        docker, container,
        expected_auth_volume=expected_auth_volume,
        expected_auth_sha256=expected_auth_sha256,
    )
    check_8099(docker, ctx.project, container["Id"])
    return container


def load_backup(state_dir):
    path = state_dir / "backup.json"
    if not path.is_file():
        raise Refuse(f"没有备份，无法退回：{path}")
    return json.loads(path.read_text(encoding="utf-8"))


def restore_old(
    docker,
    ctx,
    state_dir,
    backup,
    entry=None,
    *,
    expected_auth_volume=None,
    expected_auth_sha256=None,
):
    old_compose = backup["compose"]
    if expected_auth_volume:
        verify_target_auth_binding(old_compose, expected_auth_volume)
    old_file = state_dir / "old.json"
    write_private(old_file, json.dumps(old_compose, ensure_ascii=False, indent=1, sort_keys=True))
    docker.up_proxy(old_file)
    old_hash = docker.compose_hashes(old_compose)[SERVICE]
    container = verify_old_proxy(
        docker, ctx, old_hash,
        expected_auth_volume=expected_auth_volume,
        expected_auth_sha256=expected_auth_sha256,
    )
    if not backup.get("had_entry_network"):
        for network in docker.network_inventory(ctx.entry_network):
            labels = network.get("Labels") or {}
            if (network["Name"] == ctx.entry_network and not network["Containers"]
                    and labels.get("com.docker.compose.project") == ctx.project
                    and labels.get("com.docker.compose.network") == "entry"
                    and (entry is None or network_subnets(network) == [entry])):
                docker.remove_network(network["Id"])
    return container


def ensure_ports_free(current_container):
    already = {int(port) for ip, port, _ in bound_ports(current_container) if ip == "127.0.0.1"}
    for port in (OPS_PORT, AKMATORI_PORT):
        if port not in already and not preflight.port_free(port):
            raise Refuse(f"本机端口 127.0.0.1:{port} 已被占用")


def apply(docker, ctx, state_dir, force=False):
    current = docker.inspect_proxy()
    before_auth_vol = auth_volume_binding(current)
    before_auth_sha = auth_users_sha256(docker, current["Id"])

    target = target_compose(docker, current, ctx)
    verify_target_auth_binding(target, before_auth_vol)

    entry = entry_subnet(target)
    had_entry = ensure_entry_network(docker, ctx.entry_network, entry)
    target_hash = docker.compose_hashes(target)[SERVICE]
    current_hash = (current["Config"].get("Labels") or {}).get("com.docker.compose.config-hash", "")
    backup_path = state_dir / "backup.json"

    if current_hash == target_hash and not force:
        try:
            verified = verify_new_proxy(
                docker, ctx, target_hash,
                target=target,
                expected_auth_volume=before_auth_vol,
                expected_auth_sha256=before_auth_sha,
            )
            if not backup_path.is_file():
                backup = {
                    "schema": "agent-infra.proxy-ports/1",
                    "container_id": current["Id"],
                    "started_at": (current.get("State") or {}).get("StartedAt", ""),
                    "had_entry_network": had_entry,
                    "auth_volume": before_auth_vol,
                    "auth_users_sha256": before_auth_sha,
                    "compose": compose_from_container(docker, current, ctx.project),
                }
                write_private(backup_path, json.dumps(backup, ensure_ascii=False, indent=1, sort_keys=True))
            print(f"{ctx.container}（{verified['Id'][:12]}）已是目标定义，{before_auth_vol} 与 {AUTH_USERS} 摘要一致，不用重建")
            return 0
        except Refuse:
            pass

    ensure_ports_free(current)
    docker.check_nginx_config(target["services"][SERVICE]["image"], conf_mount_source(current))
    had_entry = ensure_entry_network(docker, ctx.entry_network, entry)

    if not backup_path.is_file():
        old_compose = compose_from_container(docker, current, ctx.project)
        backup = {
            "schema": "agent-infra.proxy-ports/1",
            "container_id": current["Id"],
            "started_at": (current.get("State") or {}).get("StartedAt", ""),
            "had_entry_network": had_entry,
            "auth_volume": before_auth_vol,
            "auth_users_sha256": before_auth_sha,
            "compose": old_compose,
        }
        write_private(backup_path, json.dumps(backup, ensure_ascii=False, indent=1, sort_keys=True))
        print(f"已记下旧容器 {current['Id'][:12]} 的定义：{backup_path}")
    else:
        backup = load_backup(state_dir)
        if backup.get("auth_volume") and backup["auth_volume"] != before_auth_vol:
            raise Refuse(f"现场 {AUTH_TARGET} 卷（{before_auth_vol}）与备份记录（{backup['auth_volume']}）不一致")
        print(f"复用已有备份（原容器 {backup['container_id'][:12]}）：{backup_path}")

    target_file = state_dir / "target.json"
    write_private(target_file, json.dumps(target, ensure_ascii=False, indent=1, sort_keys=True))

    try:
        docker.up_proxy(target_file, force=force)
        new_container = verify_new_proxy(
            docker, ctx, target_hash,
            target=target,
            expected_auth_volume=before_auth_vol,
            expected_auth_sha256=before_auth_sha,
        )
    except Exception as error:
        print(f"重建或核对失败：{error}", file=sys.stderr)
        print("正在按备份的旧定义退回...", file=sys.stderr)
        try:
            restored = restore_old(
                docker, ctx, state_dir,
                {**backup, "had_entry_network": had_entry}, entry,
                expected_auth_volume=before_auth_vol,
                expected_auth_sha256=before_auth_sha,
            )
            print(f"已退回旧定义，{ctx.container}（{restored['Id'][:12]}）健康，凭据摘要不变且 8099 页面正常", file=sys.stderr)
        except Exception as rollback_error:
            print(f"自动退回也未成功：{rollback_error}", file=sys.stderr)
        return 1

    print(
        f"完成：{ctx.container} 已重建为 {new_container['Id'][:12]}（原 {backup['container_id'][:12]}），"
        f"健康且 {before_auth_vol} 挂载与 {AUTH_USERS} 摘要前后一致，18760/18761 需口令、Host 拦截 403、8099 四个端点返回 200"
    )
    if new_container["Id"] != backup["container_id"]:
        print("提示：proxy 容器编号已变化，下次 akmatori-budget-daily 续账需登记这次重启；item07/config.json 里的旧 proxy 编号不再同步")
    return 0


def back(docker, ctx, state_dir):
    backup = load_backup(state_dir)
    current = docker.inspect_proxy()
    before_auth_vol = auth_volume_binding(current)
    before_auth_sha = auth_users_sha256(docker, current["Id"])
    if backup.get("auth_volume") and backup["auth_volume"] != before_auth_vol:
        raise Refuse(f"现场 {AUTH_TARGET} 卷（{before_auth_vol}）与备份记录（{backup['auth_volume']}）不一致")
    restored = restore_old(
        docker, ctx, state_dir, backup,
        expected_auth_volume=before_auth_vol,
        expected_auth_sha256=before_auth_sha,
    )
    print(f"已退回旧定义：{ctx.container} 当前为 {restored['Id'][:12]}，健康、凭据摘要不变、无本机端口、8099 四个端点返回 200")
    return 0


def check(docker, ctx, state_dir=None):
    current = docker.inspect_proxy()
    target = target_compose(docker, current, ctx)
    expected_vol = ((target.get("volumes") or {}).get(AUTH_VOLUME_KEY) or {}).get("name") or DEFAULT_AUTH_VOLUME
    expected_sha = None
    if state_dir and (state_dir / "backup.json").is_file():
        expected_sha = load_backup(state_dir).get("auth_users_sha256")
    container = verify_new_proxy(
        docker, ctx,
        target=target,
        expected_auth_volume=expected_vol,
        expected_auth_sha256=expected_sha,
    )
    print(f"核对通过：{ctx.container}（{container['Id'][:12]}）健康，{expected_vol} 与 {AUTH_USERS} 完整有效，18760/18761 需口令且 Host 拦截 403，8099 四个端点返回 200")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verb", choices=("apply", "back", "check"))
    parser.add_argument("--site-dir", type=Path, default=None, help="外部站点配置目录（回退环境变量 AGENT_INFRA_SITE_DIR）")
    parser.add_argument("--docker-host", default=DEFAULT_URL)
    parser.add_argument("--state", type=Path, default=None)
    parser.add_argument("--force", action="store_true", help="即使配置指纹相同也强制重建容器（仅 apply）")
    options = parser.parse_args(argv)
    if options.force and options.verb != "apply":
        parser.error("--force 只能用于 apply")
    os.umask(0o077)
    try:
        ctx = SiteContext(options.site_dir)
        state_dir = options.state or ctx.default_state
        if options.verb == "check":
            return check(Docker(options.docker_host, ctx.project), ctx, state_dir)
        with state_lock(state_dir) as held:
            docker = Docker(options.docker_host, ctx.project, (held,))
            return (
                apply(docker, ctx, state_dir, force=options.force)
                if options.verb == "apply"
                else back(docker, ctx, state_dir)
            )
    except Refuse as error:
        print(f"拒绝：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
