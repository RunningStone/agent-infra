#!/usr/bin/env python3
"""只重建 Mac 上的 akmatori-api 容器，支持从 /secret/username 读取管理员账号，保留备份并支持退回。"""
import argparse
import contextlib
import copy
import fcntl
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

from integration import render, sites
from integration.engine import DEFAULT_URL
from integration.render import CONFIG, DEPLOY, GENERIC, Refuse

SITE = sites.Profile(sites.site_path())
PROJECT = SITE.values["PROJECT"]
SERVICE = "akmatori-api"
CONTAINER = f"{PROJECT}-{SERVICE}-1"
ALERT_NETWORK = SITE.values.get("ALERT_NETWORK", f"{PROJECT}_alert-intake")
ALERT_ALIAS = "akmatori-private-alert-ingress"
NEEDED_NETWORKS = frozenset({
    f"{PROJECT}_agent",
    f"{PROJECT}_database",
    f"{PROJECT}_web",
    ALERT_NETWORK,
})
DEFAULT_STATE = SITE.root / "akmatori-api-recreate"
WAIT_SECONDS = 120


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
            raise Refuse("另一个 akmatori-api 重建进程正在运行，等它做完再试")
        yield stream.fileno()


class Docker:
    def __init__(self, url, hold=()):
        self.url = url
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

    def inspect_api(self):
        ids = self.run(
            "ps", "-aq", "--no-trunc",
            "--filter", f"label=com.docker.compose.project={PROJECT}",
            "--filter", f"label=com.docker.compose.service={SERVICE}",
        ).split()
        if not ids:
            raise Refuse(f"找不到项目 {PROJECT} 的 {SERVICE} 容器")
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

    def image_platform(self, reference):
        try:
            return self.run("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", reference, timeout=20).strip()
        except Refuse:
            return ""

    def compose_config(self, files, env, profiles):
        args = ["compose", "--project-name", PROJECT, "--env-file", os.devnull]
        for profile in profiles:
            args += ["--profile", profile]
        for file in files:
            args += ["-f", file]
        return json.loads(self.run(*args, "config", "--format", "json", env=env))

    def compose_hashes(self, compose):
        lines = self.run(
            "compose", "--project-name", PROJECT, "--env-file", os.devnull,
            "--profile", "*", "-f", "-", "config", "--hash", "*",
            data=json.dumps(compose),
        ).splitlines()
        return dict(line.split() for line in lines if line.strip())

    def up_api(self, compose_file, force=False):
        extra = ["--force-recreate"] if force else []
        self.run(
            "compose", "--project-name", PROJECT, "--env-file", os.devnull, "--profile", "*",
            "-f", compose_file, "up", "-d", *extra, "--no-deps", "--no-build", "--pull", "never",
            "--wait", "--wait-timeout", WAIT_SECONDS, SERVICE,
            timeout=WAIT_SECONDS + 60,
        )

    def exec(self, container_id, *command, timeout=15):
        return self.run("exec", container_id, *command, timeout=timeout)


def duration_str(ns):
    if not ns:
        return None
    if ns % 1_000_000_000 == 0:
        return f"{ns // 1_000_000_000}s"
    return f"{ns // 1_000_000}ms"


def short_key(name, used):
    key = re.sub(rf"^(?:{re.escape(PROJECT)}|{re.escape(PROJECT.rsplit('-r', 1)[0])}|{re.escape(ALERT_NETWORK.removesuffix('-alert-intake'))})[_-]", "", name)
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


def escape_compose_dollars(value):
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, list):
        return [escape_compose_dollars(item) for item in value]
    if isinstance(value, dict):
        return {k: escape_compose_dollars(v) for k, v in value.items()}
    return value


def compose_from_container(docker, container):
    """按现场容器的 docker inspect 还原出一份可退回的 Compose 定义。"""
    config = container["Config"]
    host = container["HostConfig"]
    image = config["Image"]
    platform = docker.image_platform(image) or "linux/arm64"
    svc = {
        "image": image,
        "platform": platform,
        "profiles": ["operations"],
        "pull_policy": "never",
        "restart": (host.get("RestartPolicy") or {}).get("Name") or "unless-stopped",
        "stop_grace_period": f"{config.get('StopTimeout') or 25}s",
        "pids_limit": host.get("PidsLimit") or 160,
        "cpus": round((host.get("NanoCpus") or 0) / 1e9, 6),
        "mem_limit": str(host.get("Memory") or 0),
        "memswap_limit": str(host.get("MemorySwap") or 0),
    }
    if config.get("Entrypoint"):
        svc["entrypoint"] = escape_compose_dollars(list(config["Entrypoint"]))
    if config.get("Cmd"):
        svc["command"] = escape_compose_dollars(list(config["Cmd"]))
    env_map = {}
    for entry in config.get("Env") or []:
        key, sep, val = entry.partition("=")
        if sep and key != "PATH":
            env_map[key] = escape_compose_dollars(val)
    if env_map:
        svc["environment"] = env_map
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
        svc["healthcheck"] = {"test": escape_compose_dollars(list(hc["Test"]))}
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
        key = short_key(net_name, used_nets)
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
            key = short_key(vol_name, used_vols)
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

    raw_compose = {"name": PROJECT, "services": {SERVICE: svc}, "networks": networks_top, "volumes": volumes_top}
    return normalize_compose(docker, raw_compose)


def normalize_compose(docker, compose):
    return json.loads(docker.run(
        "compose", "--project-name", PROJECT, "--env-file", os.devnull, "--profile", "*",
        "-f", "-", "config", "--format", "json", data=json.dumps(compose),
    ))


def repo_settings():
    values = {}
    values.update(render.image_lock())
    values.update(render.read_env(DEPLOY / "tools.env"))
    values.update(render.read_env(CONFIG / GENERIC / "site.env"))
    values.update(render.read_env(SITE.path / "site.env"))
    return values


def target_compose(docker, container):
    """用仓库里的 operations + 站点 Compose 模板生成只含 akmatori-api 的目标定义，保留现场自定义标签。"""
    values = dict(repo_settings(), SITE=SITE.path.name, MODEL_EGRESS="no")
    compose_list = render.compose_files(values, Path("/nonexistent"), render.SiteSource.from_path(SITE.path))
    env = {}
    for path in compose_list:
        for var in re.findall(r"\$\{([A-Z0-9_]+):\?", path.read_text(encoding="utf-8")):
            env.setdefault(var, "unused")
    env.update(values)

    override_svc = {}
    labels = custom_labels(container)
    if labels:
        override_svc["labels"] = labels

    with tempfile.TemporaryDirectory(prefix="akmatori-api-") as tmp:
        override_file = Path(tmp) / "override.json"
        override_file.write_text(json.dumps({"services": {SERVICE: override_svc}}), encoding="utf-8")
        full = docker.compose_config([*compose_list, override_file], env, ["operations"])

    api_def = copy.deepcopy(full["services"][SERVICE])
    api_def.pop("depends_on", None)
    used_nets = set(api_def.get("networks") or {})
    used_vols = {m["source"] for m in api_def.get("volumes") or [] if m.get("type") == "volume"}
    return {
        "name": full["name"],
        "services": {SERVICE: api_def},
        "networks": {k: v for k, v in (full.get("networks") or {}).items() if k in used_nets},
        "volumes": {k: v for k, v in (full.get("volumes") or {}).items() if k in used_vols},
    }


def bound_ports(container):
    return sorted(
        (bind.get("HostIp", ""), str(bind["HostPort"]), port)
        for port, binds in ((container.get("HostConfig") or {}).get("PortBindings") or {}).items()
        for bind in binds or []
    )


def check_secrets_readable(docker, container_id):
    docker.exec(
        container_id, "sh", "-ec",
        "test -s /secret/password && test -s /dbkey/password && (test ! -e /secret/username || test -s /secret/username)",
    )


def check_api_endpoints(docker, container_id):
    health_raw = docker.exec(container_id, "wget", "-qO-", "-T", "5", "http://127.0.0.1:3000/health")
    try:
        health = json.loads(health_raw)
    except ValueError as error:
        raise Refuse(f"akmatori-api /health 返回非 JSON：{health_raw!r}") from error
    if health.get("status") != "ok":
        raise Refuse(f"akmatori-api /health 状态异常：{health_raw!r}")

    setup_raw = docker.exec(container_id, "wget", "-qO-", "-T", "5", "http://127.0.0.1:3000/auth/setup-status")
    try:
        setup = json.loads(setup_raw)
    except ValueError as error:
        raise Refuse(f"akmatori-api /auth/setup-status 返回非 JSON：{setup_raw!r}") from error
    if setup.get("setup_required") is not False:
        raise Refuse(f"akmatori-api 未载入管理员口令（setup_required={setup.get('setup_required')!r}）")

    alertmgr = docker.inspect_optional(f"{PROJECT}-alertmanager-1")
    if alertmgr and (alertmgr.get("State") or {}).get("Running"):
        reply = docker.exec(
            alertmgr["Id"], "/bin/wget", "-qO-", "-T", "3", f"http://{ALERT_ALIAS}:3000/health"
        )
        try:
            ingress = json.loads(reply)
        except ValueError as error:
            raise Refuse(f"Alertmanager 访问 {ALERT_ALIAS}:3000/health 返回非 JSON：{reply!r}") from error
        if ingress.get("status") != "ok":
            raise Refuse(f"Alertmanager 访问 {ALERT_ALIAS}:3000/health 状态异常：{reply!r}")


def wait_healthy(docker, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        container = docker.inspect_api()
        state = container.get("State") or {}
        health = (state.get("Health") or {}).get("Status")
        if state.get("Running") and health == "healthy":
            return container
        if time.monotonic() >= deadline:
            raise Refuse(f"{CONTAINER} 未健康（running={state.get('Running')}, health={health}）")
        time.sleep(2)


def verify_api(docker, expected_hash=None, require_username_support=True):
    container = wait_healthy(docker)
    if container["Name"].lstrip("/") != CONTAINER:
        raise Refuse(f"容器名不对：{container['Name']}")
    if expected_hash:
        actual_hash = (container["Config"].get("Labels") or {}).get("com.docker.compose.config-hash", "")
        if actual_hash != expected_hash:
            raise Refuse(f"容器配置指纹对不上：{actual_hash[:12]} != {expected_hash[:12]}")
    if bound_ports(container):
        raise Refuse(f"akmatori-api 不应直接暴露宿主机端口：{bound_ports(container)}")
    networks = (container.get("NetworkSettings") or {}).get("Networks") or {}
    missing = NEEDED_NETWORKS - set(networks)
    if missing:
        raise Refuse(f"缺少网络：{'、'.join(sorted(missing))}")
    aliases = set((networks.get(ALERT_NETWORK) or {}).get("Aliases") or [])
    if ALERT_ALIAS not in aliases:
        raise Refuse(f"{ALERT_NETWORK} 缺少网络别名 {ALERT_ALIAS}")
    cmd_text = " ".join((container["Config"].get("Cmd") or []))
    if require_username_support and "/secret/username" not in cmd_text:
        raise Refuse("akmatori-api 启动命令缺少 /secret/username 读取逻辑")
    check_secrets_readable(docker, container["Id"])
    check_api_endpoints(docker, container["Id"])
    return container


def load_backup(state_dir):
    path = state_dir / "backup.json"
    if not path.is_file():
        raise Refuse(f"没有备份，无法退回：{path}")
    return json.loads(path.read_text(encoding="utf-8"))


def restore_old(docker, state_dir, backup):
    old_file = state_dir / "old.json"
    write_private(old_file, json.dumps(backup["compose"], ensure_ascii=False, indent=1, sort_keys=True))
    docker.up_api(old_file, force=True)
    old_hash = docker.compose_hashes(backup["compose"])[SERVICE]
    return verify_api(docker, old_hash, require_username_support=False)


def apply(docker, state_dir, force=False):
    current = docker.inspect_api()
    check_secrets_readable(docker, current["Id"])
    target = target_compose(docker, current)
    target_hash = docker.compose_hashes(target)[SERVICE]
    current_hash = (current["Config"].get("Labels") or {}).get("com.docker.compose.config-hash", "")
    backup_path = state_dir / "backup.json"

    if current_hash == target_hash and not force:
        try:
            verified = verify_api(docker, target_hash, require_username_support=True)
            if not backup_path.is_file():
                backup = {
                    "schema": "agent-infra.akmatori-api-recreate/1",
                    "container_id": current["Id"],
                    "started_at": (current.get("State") or {}).get("StartedAt", ""),
                    "compose": compose_from_container(docker, current),
                }
                write_private(backup_path, json.dumps(backup, ensure_ascii=False, indent=1, sort_keys=True))
            print(f"{CONTAINER}（{verified['Id'][:12]}）已是目标定义且全部核对通过，不用重建")
            return 0
        except Refuse:
            pass

    if not backup_path.is_file():
        backup = {
            "schema": "agent-infra.akmatori-api-recreate/1",
            "container_id": current["Id"],
            "started_at": (current.get("State") or {}).get("StartedAt", ""),
            "compose": compose_from_container(docker, current),
        }
        write_private(backup_path, json.dumps(backup, ensure_ascii=False, indent=1, sort_keys=True))
        print(f"已记下旧容器 {current['Id'][:12]} 的定义：{backup_path}")
    else:
        backup = load_backup(state_dir)
        print(f"复用已有备份（原容器 {backup['container_id'][:12]}）：{backup_path}")

    target_file = state_dir / "target.json"
    write_private(target_file, json.dumps(target, ensure_ascii=False, indent=1, sort_keys=True))

    try:
        docker.up_api(target_file, force=force)
        new_container = verify_api(docker, target_hash, require_username_support=True)
    except Exception as error:
        print(f"重建或核对失败：{error}", file=sys.stderr)
        print("正在按备份的旧定义退回...", file=sys.stderr)
        try:
            restored = restore_old(docker, state_dir, backup)
            print(f"已退回旧定义，{CONTAINER}（{restored['Id'][:12]}）健康且告警内网正常", file=sys.stderr)
        except Exception as rollback_error:
            print(f"自动退回也未成功：{rollback_error}", file=sys.stderr)
        return 1

    print(
        f"完成：{CONTAINER} 已重建为 {new_container['Id'][:12]}（原 {backup['container_id'][:12]}），"
        f"健康、支持 /secret/username、告警内网别名与 /health 核对通过"
    )
    if new_container["Id"] != backup["container_id"]:
        print("提示：akmatori-api 容器编号已变化，请立即运行 akmatori_budget_settle.py 核销每日额度账")
    return 0


def back(docker, state_dir):
    backup = load_backup(state_dir)
    restored = restore_old(docker, state_dir, backup)
    print(f"已退回旧定义：{CONTAINER} 当前为 {restored['Id'][:12]}，健康且告警内网正常")
    return 0


def check(docker):
    container = verify_api(docker, require_username_support=True)
    print(f"核对通过：{CONTAINER}（{container['Id'][:12]}）健康、支持 /secret/username 且告警内网正常")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site-dir", type=Path)
    parser.add_argument("verb", choices=("apply", "back", "check"))
    parser.add_argument("--docker-host", default=DEFAULT_URL)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--force", action="store_true", help="即使配置指纹相同也强制重建容器（仅 apply）")
    options = parser.parse_args(argv)
    if options.site_dir or os.environ.get("AGENT_INFRA_SITE_DIR"):
        global SITE, PROJECT, ALERT_NETWORK, CONTAINER, NEEDED_NETWORKS
        SITE = sites.select(options.site_dir)
        PROJECT = SITE.values["PROJECT"]
        CONTAINER = f"{PROJECT}-{SERVICE}-1"
        ALERT_NETWORK = SITE.values.get("ALERT_NETWORK", f"{PROJECT}_alert-intake")
        NEEDED_NETWORKS = {f"{PROJECT}_{key}" for key in ("agent", "database", "web")} | {ALERT_NETWORK}
        if options.state == DEFAULT_STATE:
            options.state = SITE.root / "akmatori-api-recreate"
    if options.force and options.verb != "apply":
        parser.error("--force 只能用于 apply")
    os.umask(0o077)
    try:
        if options.verb == "check":
            return check(Docker(options.docker_host))
        with state_lock(options.state) as held:
            docker = Docker(options.docker_host, (held,))
            return apply(docker, options.state, force=options.force) if options.verb == "apply" else back(docker, options.state)
    except Refuse as error:
        print(f"拒绝：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
