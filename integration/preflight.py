"""动手前的环境检查。只看不改：不启动容器，不下载镜像，不写文件。"""
import platform
import re
import shutil
import socket
import subprocess

# “不行”和“未知”都不能安装
OK, NOTE, UNKNOWN, BAD = "通过", "提醒", "未知", "不行"
GIB = 1024 ** 3


def at_least(found, wanted):
    return [int(part) for part in found.split(".")[:3]] >= [int(part) for part in wanted.split(".")]


def verified(name, found, wanted, setting):
    if found == wanted:
        return (OK, name, found)
    return (BAD, name, f"现在是 {found}，验证过的是 {wanted}。确定要用，就在 local.env 里写 {setting}={found}")


def profile_of(url):
    """这个套接字属于哪台 Colima 虚拟机。不是 Colima 就返回 None。"""
    match = re.search(r"/\.colima/([^/]+)/docker\.sock$", url)
    return match and match.group(1)


def colima(*command):
    """问 Colima。问不到就返回空的。"""
    try:
        done = subprocess.run(["colima", *command], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout if done.returncode == 0 else ""


def published(definition):
    return {int(port["published"]) for port in definition.get("ports") or []}


def port_free(port):
    try:
        # 别的程序监听 0.0.0.0 时，macOS 仍允许再占 127.0.0.1，所以先连一下
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return False
    except OSError:
        pass
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def reachable(host):
    try:
        socket.create_connection((host, 443), timeout=5).close()
        return True
    except OSError:
        return False


def check(home, engine, model, seen, first):
    """返回 [(结论, 项目, 说明)]。seen 见 engine.Seen。first 表示这个部署目录还没有用过。"""
    values, info, rows = model.values, seen.info, []
    here = f"{platform.system()}-{platform.machine()}"
    rows.append((OK if here == values["SUPPORTED_PLATFORM"] else BAD, "平台",
                 here if here == values["SUPPORTED_PLATFORM"] else f"{here} 没有验证过，只支持 {values['SUPPORTED_PLATFORM']}"))
    found = platform.python_version()
    rows.append((OK if at_least(found, values["PYTHON_MIN"]) else BAD, "Python", f"{found}，至少 {values['PYTHON_MIN']}"))
    rows.append((OK, "Docker 是哪一台", f"{info['Name']}，编号 {info['ID'][:8]}"))
    if first and seen.others and not values["DOCKER_HOST_URL"]:
        rows.append((BAD, "Docker 上别的容器",
                     f"有 {seen.others} 个别的容器在跑。确认就装在这台的话，用 --docker-host 写明它的地址"))
    else:
        rows.append((OK, "Docker 上别的容器", f"{seen.others} 个在跑，不会动它们"))
    rows.append(verified("Docker", info["ServerVersion"], values["DOCKER_ENGINE"], "DOCKER_ENGINE"))
    rows.append(verified("Compose", seen.compose_version, values["COMPOSE"], "COMPOSE"))
    if info["Architecture"] not in ("aarch64", "arm64"):
        rows.append((BAD, "虚拟机架构", info["Architecture"]))
    profile = profile_of(engine.url)
    version = re.search(r"version v?(\S+)", colima("version")) if profile else None
    if not profile:
        rows.append((BAD, "Colima", "这个 Docker 地址不是 Colima 的，只支持 Colima"))
    elif not version:
        rows.append((UNKNOWN, "Colima", "没查到版本"))
    else:
        rows.append(verified("Colima", version.group(1), values["COLIMA"], "COLIMA"))

    # 资源。已经装好的服务占用的不重复要求
    running = any(name in seen.containers for name in model.hashes)
    for name, amount, least, unit in (("虚拟机 CPU", info["NCPU"], int(values["MIN_CPUS"]), "核"),
                                      ("虚拟机内存", info["MemTotal"] // 1024 ** 2, int(values["MIN_MEMORY_MIB"]), "MiB")):
        rows.append((OK if amount >= least else BAD, name, f"{amount} {unit}，至少 {least}"))
    least = int(values["MIN_FREE_DISK_GIB"])
    disk = re.findall(r"^\S+ +\d+ +\d+ +(\d+) +\d+%", colima(
        "ssh", "--profile", profile, "--", "df", "-Pk", info.get("DockerRootDir", "/var/lib/docker")), re.M) if profile else []
    if disk:
        free = int(disk[-1]) * 1024 // GIB
        rows.append((OK if free >= least else NOTE if running else BAD, "虚拟机磁盘", f"剩 {free} GiB，至少 {least}"))
    else:
        rows.append((UNKNOWN, "虚拟机磁盘", "没查到剩多少"))
    folder = home.path
    while not folder.exists():
        folder = folder.parent
    free = shutil.disk_usage(folder).free // GIB
    rows.append((OK if free >= 1 else BAD, "部署目录磁盘", f"剩 {free} GiB"))

    # 已经由我们自己的容器开着的端口不算被占用
    ours = {int(bind["HostPort"]) for item in seen.containers.values() if item["State"]["Running"]
            for binds in (item["HostConfig"].get("PortBindings") or {}).values() for bind in binds or []}
    for port in sorted(set().union(*map(published, model.compose["services"].values())) - ours):
        free = port_free(port)
        rows.append((OK if free else BAD, f"端口 {port}", "空着" if free else "被占用。在 local.env 里换一个"))
    missing = engine.missing_images(row["image"] for row in model.compose["services"].values())
    if missing:
        rows.append((OK, "镜像", f"还缺 {len(missing)} 个，安装时下载"))
        for host in values["REGISTRIES"].split():
            up = reachable(host)
            # 只提醒：下载在动任何容器之前，下载不了自然会停
            rows.append((OK if up else NOTE, f"镜像源 {host}", "从 Mac 上连得上" if up else "从 Mac 上连不上"))
    else:
        rows.append((OK, "镜像", "都在本机"))
    return rows

