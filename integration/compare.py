"""拿线上和一份发布逐项对比。三栏分开报，因为它们会各自出错：

指纹    容器标签里的 Compose 配置指纹。容器建好以后手工改的东西，它看不出来
运行态  容器现在实际的镜像、网络、别名、挂载、上限，以及挂载文件在 Mac 上的内容
容器内  从容器里读到的配置文件内容，以及程序正在用的是不是这一份

没核到的写“未核”，不算通过。没有挂配置文件的服务，第三栏写“无”。输出里只有名称，没有地址、路径和环境变量的值。

升级、接管和 compare 命令都用这里的结果，不另外判断。
"""
import copy
import hashlib
import io
import re
import tarfile
from collections import namedtuple
from pathlib import Path

from .effective import BEHIND
from .render import Refuse, digest, module_of

SAME, EXPLAINED, DIFFERENT, UNCHECKED, NONE = "一致", "有说明", "不一致", "未核", "无"
RANK = (SAME, EXPLAINED, UNCHECKED, DIFFERENT)      # 越往后越严重
CONTAINER_ID = re.compile(r"[0-9a-f]{12}")
# HTCondor 也会读、但不是挂进去的配置。有人直接在容器里写了它，重建容器就会丢
WRITTEN_INSIDE = {"scheduler": "/etc/condor/condor_config.local"}
ABSENT = "容器里没有这个文件"     # engine.explain 对这种报错的说法

# 一处没有登记的差异。live 是现场值，用来判断“是不是同一处改动”，不会打印。读不到时是 None
Item = namedtuple("Item", "service key detail live")
# 一个服务的结论：[三栏]、[说明]、[Item]
Row = namedtuple("Row", "service verdicts notes items")


def item_id(item):
    return hashlib.sha256("|".join((item.service, item.key, str(item.live))).encode()).hexdigest()[:8]


def label_hash(container):
    return container["Config"]["Labels"].get("com.docker.compose.config-hash", "")


def same_image(left, right):
    return left.rpartition("@")[2] == right.rpartition("@")[2]


def read_host(path):
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def worse(left, right):
    return max(left, right, key=RANK.index)


# ---- 已知差异 ----
# config/<现场>/known-differences.json。每条写明 reason、unit、how，再写是哪一种：
#   networks   标签指纹不知道的网络
#   file       挂载的文件和仓库不同。repository 和 live 是两边的摘要，任何一边再变就不算数
#   inside     只写在容器里的设置。settings 是 {名称: 应有的值}，一条不能多也不能少。null 表示值会变，只要求它在

def because(entry):
    return f"{entry['reason']}（{entry['unit']} 消除：{entry['how']}）"


def of_service(known, service, kind):
    return [entry for entry in known if entry["service"] == service and kind in entry]


def variants(service, definition, files, known):
    """登记过的不同文件：{挂载位置: (线上内容的摘要, 登记)}。"""
    ours = {mount["target"]: files.get(mount["source"]) for mount in definition.get("volumes") or []}
    return {entry["file"]: (entry["live"].partition(":")[2], entry) for entry in of_service(known, service, "file")
            if "sha256:" + str(ours.get(entry["file"])) == entry["repository"]}


# ---- 运行态 ----

def differences(engine, service, definition, compose, container, files):
    """容器现在的样子和定义差在哪。files 是 {定义里的来源路径: 应有内容的 sha256}。"""
    found = []

    def differ(key, detail, live):
        found.append(Item(service, key, detail, str(live)))

    host = container["HostConfig"]
    # 名字可以重新指向别的镜像，所以名字和编号都要一样
    if not same_image(container["Config"]["Image"], definition["image"]):
        differ("镜像", "用的不是同一个镜像", container["Image"])
    elif engine.image_id(definition["image"]) != container["Image"]:
        differ("镜像", "名字相同，但本机的镜像编号对不上，或者本机已经没有它", container["Image"])

    # 网络和别名
    expected = {}
    for key, options in (definition.get("networks") or {}).items():
        expected[compose["networks"][key]["name"]] = (key, options or {})
    actual = container["NetworkSettings"]["Networks"]
    for name in sorted(set(expected) | set(actual)):
        key, options = expected.get(name, (name, None))
        if name not in actual:
            differ(f"网络 {key}", "应该接着，现在没有接", "")
            continue
        aliases = {alias for alias in actual[name].get("Aliases") or [] if not CONTAINER_ID.fullmatch(alias)}
        aliases -= {service, container["Name"].lstrip("/")}
        address = (actual[name].get("IPAMConfig") or {}).get("IPv4Address") or ""
        live = f"{sorted(aliases)} {address}"
        if options is None:
            differ(f"网络 {name}", "现场多接了一条", live)
            continue
        if aliases != set(options.get("aliases") or []) - {service}:
            differ(f"网络 {key}", "别名不同", live)
        elif address != (options.get("ipv4_address") or ""):
            differ(f"网络 {key}", "固定地址不同", live)

    # 挂载：卷的名字、位置和读写模式都要一样，只有配置文件允许换路径
    actual = {mount["Destination"]: mount for mount in container["Mounts"]}
    subpaths = {mount["Target"]: (mount.get("VolumeOptions") or {}).get("Subpath", "")
                for mount in host.get("Mounts") or []}
    for mount in definition.get("volumes") or []:
        target = mount["target"]
        live = actual.pop(target, None)
        if live is None:
            differ(f"{'文件' if mount['source'] in files else '挂载'} {target}", "现场没有挂", "")
            continue
        writable = not mount.get("read_only", False)
        source = live["Name"] if live["Type"] == "volume" else live.get("Source", "")
        value = f"{live['Type']} {source} {live['RW']} {subpaths.get(target, '')}"
        if live["Type"] != mount["type"] or live["RW"] != writable:
            differ(f"挂载 {target}", "类型或读写模式不同", value)
        elif mount["type"] == "volume":
            wanted = compose["volumes"][mount["source"]]["name"]
            if source != wanted or subpaths.get(target, "") != (mount.get("volume") or {}).get("subpath", ""):
                differ(f"挂载 {target}", "不是同一个数据卷", value)
        elif mount["source"] in files:
            content = read_host(source)
            if content is None:
                differ(f"文件 {target}", "Mac 上的来源文件读不到", "")
            elif digest(content) != files[mount["source"]]:
                differ(f"文件 {target}", "内容不同", digest(content))
        elif source != mount["source"]:
            differ(f"挂载 {target}", "来源路径不同", value)
    for target, live in sorted(actual.items()):
        if target in (container["Config"].get("Volumes") or {}) and re.fullmatch(r"[0-9a-f]{64}", live.get("Name", "")):
            continue  # 镜像自己声明的匿名卷
        differ(f"挂载 {target}", "现场多出来的", f"{live['Type']} {live.get('Name') or live.get('Source')}")
    wanted = dict(entry.split(":", 1) for entry in definition.get("tmpfs") or [])
    if wanted != (host.get("Tmpfs") or {}):
        differ("临时目录", "位置或大小不同", host.get("Tmpfs"))

    # 上限和重启方式可以在线改，标签不会跟着变
    for key, wanted, live in (
        ("CPU 上限", round(float(definition.get("cpus") or 0) * 1e9), host["NanoCpus"]),
        ("内存上限", int(definition.get("mem_limit") or 0), host["Memory"]),
        ("内存加交换上限", int(definition.get("memswap_limit") or 0) or None, host["MemorySwap"]),
        ("进程数上限", definition.get("pids_limit"), host.get("PidsLimit")),
        ("重启方式", definition.get("restart", "no"), host["RestartPolicy"]["Name"]),
    ):
        if wanted is not None and wanted != live:
            differ(key, "不同", live)
    wanted = sorted((port.get("host_ip", ""), str(port.get("published", "")), f"{port['target']}/{port.get('protocol', 'tcp')}")
                    for port in definition.get("ports") or [])
    live = sorted((bind.get("HostIp", ""), bind["HostPort"], port)
                  for port, binds in (host.get("PortBindings") or {}).items() for bind in binds or [])
    if wanted != live:
        differ("端口", "不同", live)
    return found


# ---- 指纹 ----

def at_live_paths(service, definition, container, files, known=()):
    """配置文件内容相同、只是放在别处时，换成现场的路径再算指纹。登记过的不同文件也换。"""
    result, also = copy.deepcopy(definition), variants(service, definition, files, known)
    actual = {mount["Destination"]: mount for mount in container["Mounts"]}
    for mount in result.get("volumes") or []:
        live = actual.get(mount["target"])
        if mount["type"] == "bind" and mount["source"] in files and live:
            content = read_host(live["Source"])
            if content is not None and digest(content) in (files[mount["source"]], also.get(mount["target"], [""])[0]):
                mount["source"] = live["Source"]
    return result


def without_networks(definition, names):
    result = copy.deepcopy(definition)
    for name in names:
        result["networks"].pop(name, None)
    return result


# ---- 容器内 ----

def read_inside(engine, container, target, method):
    if method == "exec":
        return engine.exec(container["Id"], "cat", target).encode()
    with tarfile.open(fileobj=io.BytesIO(engine.copy_out(container["Id"], target))) as archive:
        entries = archive.getmembers()
        if len(entries) != 1 or not entries[0].isfile() or Path(entries[0].name).name != Path(target).name:
            raise Refuse("取出来的不是这一个文件")
        return archive.extractfile(entries[0]).read()


def settings(text):
    """HTCondor 配置里的 {名称: 值}。看不懂的行、写了两次的名称也各算一项，不放过。"""
    found, lines = {}, enumerate(re.sub(r"\\\n", " ", text).splitlines(), 1)
    for number, line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, value = f"第 {number} 行看不懂", ""
        if match := re.fullmatch(r"\s*([A-Za-z_][\w.]*)\s*=(.*)", line):
            name, value = match.group(1).upper(), match.group(2).strip()
        elif match := re.fullmatch(r"\s*([A-Za-z_][\w.]*)\s*@=\s*(\w+)\s*", line):    # 名称 @=end，写到单独一行 @end 为止
            body = []
            for at, inner in lines:
                if inner.strip() == "@" + match.group(2):
                    name, value = match.group(1).upper(), "\n".join(body)
                    break
                if inner.lstrip().startswith("@") or re.match(r"\s*[A-Za-z_][\w.]*\s*@=", inner):      # 别的结尾，或者又开了一段
                    found[f"第 {at} 行看不懂"] = ""
                body.append(inner.strip())
        found[f"第 {number} 行又写了一次 {name}" if name in found else name] = value
    return found


def written_inside(engine, definition, container, method):
    """只写在容器里的设置。没有就是空的，读不到就拒绝。"""
    target = WRITTEN_INSIDE.get(module_of(definition))
    if not target:
        return {}
    try:
        return settings(read_inside(engine, container, target, method).decode("utf-8", "replace"))
    except (Refuse, tarfile.TarError) as reason:
        if ABSENT in str(reason):
            return {}
        raise Refuse(f"{target}：读不到")


def unregistered(found, wanted):
    """和登记的对不上的设置：[(名称, 哪里不对)]。"""
    return [(name, "没有登记，重建就会丢" if name not in wanted else "登记过，现在没有了" if name not in found else "值和登记的不同")
            for name in sorted(set(found) | set(wanted))
            if name not in wanted or name not in found
            or wanted[name] is not None and wanted[name].casefold() != found[name].casefold()]


def inside(engine, service, definition, container, files, method, known=()):
    """返回 (结论, [说明], [Item])。"""
    mounts = [mount for mount in definition.get("volumes") or []
              if mount["type"] == "bind" and mount["source"] in files]
    if not mounts and module_of(definition) not in WRITTEN_INSIDE:
        return NONE, [], []
    if not container["State"]["Running"]:
        return UNCHECKED, ["容器没在运行"], []
    if not method:
        return UNCHECKED, [], []
    verdict, notes, items, contents = SAME, [], [], {}
    also = variants(service, definition, files, known)
    sources = {mount["Destination"]: mount.get("Source", "") for mount in container["Mounts"]}

    def differ(key, detail, live, how=DIFFERENT):
        nonlocal verdict
        verdict = worse(verdict, how)
        notes.append(f"{key}：{detail}")
        items.append(Item(service, "容器内 " + key, detail, live))

    for mount in mounts:
        target = mount["target"]
        try:
            contents[target] = content = read_inside(engine, container, target, method)
        except (Refuse, tarfile.TarError):
            differ(target, "读不到", None, UNCHECKED)
            continue
        if content != read_host(sources.get(target, "")):
            differ(target, "容器里读到的内容不同，和 Mac 上的来源文件对不上", digest(content))
        elif target in also and digest(content) == also[target][0]:
            notes.append(f"{target}：{because(also[target][1])}")
            verdict = worse(verdict, EXPLAINED)
        elif digest(content) != files[mount["source"]]:
            differ(target, "容器里读到的内容不同", digest(content))
    if mounts and not items:
        try:
            problem = engine.loaded(service, container, contents)
        except Refuse as reason:
            differ("正在用的配置", BEHIND if BEHIND in str(reason) else "问了，没有得到完整的回答", None, UNCHECKED)
        else:
            if problem:
                differ("正在用的配置", problem, problem)
            elif problem is None:
                notes.append("文件一致，是否已加载未核")
                verdict = worse(verdict, UNCHECKED)
    try:
        found = written_inside(engine, definition, container, method)
    except Refuse:
        differ(WRITTEN_INSIDE[module_of(definition)], "读不到", None, UNCHECKED)
        return verdict, notes, items
    entry = next(iter(of_service(known, service, "inside")), {"settings": {}})
    wrong = unregistered(found, entry["settings"])
    for name, problem in wrong:
        differ(f"只写在容器里的设置 {name}", problem, digest(found.get(name, "").encode()))
    if set(found) - {name for name, _ in wrong}:
        notes.append("只写在容器里的设置 " + "、".join(sorted(set(found) - {name for name, _ in wrong})) + "：" + because(entry))
        verdict = worse(verdict, EXPLAINED)
    return verdict, notes, items


# ---- 汇总 ----

def compare(engine, expected, containers, known=(), method=None):
    """expected 有 compose、hashes、files 三项。返回 [Row]。"""
    services = expected["compose"]["services"]
    present = {name: containers[name] for name in expected["hashes"] if name in containers}
    # 其余服务原样留着：少了被依赖的服务，Compose 不肯算
    adjusted = dict(expected["compose"], services={**services, **{
        name: at_live_paths(name, services[name], container, expected["files"], known)
        for name, container in present.items()}})
    hashes = engine.compose_hashes(adjusted)
    by_hand = {entry["service"]: entry for entry in known if "networks" in entry}
    trimmed = {name: without_networks(adjusted["services"][name], by_hand[name]["networks"])
               for name in present if name in by_hand and hashes[name] != label_hash(present[name])}
    explained = engine.compose_hashes(
        dict(adjusted, services={**adjusted["services"], **trimmed})) if trimmed else {}

    rows = []
    for name in sorted(expected["hashes"]):
        if name not in present:
            rows.append(Row(name, [DIFFERENT, DIFFERENT, UNCHECKED], ["没有这个容器"], []))
            continue
        container, notes, items = present[name], [], []
        if hashes[name] == label_hash(container):
            first = SAME
        elif name in trimmed and explained[name] == label_hash(container):
            first = EXPLAINED
            notes.append("指纹：" + because(by_hand[name]))
        else:
            first = DIFFERENT
            notes.append("指纹：和发布里的定义不同")
            items.append(Item(name, "指纹", "容器是用另一份定义建的", label_hash(container)))
        also, second = variants(name, services[name], expected["files"], known), SAME
        for item in differences(engine, name, services[name], expected["compose"], container, expected["files"]):
            live, entry = also.get(item.key.partition(" ")[2], (None, None))
            if item.key.startswith("文件 ") and item.live == live:
                notes.append(f"运行态：{item.key}，{because(entry)}")
                second = worse(second, EXPLAINED)
            else:
                notes.append(f"运行态：{item.key}，{item.detail}")
                second = DIFFERENT
                items.append(item)
        third, more, found = inside(engine, name, services[name], container, expected["files"], method, known)
        rows.append(Row(name, [first, second, third], notes + ["容器内：" + note for note in more], items + found))
    return rows


def passed(rows):
    return bool(rows) and all(verdict in (SAME, EXPLAINED, NONE) for row in rows for verdict in row.verdicts)
