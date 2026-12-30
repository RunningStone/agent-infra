"""Five-minute NODEB detail and the daily operations page."""
from datetime import date, datetime, timedelta, timezone
from html import escape
from pathlib import Path
import re
from zoneinfo import ZoneInfo
try:
    from remote_probe import UNITS
except ModuleNotFoundError:
    from nodeb_probe import UNITS


DETAIL_INTERVAL = 300
DETAIL_FRESH = 375
ARCHIVE = re.compile(r"nodeb-ops-(\d{4}-\d{2}-\d{2})\.json")
DAILY_SCHEMA = "agent-infra.nodeb-daily/1"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
PROCESSES = ("process_count", "process_rss_bytes", "process_zombies")
SIZE = r"[0-9]{1,10}(?:\.[0-9]{1,4})?\s?[kKMGTPE]?(?:i?B)"
LONDON = "Europe/London"


def unsigned(value):
    return type(value) is int and 0 <= value < 2**63


def bits(value):
    return value if type(value) is int and value in (0, 1) else None


def labels(metric, key, value):
    return f'nodeb_{metric}{{{key}="{value}"}}'


def watch(row):
    home, containers, directories, notes = (row[k] for k in ("home", "containers", "directories", "container_notes"))
    if (not isinstance(home, str) or not Path(home).is_absolute() or
            not 0 < len(containers) <= 12 or not 0 < len(directories) <= 5 or len(notes) > 64 or
            not all(isinstance(v, dict) and all(NAME.fullmatch(k) for k in v)
                    for v in (containers, directories, notes)) or
            not all(isinstance(v, str) and NAME.fullmatch(v) for v in containers.values()) or
            not all(isinstance(v, str) and v.startswith(("~/", "/data/"))
                    and ".." not in Path(v).parts and not any(c in v for c in "\0\r\n")
                    for v in directories.values()) or
            not all(isinstance(v, str) and len(v) <= 512 for v in notes.values())):
        raise ValueError("invalid NODEB watch configuration")
    return row


def fields(config):
    rows = {"docker": ("nodeb_docker_ok",), "processes": tuple("nodeb_" + k for k in PROCESSES)}
    rows.update({f"service:{unit}": (labels("service_up", "unit", unit),) for unit in UNITS})
    rows.update({f"container:{role}": (labels("container_up", "role", role),)
                 for role in config["containers"]})
    rows.update({f"directory:{role}": (labels("directory_present", "location", role),
                                       labels("directory_owner_ok", "location", role))
                 for role in config["directories"]})
    return rows


def mapping(row):
    return row if type(row) is dict else {}


def detail_values(row, config):
    """Shape and validate each slow item independently."""
    row = mapping(row)
    groups = fields(config)
    observed = {}

    def put(group, values):
        observed.update({key: value for key, value in zip(groups[group], values) if value is not None})

    put("docker", [bits(row.get("docker"))])
    units = mapping(row.get("units"))
    for unit in UNITS:
        put(f"service:{unit}", [bits(units.get(unit))])
    if bits(row.get("docker")) == 1:
        for name in config["containers"]:
            put(f"container:{name}", [bits(mapping(row.get("containers")).get(name))])
    for name in config["directories"]:
        pair = mapping(row.get("dirs")).get(name)
        if type(pair) is list and len(pair) == 2:
            present, owner = map(bits, pair)
            if present == 0 or (present == 1 and owner is not None):
                put(f"directory:{name}", [present, owner if present else None])
    procs = row.get("processes")
    if type(procs) is list and len(procs) == 3 and all(map(unsigned, procs)) and procs[2] <= procs[0]:
        put("processes", procs)
    return observed


def same_inventory(record, config):
    return record.get("inventory") == [config["containers"], config["directories"]]


def remember_detail(raw, previous, config, now):
    groups = fields(config)
    values = detail_values(raw, config)
    same = same_inventory(previous, config)
    prior = mapping(previous.get("seen")) if same else {}
    started = previous.get("started", now) if same else now
    if not unsigned(started) or started > now:
        started = now
    seen = {group: now if names[0] in values else old if unsigned(old) and started <= old <= now else started
            for group, names in groups.items() for old in [prior.get(group)]}
    return {"inventory": [config["containers"], config["directories"]],
            "started": started, "attempt": now, "values": values, "seen": seen}


def detail_metrics(record, config, now):
    if not same_inventory(record, config):
        return {}
    groups = fields(config)
    seen = mapping(record.get("seen"))
    result = {labels("detail_seen_seconds", "check", k): seen[k] for k in groups
              if unsigned(seen.get(k)) and seen[k] <= now}
    stamp = record.get("attempt")
    if unsigned(stamp) and 0 <= now - stamp <= DETAIL_FRESH:
        result.update({"nodeb_detail_sample_seconds": stamp})
        values = mapping(record.get("values"))
        for names in groups.values():
            result.update({k: values[k] for k in names if unsigned(values.get(k))})
    return result


def day_due(now):
    local = datetime.fromtimestamp(now, ZoneInfo(LONDON))
    return local.date() if local.hour >= 9 else None


def day_cutoff(now):
    return datetime.fromtimestamp(now, ZoneInfo(LONDON)).hour >= 21


def quiet_overlaps(row, now, lookahead):
    windows = row["windows"]
    if set(row) != {"windows"} or type(windows) is not list:
        raise ValueError("invalid quiet windows")

    def utc(text):
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", text):
            raise ValueError("invalid UTC time")
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()

    for window in windows:
        if type(window) is not dict or set(window) != {"start", "end"}:
            raise ValueError("invalid quiet window")
        start, end = utc(window["start"]), utc(window["end"])
        if start >= end:
            raise ValueError("nonpositive quiet window")
        if start < now + lookahead and now < end:
            return True
    return False


def archive_path(folder, day):
    return folder / f"nodeb-ops-{day.isoformat()}.json"


def expired(folder, today):
    cutoff = today - timedelta(days=89)
    for path in folder.iterdir():
        match = ARCHIVE.fullmatch(path.name)
        if match and not path.is_symlink() and path.is_file():
            try:
                day = date.fromisoformat(match[1])
            except ValueError:
                continue
            if day < cutoff:
                yield path


def daily_values(data, config):
    data = mapping(data)
    raw_stats = data.get("stats")
    containers = {}
    lines = []
    if isinstance(raw_stats, str):
        lines = raw_stats.splitlines()
        for line in lines:
            parts = line.split("\t")
            if (len(parts) == 3 and NAME.fullmatch(parts[0]) and
                    re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,4})?%", parts[1]) and
                    re.fullmatch(SIZE + r" / " + SIZE, parts[2])):
                containers[parts[0]] = [parts[1], parts[2]]
    raw_storage = data.get("storage")
    storage = {}
    if isinstance(raw_storage, str):
        for line in raw_storage.splitlines():
            parts = line.split("\t")
            if len(parts) == 2 and parts[0] in ("Images", "Local Volumes") and re.fullmatch(SIZE, parts[1]):
                storage[parts[0]] = parts[1]
    sizes = {}
    for key, value in mapping(data.get("sizes")).items():
        if (key in config["directories"] and type(value) is dict and unsigned(value.get("bytes"))
                and type(value.get("partial")) is bool):
            sizes[key] = {"bytes": value["bytes"], "partial": value["partial"]}
    return {"containers": containers, "docker_stats_read": isinstance(raw_stats, str) and
            len(containers) == len(lines), "storage": storage, "sizes": sizes}


def take_day(day, at, fast, slow, daily):
    return {"schema": DAILY_SCHEMA, "date": day.isoformat(), "at": at, "fast": fast, "slow": slow,
            "daily": daily}


def render(record, config):
    def table(rows):
        return "<table>" + "".join("<tr>" + "".join(
            (f'<th scope="row">{escape(str(value))}</th>' if i == 0 else f'<td>{escape(str(value))}</td>')
            for i, value in enumerate(row)) + "</tr>" for row in rows) + "</table>"

    stamp = datetime.fromtimestamp(record["at"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    fast, slow, daily = (record[k] for k in ("fast", "slow", "daily"))
    no_window = "今天没有空档，没有扫" if record.get("no_window") else None

    def size(value):
        return "未测" if value is None else f"{value / 2**30:.2f} GiB"

    def hours(value):
        return "未测" if value is None else f"{value / 3600:.1f} 小时"

    state = {None: "未测", 0: "未就绪", 1: "正常"}
    cpu = fast.get("nodeb_cpu_percent")
    resources = [
        ("在线 / 开机时长", "在线" if fast else "未测", hours(fast.get("nodeb_uptime_seconds"))),
        ("CPU 使用率", "未测" if cpu is None else f"{cpu:.2f}%"),
        ("负载 1 / 5 / 15 分钟", *(fast.get(labels("load", "minutes", n), "未测") for n in ("1","5","15"))),
        ("可用 / 总内存", size(fast.get("nodeb_memory_available_bytes")), size(fast.get("nodeb_memory_total_bytes"))),
        ("扣全部预留后的内存", "未测（现有预约表不覆盖统一入口票）"),
        ("可用 / 总交换空间", size(fast.get("nodeb_swap_free_bytes")), size(fast.get("nodeb_swap_total_bytes"))),
        ("开机以来换入 / 换出页数", *(fast.get(labels("swap_pages_total", "direction", n), "未测") for n in ("in","out"))),
    ]
    for path, volume in (("/", "root"), ("/data", "data")):
        percent = fast.get(labels("disk_percent", "volume", volume))
        resources.append((path, state[fast.get(labels("disk_mounted", "volume", volume))],
                          "未测" if percent is None else f"{percent:.2f}%",
                          size(fast.get(labels("disk_available_bytes", "volume", volume)))))
    for key, load in sorted(fast.items()):
        match = re.fullmatch(r'nodeb_gpu_percent\{gpu="([0-9]+)"\}', key)
        if match:
            card = match[1]
            resources.append((f"GPU {card}", f"{load}%",
                              size(fast.get(labels("vram_used_bytes", "gpu", card))),
                              size(fast.get(labels("vram_total_bytes", "gpu", card)))))
    workloads = [("rootless Docker", state[slow.get("nodeb_docker_ok")]),
                 ("镜像总占用", daily["storage"].get("Images", no_window or "未测")),
                 ("卷总占用", daily["storage"].get("Local Volumes", no_window or "未测"))]
    workloads += [(unit, state[slow.get(labels("service_up", "unit", unit))]) for unit in UNITS]
    workloads += [(name, state[slow.get(labels("container_up", "role", role))])
                  for role, name in config["containers"].items()]
    if not daily["docker_stats_read"]:
        workloads.append(("运行中容器 CPU / 内存", no_window or "未测或未读完"))
    elif not daily["containers"]:
        workloads.append(("运行中容器", "无"))
    for name, (cpu, mem) in sorted(daily["containers"].items()):
        notes = config["container_notes"]
        purpose = next((notes[key] for key in sorted(notes, key=len, reverse=True)
                        if name == key or name.startswith(key + "-")), "没写用途")
        workloads.append((name, f"CPU {cpu}", f"内存 {mem}", purpose))
    locations = [("受管账号进程数", slow.get("nodeb_process_count", "未测")),
                 ("常驻内存合计（RSS，含共享页重复）", size(slow.get("nodeb_process_rss_bytes"))),
                 ("僵尸进程数", slow.get("nodeb_process_zombies", "未测"))]
    for role, path in config["directories"].items():
        present = slow.get(labels("directory_present", "location", role))
        owner = slow.get(labels("directory_owner_ok", "location", role))
        measured = daily["sizes"].get(role)
        if type(measured) is dict:
            amount = size(measured["bytes"])
            if measured["partial"]:
                amount += "（有子目录没权限读，实际更大）"
        else:
            amount = size(measured) if unsigned(measured) else (no_window or "未扫完或不可读")
        locations.append((path, {None: "目录未测", 0: "目录不存在或类型不符", 1: "目录存在"}[present],
                          {None: "属主未测", 0: "属主不符", 1: "属主正确"}[owner],
                          amount))
    day = escape(record["date"])
    return f"""<!doctype html>
<html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NODEB 运维页 · {day}</title>
<style>
body{{font:16px/1.5 system-ui,sans-serif;max-width:72rem;margin:2rem auto;padding:0 1rem;color:#18242a}}
table{{border-collapse:collapse;width:100%;overflow-wrap:anywhere}}
th,td{{padding:.4rem;text-align:left;border-bottom:1px solid #ccd3d5}}
</style>
<h1>NODEB 运维页 · {day}</h1><p>每日快照，采样于 {stamp}，伦敦日期 {day}。实时状态见 Grafana。</p>
<h2>整机占用</h2>{table(resources)}
<h2>Docker 和容器</h2>{table(workloads)}
<h2>关键位置</h2>{table(locations)}
</html>
""".encode("utf-8")
