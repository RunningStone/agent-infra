"""问正在运行的程序：你现在用的是不是这几份配置。

文件内容一致，不等于程序已经读了它。能直接问的在这里问，不拿启动时间推断：

prometheus        它自己报出的配置和规则
alertmanager      它自己报出的配置原文摘要
grafana           它自己报出的看板和数据源
prometheus-query  NGINX 报不出配置，改为看行为：放行的、不放行的各访问一次
HTCondor          向守护进程问每一项设置，和它现在从文件里读到的比

接口没答、答的条数不对、少了字段，都算没核到，不算一致。别的服务没有办法问，compare 写“是否已加载未核”。
"""
import hashlib
import json
import re
import urllib.parse

from .render import Refuse

# Prometheus 报出的配置会补上默认值。只有这些可以多出来，值也要一样。照 3.17.0 的实际回答列的
DEFAULTS = {
    "scrape_protocols": ["OpenMetricsText1.0.0", "OpenMetricsText0.0.1", "PrometheusText1.0.0", "PrometheusText0.0.4"],
    "metrics_path": "/metrics", "scheme": "http", "timeout": "10s", "api_version": "v2", "follow_redirects": True,
    "enable_http2": True, "enable_compression": True, "honor_timestamps": True, "track_timestamps_staleness": False,
    "extra_scrape_metrics": False, "scrape_native_histograms": False, "always_scrape_classic_histograms": False,
    "convert_classic_histograms_to_nhcb": False, "metric_name_validation_scheme": "utf8",
    "metric_name_escaping_scheme": "allow-utf-8", "outofordertimewindow": 0,
    "runtime": {"gogc": 75, "log_level": "info"},
    "otlp": {"label_name_preserve_multiple_underscores": True, "label_name_underscore_sanitization": True,
             "translation_strategy": "UnderscoreEscapingWithSuffixes"},
}
UNITS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
BEHIND = "它后面的 Prometheus 没应答，该拒绝的访问都核过"      # 它自己没有问题，up 可以照常去修 Prometheus
DAEMON = {"cm": "-negotiator", "submit": "-schedd", "execute": "-startd"}


def plain(value):
    """90s 和 1m30s 是同一个值。Prometheus 把 192MB 当作 192MiB，也这样报出来。"""
    if isinstance(value, str) and re.fullmatch(r"\d+[KMGTPE]i?B", value):
        return value.replace("iB", "B")
    if isinstance(value, str) and re.fullmatch(r"(\d+(ms|[smhdwy]))+", value):
        return sum(int(number) * UNITS[unit] for number, unit in re.findall(r"(\d+)(ms|[smhdwy])", value))
    return value


def unlike(ours, live, place="", defaults=None):
    """我们写的每一项都要有，而且相同。多出来的只能是 defaults 里的。返回第一处不同的位置。"""
    if isinstance(ours, dict) and isinstance(live, dict):
        for key in ours:
            found = unlike(ours[key], live[key], f"{place}.{key}", defaults) if key in live else f"{place}.{key}"
            if found:
                return found.lstrip(".")
        for key in sorted(set(live) - set(ours)) if defaults is not None else ():
            if key not in defaults or defaults[key] not in (None, live[key]):
                return f"{place}.{key}".lstrip(".")
        return None
    if isinstance(ours, list) and isinstance(live, list) and len(ours) == len(live):
        return next(filter(None, (unlike(*pair, place, defaults) for pair in zip(ours, live))), None)
    return None if plain(ours) == plain(live) else place or "开头"


def get(engine, container, *urls):
    return engine.exec(container["Id"], "wget", "-q", "-O", "-", *urls)


def ask(engine, container, *urls):
    """逐个访问，每个网址必须正好回一份 JSON。"""
    decoder, found, text = json.JSONDecoder(), [], get(engine, container, *urls).strip()
    while text:
        value, end = decoder.raw_decode(text)
        found.append(value)
        text = text[end:].strip()
    if len(found) != len(urls):
        raise ValueError("回答的份数不对")
    return found


def data(engine, container, *urls):
    """问 Prometheus，每一份都要说自己成功了。"""
    found = ask(engine, container, *urls)
    if any(reply["status"] != "success" for reply in found):
        raise ValueError("没有成功")
    return [reply["data"] for reply in found]


def prometheus(engine, container, files):
    base = "http://127.0.0.1:9090/api/v1/"
    config, rules = data(engine, container, base + "status/config", base + "rules")
    ours, live, wanted = engine.read_yaml(files["prometheus.yml"], config["yaml"], files["rules.yml"])
    # 没写的几项，它按 global 补；global 自己没写的，它填内置默认值
    given = ours.get("global") or {}
    filled = {name: given.get(name) for name in ("scrape_interval", "scrape_timeout", "evaluation_interval")}
    found = unlike(ours, live, "", dict(DEFAULTS, **filled))
    if found:
        return "正在用的配置和文件不同：" + found
    groups = rules["groups"]
    if any(set(group) != {"name", "rules"} or not set(rule) <= {"alert", "expr", "for", "labels", "annotations"}
           for group in wanted["groups"] for rule in group["rules"]):
        raise ValueError("规则文件里有这里不会核的字段")
    if [group["name"] for group in groups] != [group["name"] for group in wanted["groups"]]:
        return "正在用的规则和文件不同：分组"
    pairs = [(rule, live) for group, loaded in zip(wanted["groups"], groups)
             for rule, live in zip(group["rules"] + [None] * len(loaded["rules"]), loaded["rules"] + [None] * len(group["rules"]))
             if rule or live]
    for rule, live in pairs:
        name = (rule or {}).get("alert") or (live or {}).get("name")
        if not rule or not live or [rule["alert"], plain(rule.get("for", "0s")), rule.get("labels") or {}, rule.get("annotations") or {}, 0] \
                != [live["name"], live["duration"], live["labels"], live["annotations"], live.get("keepFiringFor", 0)]:
            return f"正在用的规则和文件不同：{name}"
    # 表达式的写法有很多种，请它自己把两边都整理成同一种再比
    asked = [text for rule, live in pairs for text in (rule["expr"], live["query"])]
    tidy = data(engine, container, *(base + "format_query?" + urllib.parse.urlencode({"query": text}) for text in asked))
    if not all(type(text) is str and text for text in tidy):
        raise ValueError("整理出来的不是表达式")
    different = [rule["alert"] for (rule, _), ours, live in zip(pairs, tidy[::2], tidy[1::2]) if ours != live]
    return "正在用的规则和文件不同：" + "、".join(different) if different else ""


def alertmanager(engine, container, files):
    told = re.search(r"^alertmanager_config_hash (\S+)$", get(engine, container, "http://127.0.0.1:9093/metrics"), re.M)
    # 算法见 Alertmanager 的 config/coordinator.go：MD5 的前 6 个字节
    wanted = int.from_bytes(hashlib.md5(files["alertmanager.yml"].encode()).digest()[:6], "little")
    return "" if float(told.group(1)) == wanted else "正在用的配置和文件不同"


def grafana(engine, container, files):
    base = "http://127.0.0.1:3000/ops/api/"
    dashboard = json.loads(files["overview.json"])
    settings, live = ask(engine, container, base + "frontend/settings", base + "dashboards/uid/" + dashboard["uid"])
    found = unlike({key: value for key, value in dashboard.items() if key not in ("id", "version")}, live["dashboard"])
    if found:
        return "正在用的看板和文件不同：" + found
    sources, providers = engine.read_yaml(files["compute.yaml"], files["provider"])
    if not live["meta"]["provisioned"] or live["meta"]["folderTitle"] != providers["providers"][0]["folder"]:
        return "看板不是从文件来的"
    for source in sources["datasources"]:
        wanted = {key: source[key] for key in ("type", "uid", "jsonData") if key in source}
        if unlike(wanted, settings["datasources"].get(source["name"], {})):
            return f"正在用的数据源和文件不同：{source['name']}"
        if source["type"] == "prometheus":      # 地址不外露，就真的经它查一次，要有数
            if not data(engine, container, f"{base}datasources/proxy/uid/{source['uid']}/api/v1/query?query=up")[0]["result"]:
                raise ValueError("查不到数")
    return ""


def prometheus_query(engine, container, files):
    text = files["prometheus-query.conf"]
    address = re.search(r"listen (?:([\d.]+):)?9091;", text).group(1) or "127.0.0.1"
    # 从它自己的地址访问：写了 allow 和 deny 的现场，自己不在放行名单里
    allowed, silent, behind = 403 if re.search(r"allow [\d.]+;\s*deny all;", text) else 200, False, False
    for path, wanted in (("api/v1/query?query=up", allowed), ("api/v1/status/config", 404), ("", 404)):
        # 前面一条没问到，不能盖过后面一条的不符，所以接着问
        try:
            said = engine.exec(container["Id"], "sh", "-c", 'wget -S -O /dev/null "$1" 2>&1 || true', "sh",
                               f"http://{address}:9091/{path}")
        except Refuse:
            said = ""
        code = (re.findall(r"HTTP/1\.\d (\d+)", said) or [""])[0]     # wget 会跟着跳转走，要的是它自己的第一个回应
        if not code:
            silent = True
        elif wanted == 200 and code in ("502", "503", "504"):       # 放行了，是后面的 Prometheus 没应答
            behind = True
        elif code != str(wanted):
            return f"访问 /{path.partition('?')[0]} 的回应和配置不符"
    if silent:
        raise ValueError("没有回应")
    if behind:
        raise Refuse(BEHIND)
    return ""


def condor(engine, container, files, daemon):
    names = sorted({name for name, value in re.findall(r"^([A-Za-z_]\w*) *=(.*)$", files["99-compute.conf"], re.M) if value.strip()})
    on_disk, in_use = (engine.exec(container["Id"], "condor_config_val", *how, *names) for how in ((), (daemon,)))
    if {len(on_disk.splitlines()), len(in_use.splitlines())} != {len(names)}:
        raise ValueError("回答的条数不对")
    return "" if on_disk == in_use else "守护进程正在用的设置和文件不同"


def loaded(engine, service, container, files):
    """files 是 {挂载位置: 内容}。返回哪里不同，一致是空的，没有办法问的服务是 None。问了没答全就拒绝。"""
    named = {"provider" if "/dashboards/" in target else target.rpartition("/")[2]: content.decode()
             for target, content in files.items()}
    daemon = DAEMON.get(service.partition("-")[0])
    how = {"prometheus": prometheus, "alertmanager": alertmanager, "grafana": grafana,
           "prometheus-query": prometheus_query}.get(service)
    try:
        if daemon:
            return condor(engine, container, named, daemon)
        return how(engine, container, named) if how else None
    except (Refuse, ValueError, LookupError, AttributeError, TypeError) as reason:
        raise Refuse(f"{service} 没有完整回答它正在用什么" + (f"：{BEHIND}" if str(reason) == BEHIND else ""))
