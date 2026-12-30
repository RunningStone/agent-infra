"""验收时问正在跑的程序：抓取目标、样本、规则，和同一条告警在三处的记录。只读，都在容器里问，不开端口。

每个函数返回 0 或 1，1 是读到了但不对。没读到、答得不全都会报错，由 isolated.py 拒绝。
"""
import hashlib
import json
import re
import time
import urllib.parse
from datetime import datetime, timezone

from integration import effective

WINDOW = 30         # 每次看这么多分钟的样本
SETTLED = 20        # 抓一次最多 8 秒，留这么多秒，免得最后一个样本刚到一半
PLACES = {"prometheus": "http://127.0.0.1:9090/api/v1/",
          "grafana": "http://127.0.0.1:3000/ops/api/datasources/proxy/uid/compute-prom/api/v1/"}
EVENTS = ("SELECT coalesce(json_agg(json_build_array(external_id, raw_payload->>'startsAt', raw_payload->>'endsAt', status, title, "
          "source_uuid, to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')) ORDER BY received_at), '[]') "
          "FROM events WHERE source_type = 'alertmanager'")


def container(engine, service):
    return {"Id": f"{engine.project}-{service}-1"}


def told(engine, service, path, **query):
    (found,) = effective.data(engine, container(engine, service), PLACES[service] + path + "?" + urllib.parse.urlencode(query))
    return found


def clock(seconds):
    return datetime.fromtimestamp(int(float(seconds)), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def whole(moment):
    """告警开始的时刻，只取到秒。Akmatori 存的就只到秒，Prometheus 和 Alertmanager 还带小数。"""
    return re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z", moment).group(1) + "Z"


def fingerprint(labels):
    """Alertmanager 给告警编的号：排好序的标签算 FNV-1a。Prometheus 不存这个号，只能照它的标签算出来。"""
    number = 0xcbf29ce484222325
    for byte in b"".join(part.encode() + b"\xff" for pair in sorted(labels.items()) for part in pair):
        number = (number ^ byte) * 0x100000001b3 % 2 ** 64
    return f"{number:016x}"


def targets(engine):
    rows = told(engine, "prometheus", "targets", state="active")["activeTargets"]
    for row in sorted(rows, key=lambda row: row["scrapePool"]):
        print(row["labels"]["job"], row["labels"]["instance"], row["health"], "上次抓取 " + row["lastScrape"][:19] + "Z")
    return 0 if rows and all(row["health"] == "up" for row in rows) else 1


def rules(engine):
    rows = [(group["name"], rule["name"], rule["state"]) for group in told(engine, "prometheus", "rules")["groups"] for rule in group["rules"]]
    for row in rows:
        print(*row)
    print(f"共 {len(rows)} 条，在响 {sum(state == 'firing' for _, _, state in rows)} 条")
    return 0


def samples(engine, at=None):
    """到 at 为止 30 分钟里每个抓取目标的样本。旧样本没丢，同一个时刻再问，输出就一字不差。"""
    at = int(at or time.time() - SETTLED)
    direct, through = (sorted((row["metric"]["job"], row["metric"]["instance"], row["values"])
                              for row in told(engine, service, "query", query=f"up[{WINDOW}m]", time=at)["result"]) for service in PLACES)
    print(f"时刻 {at}（{clock(at)}），往前 {WINDOW} 分钟")
    for job, instance, values in direct:
        gap, since = max(((float(after[0]) - float(before[0]), before[0]) for before, after in zip(values, values[1:])), default=(0, values[0][0]))
        print(f"{job} {instance} {len(values)} 个样本，{clock(values[0][0])} 到 {clock(values[-1][0])}，"
              f"最长间隔 {gap:.0f} 秒（{clock(since)} 起），0 有 {sum(value == '0' for _, value in values)} 个，"
              f"最后 10 个是 {' '.join(value for _, value in values[-10:])}")
    print("全部样本 sha256:" + hashlib.sha256(json.dumps(direct).encode()).hexdigest())
    print("经 Grafana 的数据源查，" + ("是同样的数" if direct == through else "数不一样"))
    return 0 if direct and direct == through else 1


def firing(engine, now):
    """Prometheus 里每一次在响：{(编号, 开始): (名称, 最后一个样本的时刻)}。每 15 秒算一次，断开超过一分钟就是另一次。"""
    # 送出去的告警还会带上配置里的 external_labels，编号是连它们一起算的
    (config,) = engine.read_yaml(told(engine, "prometheus", "status/config")["yaml"])
    outside, found = config["global"].get("external_labels") or {}, {}
    for row in told(engine, "prometheus", "query", query='ALERTS{alertstate="firing"}[1d]', time=now)["result"]:
        labels = {key: value for key, value in row["metric"].items() if key not in ("__name__", "alertstate")}
        began = last = None
        for moment, _ in row["values"]:
            if last is None or moment - last > 60:
                began = moment
            found[fingerprint({**outside, **labels}), clock(began)] = labels["alertname"], moment
            last = moment
    return found


def alerts(engine, source, number=None, began=None):
    """三处的记录按编号加开始时刻归到一起。给了编号和时刻，就只看这一条，查得全才返回 0。"""
    now = int(time.time())
    fired = firing(engine, now)
    (listed,) = effective.ask(engine, container(engine, "alertmanager"), "http://127.0.0.1:9093/api/v2/alerts")
    listed = {(row["fingerprint"], whole(row["startsAt"])): row["labels"]["alertname"] for row in listed}
    received = {}
    for external, start, end, status, title, origin, moment in json.loads(engine.exec(
            container(engine, "postgres")["Id"], "psql", "-U", "akmatori", "-d", "akmatori", "-Atc", EVENTS)):
        received.setdefault((external, whole(start)), []).append((status, moment, whole(end), title, bool(source) and origin == source))
    wanted = [(number, began)] if number else sorted({*fired, *listed, *received}, key=lambda key: key[::-1])
    for key in wanted:
        name, last = fired.get(key, (None, 0))
        ongoing, here = last > now - 60, received.get(key, [])
        mine = {status for status, *_, ours in here if ours}
        print(*key, name or listed.get(key) or next((row[3] for row in here), ""))
        print("  Prometheus    " + ("没有这条" if not name else "在响" if ongoing else f"{clock(last)} 以后不再响"))
        print("  Alertmanager  " + ("在响" if key in listed else "没有列出。它只列还没恢复的"))
        for status, moment, end, _, ours in here:
            print(f"  Akmatori      {status} 收到于 {moment}" + (f"，恢复于 {end}" if status == "resolved" else "")
                  + "，来自" + ("登记的告警来源" if ours else "别的来源，不算"))
        if not here:
            print("  Akmatori      没有这条")
        if name and ongoing and key in listed and "firing" in mine:
            print("  触发：三处都有")
        elif name and not ongoing and key not in listed and {"firing", "resolved"} <= mine:
            print("  触发和恢复：都有")
        elif number:
            print("  还没有查全")
            return 1
    if not wanted:
        print("一条都没有")
    return 0
