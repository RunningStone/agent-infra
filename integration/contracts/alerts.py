"""告警事件：Alertmanager 送给 Akmatori 的内容（webhook 第 4 版）。

同一件事的触发和恢复，用 fingerprint 加 startsAt 对上。Alertmanager 会按 repeat_interval 重发，
重发的 startsAt 不变，所以还是同一件事，不能当成新告警。
"""
import datetime
import re
import sys

from . import run, text

VERSION = "alerts/v1"
ZERO_TIME = "0001-01-01T00:00:00Z"
STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)")
STATES = ("firing", "resolved")


def moment(stamp):
    """真正存在的时刻，写错的返回 None。Python 只认到微秒，更细的不影响先后。"""
    if not STAMP.fullmatch(str(stamp)) or stamp == ZERO_TIME:
        return None
    try:
        return datetime.datetime.fromisoformat(re.sub(r"\.\d+", lambda part: (part.group() + "00000")[:7], stamp)
                                               .replace("Z", "+00:00"))
    except ValueError:
        return None


def event_key(alert):
    """同一件事的标识。"""
    return alert["fingerprint"], alert["startsAt"]


def check(payload):
    if not isinstance(payload, dict):
        return ["应该是一个 JSON 对象"]
    problems = []
    if payload.get("version") != "4":
        problems.append("version 应该是 \"4\"")
    if payload.get("status") not in STATES:
        problems.append("status 应该是 firing 或 resolved")
    for name in ("receiver", "groupKey"):
        if not text(payload.get(name)):
            problems.append(f"缺 {name}")
    if payload.get("truncatedAlerts"):
        problems.append(f"有 {payload['truncatedAlerts']} 条告警被截掉，没有送到")
    alerts = payload.get("alerts")
    if not isinstance(alerts, list) or not alerts:
        return problems + ["缺 alerts"]
    seen = set()
    for number, alert in enumerate(alerts, 1):
        found = one(alert)
        problems += [f"第 {number} 条：{problem}" for problem in found]
        if not found:
            if event_key(alert) in seen:
                problems.append(f"第 {number} 条：同一件事在一次投递里出现两次")
            seen.add(event_key(alert))
    states = {alert.get("status") for alert in alerts if isinstance(alert, dict)}
    if payload.get("status") in STATES and states <= set(STATES):
        if payload["status"] != ("firing" if "firing" in states else "resolved"):
            problems.append("整组的 status 和里面的告警对不上")
    return problems


def one(alert):
    if not isinstance(alert, dict):
        return ["不是一个 JSON 对象"]
    problems = []
    labels = alert.get("labels")
    if not isinstance(labels, dict) or not all(isinstance(value, str) for value in labels.values()):
        problems.append("labels 应该是文字对文字")
    elif not labels.get("alertname"):
        problems.append("缺标签 alertname")
    if not re.fullmatch(r"[0-9a-f]{16}", str(alert.get("fingerprint"))):
        problems.append("fingerprint 应该是 16 位十六进制")
    start, end = moment(alert.get("startsAt")), moment(alert.get("endsAt"))
    if not start:
        problems.append("startsAt 不是有效时间")
    if alert.get("status") == "firing":
        if alert.get("endsAt") != ZERO_TIME:
            problems.append("还在触发，endsAt 应该是空时间")
    elif alert.get("status") == "resolved":
        if not end:
            problems.append("已恢复，却没有恢复时间")
        elif start and end < start:
            problems.append("恢复时间比触发还早")
    else:
        problems.append("status 应该是 firing 或 resolved")
    return problems


def follow(payloads):
    """把多次投递合成一件件事：{标识: 最后的状态}。恢复之后迟到的触发不会把它重新打开。"""
    events = {}
    for payload in payloads:
        for alert in payload["alerts"]:
            key = event_key(alert)
            if events.get(key) != "resolved":
                events[key] = alert["status"]
    return events


if __name__ == "__main__":
    sys.exit(run(VERSION, check))
