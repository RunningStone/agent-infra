"""Mirror critical incidents to the steward, independent of the Akmatori receiver."""
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mac_guest import guest
from resident_metrics import (APPROVAL, CONTAINERS, DOCKER, ERRORS, SUPPORT, atomic, call,
                              exists, integer, known_login, private, read, require, unique)

RECEIPT = Path("@@PLACE_RECEIPTS@@") / "usage_receipt.py"
BOOK = SUPPORT / "state/nodes/mac-colima/node-allocation.json"
API = "http://127.0.0.1:9093/api/v2/alerts"
FETCH = [*DOCKER, CONTAINERS + "alertmanager-1", "/bin/wget", "-qO-", "-T", "4"]
BUDGET = {"alertname": "AkmatoriBudgetRenewalFailed", "severity": "warning",
          "node": "mac-colima", "service": "akmatori"}
DOWN = "ComputeAlertDeliveryUnavailable"
STOPPED, STUCK = "ComputeMacGuestStopped", "ComputeMacGuestNotRestarted"
# Do not send annotations, arbitrary label text or identifiers to the conversation.
NEW_SPACE_ALERTS = frozenset({"ComputeGuestSpaceLow", "ComputeGuestDiskNearlyFull",
                              "ComputeJobSpoolTooLarge", "ComputeSchedulerLogsTooLarge"})
FORWARD_WARNINGS = frozenset({"ComputeAkmatoriInvestigationFailing"})
SPLIT_EVENTS = NEW_SPACE_ALERTS | FORWARD_WARNINGS
KNOWN = SPLIT_EVENTS | frozenset("""
ComputeQueueUnavailable ComputeGuestReserve ComputeIdentityControllerUnavailable
ComputeResidentIntakeClosed ComputeResidentSchedulerUnavailable
ComputeMacExecutionLeaseUnhealthy ComputeNODEBExecutionLeaseUnhealthy
ComputeAkmatoriUnavailable ComputeAlertDeliveryUnavailable
ComputeMacGuestStopped ComputeMacGuestNotRestarted
NODEBResourceMissing NODEBRootFull NODEBMemoryLow NODEBSwapLow
RenewalNearExpiry RenewalExpired RenewalControllerStopped RenewalLoginRequired
ResidentInspectionStopped ResidentMetricsStopped ResidentDeliveryStopped
""".split())
# What the owner has to do about the NODEB login. On this Mac's screen in these words, and by name into the queue, for the steward to pass on.
HINTS = {
    "NODEBLoginExpiring": "【提醒】NODEB 登录大约 {until} 到期。这是按上次批准加 12 小时推算的。到期后要在 Tailscale 里再点一次批准。",
    "NODEBLoginRequired": "【提醒】NODEB 登录在等你到 Tailscale 点一次批准。点之前 NODEB 的新作业先等着，Mac 作业照常。",
}


def stamp(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(dt.tzinfo is not None)
    return integer(int(dt.timestamp()))


def iso(second):
    return datetime.fromtimestamp(second, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def budget_recovered(row, book, now):
    """Do not change the budget. Require a subsequent proven current allocation."""
    signed = {k: v for k, v in book.items() if k != "checksum"}
    encoded = json.dumps(signed, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()
    require(hashlib.sha256(encoded).hexdigest() == book["checksum"])
    receipt = book["receipts"][-1]
    future = book["next"]
    last_failure = max(stamp(row["startsAt"]), stamp(row["updatedAt"]))
    if (receipt["kind"] not in ("renewed", "recovered", "initial")
            or not integer(receipt["start"]) <= now < integer(receipt["end"]) == future["start"]
            or receipt["reading"]["observed_at"] != receipt["observed_at"]
            or not last_failure < integer(future["prepared_at"]) <= now):
        return False
    observed = integer(receipt["observed_at"])
    for issue in book["alerts"]:
        recovery = issue.get("recovery")
        if not recovery or recovery["recorded_at"] > now:
            return False
        observed = max(observed, integer(recovery["reading"]["observed_at"]))
    return observed == future["prepared_at"]


def resolve_budget(row, now):
    if (row["labels"] == BUDGET and stamp(row["endsAt"]) > now
            and budget_recovered(row, read(BOOK, 0o600)["akmatori"], now)):
        data = [{"labels": BUDGET, "startsAt": row["startsAt"], "endsAt": iso(now)}]
        call([*FETCH, "--header", "Content-Type: application/json", "--post-data",
              json.dumps(data), API], 6)


def fetch():
    raw = call([*FETCH, API], 6, limit=1048576)
    rows = json.loads(raw, object_pairs_hook=unique)
    require(type(rows) is list and len(rows) <= 2048)
    return rows


def incident(row, now):
    labels = row["labels"]
    name = labels["alertname"]
    if (labels.get("severity") != "critical" and name not in FORWARD_WARNINGS) or stamp(row["endsAt"]) <= now:
        return None
    status = row["status"]["state"]
    require(status in ("active", "suppressed", "unprocessed"))
    if name not in KNOWN:
        name = "UnknownCritical"
    site = "nodeb" if labels.get("node") == "nodeb" or "NODEB" in name else "mac"
    started = stamp(row["startsAt"])
    require(started <= now + 5)
    remaining = row.get("annotations", {}).get("remaining_seconds", "")
    until = now + int(remaining) if re.fullmatch(r"-?[0-9]{1,7}", remaining) else None
    return (name, site, started, until, status == "active")


def message(item, now, resolved):
    name = item["name"]
    require(type(item["start"]) is int and (item["until"] is None or type(item["until"]) is int))
    require((name in KNOWN or name == "UnknownCritical") and item["site"] in ("mac", "nodeb"))
    remaining = None if resolved or item["until"] is None else item["until"] - now
    return dict(name=name, site="NODEB" if item["site"] == "nodeb" else "Mac",
                started_at=item["start"], state="resolved" if resolved else "firing",
                remaining_seconds=remaining)


def enqueue(event):
    # Item 06 keys each record by (name, site, started_at, state).
    data = (json.dumps(event, separators=(",", ":")) + "\n").encode("ascii")
    answer = json.loads(call(["/usr/bin/python3", "-IBS", str(RECEIPT), "alert"], 5, data))
    require(type(answer["recorded"]) is bool)


def notify(event):
    name = "未知告警" if event["name"] == "UnknownCritical" else event["name"]
    title = "告警解除" if event["state"] == "resolved" else "严重告警"
    text = f"【{title}】{name}，{event['site']}，{iso(event['started_at'])}"
    if event["remaining_seconds"] is not None:
        text += f"，剩余 {event['remaining_seconds']} 秒"
    show(text)


def show(text):
    script = 'on run argv\ndisplay notification (item 1 of argv) with title "Agent-Infra"\nend run'
    call(["/usr/bin/osascript", "-e", script, text], 5)


def unreadable(state, now, ask=guest):
    """Alertmanager did not answer. True if it is down alone, and that is DOWN. A guest that is down is another fault with its own name, and then DOWN is not told as well.
    It is told at the second look, and again when both tries of reboot_watch.py must have failed. While the guest stops, or starts, neither can be told yet: then DOWN waits three minutes.
    These two never go into events: the version before this one breaks off at a name there that it does not know. In pending any name is fine for it."""
    try:
        seen = ask()
    except ERRORS:
        seen = ""
    fault = state.get("guest")
    if seen in ("dead", "away"):
        state["hold"] = now + 180
        if not fault:
            state["guest"] = {"start": now, "told": []}
            return False
        for name, after in ((STOPPED, 0), (STUCK, 900)):
            if name not in fault["told"] and now - fault["start"] >= after:
                fault["told"].append(name)
                append(state, dict(name=name, site="mac", start=fault["start"], until=None), now, False)
        return False
    if seen == "up":
        guest_back(state, now)
    else:
        state.setdefault("hold", now + 180)
    return now >= state.get("hold", now)


def guest_back(state, now):
    fault = state.pop("guest", None)
    if fault and fault["told"]:
        append(state, dict(name=STOPPED, site="mac", start=fault["start"], until=None), now, True)


def update(state, rows, now, close_budget=resolve_budget, down=True):
    # Only a successful full listing can retire an incident. Keep suppressed incidents
    # open but never start a new notification from a suppressed alert.
    events = state["events"]
    seen = {}
    complete = rows is not None
    if complete:
        guest_back(state, now)
        if now >= state.get("hold", 0):                     # Colima restarts Docker once more after a start, so the first listing is not the end of it
            state.pop("hold", None)
        for row in rows:
            if row["labels"] == BUDGET:
                try:
                    close_budget(row, now)
                except ERRORS:
                    state["budget_check_failed"] = True
                continue
            hit = incident(row, now)
            if hit:
                name, site, started, until, active = hit
                key = name + "/" + site
                if key not in seen or active and not seen[key][-1]:
                    seen[key] = hit
    else:
        for item in events.values():
            item["missing"] = None
        if down:
            seen[DOWN + "/mac"] = (DOWN, "mac", now, None, True)

    for key, (name, site, started, until, active) in seen.items():
        # The old poller ignores space_events, so a whole recovery can pass unseen during rollback.
        if active and name in SPLIT_EVENTS and key in events and started > events[key]["start"]:
            append(state, events.pop(key), now, True)
        if key not in events and active:
            events[key] = dict(name=name, site=site, start=started, until=until, missing=None)
            append(state, events[key], now, False)
        if key in events:
            events[key].update(missing=None, until=until)
    if complete:
        for key, item in events.items():
            if key not in seen and item["missing"] is None:
                item["missing"] = now
    state.update(at=now, complete=complete)


def remind(path, state, now, show):
    """Once for each approval that ends, however often the login fails, and only for the screen and pending: an older version reads those as they are, and passes over a key that it does not know.
    It goes by login.json, not by the same two warnings in Alertmanager: that file knows which approval it is, and it is there while the guest is down."""
    row = known_login(path.with_name("login.json"))
    approved = row.get("approved_at", 0)
    if state.get("login", {}).get("approved_at") != approved:
        state["login"] = dict(approved_at=approved, told=[])
    told, end = state["login"]["told"], approved + APPROVAL
    if "wait_at" in row:
        name, start, left = "NODEBLoginRequired", row["wait_at"], None
    elif approved and 0 < end - now <= 3600:
        name, start, left = "NODEBLoginExpiring", end - 3600, end - now
    else:
        return
    if name in told:
        return
    told.append(name)
    state["pending"].append(dict(event=dict(name=name, site="NODEB", started_at=start, state="firing", remaining_seconds=left), local=True))
    store(path, state)
    try:
        show(HINTS[name].format(until=time.strftime("%H:%M", time.localtime(end))))
    except ERRORS:
        state["local_failure_at"] = now


def store(path, state):
    atomic(path, json.dumps(state, allow_nan=False, sort_keys=True).encode())


def append(state, item, now, resolved):
    event = message(item, now, resolved)
    state["pending"].append(dict(event=event, local=False))


def deliver(path, state, queue, local):
    # Local notifications do not wait for Home, the queue or a successful earlier send.
    for row in state["pending"]:
        if not row["local"]:
            row["local"] = True
            store(path, state)
            try:
                local(row["event"])
            except ERRORS:
                state["local_failure_at"] = state["at"]
    while state["pending"]:
        row = state["pending"][0]
        try:
            queue(row["event"])
        except ERRORS:
            state["complete"] = False
            store(path, state)
            break
        state["pending"].pop(0)
        store(path, state)


def tick(path, now, poll=fetch, queue=enqueue, local=notify, show=show, ask=guest):
    state = read(path, 0o600) if exists(path) else {"events": {}, "pending": []}
    # Older versions can drain pending but fail when resolving an unfamiliar name in events.
    # Track the new alerts with the others, then put them back under a separate key before saving.
    events = state["events"]
    events.update(state.pop("space_events", {}))
    state["budget_check_failed"] = False
    try:
        update(state, poll(), now)
    except ERRORS:
        update(state, None, now, down=unreadable(state, now, ask))
    for key, item in list(events.items()):
        if state["complete"] and item["missing"] is not None and now - item["missing"] >= 20:
            append(state, item, now, True)
            del events[key]
        elif item["name"] in SPLIT_EVENTS:
            state.setdefault("space_events", {})[key] = events.pop(key)
    store(path, state)
    remind(path, state, now, show)
    store(path, state)
    deliver(path, state, queue, local)


def main():
    os.umask(0o077)
    folder = private()
    with (folder / "notice.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        tick(folder / "notice.json", int(time.time()))


if __name__ == "__main__":
    main()
