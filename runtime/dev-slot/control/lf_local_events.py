"""Durable private outbox. Only the GUI agent invokes the fixed notification program."""
import datetime
import os
import subprocess

SERVICE_END = 1801126800
from lf_protocol import GEN, SHA, digest, exact, fields, isint, need, same, valid

ALERTS = {
    "driver-readback": "LFDriverHeartbeatLost",
    "driver": "LFDriverFailed",
    "approval-notices": "LFApprovalReadFailed",
    "order": "LFInstallationInvalid",
    "eval-pending": "LFEvalInventoryUnknown",
    "notification": "LFNotificationPending",
}
DEADLINES = {"expires_24h":"LFApprovalExpires24h", "expired":"LFApprovalExpired"}
NOTICES = frozenset(ALERTS.values()) | frozenset(DEADLINES.values()) | {
    "LFRouteIncomplete", "LFObservationIncomplete", "LFDriverHeartbeatLostResolved",
    "LFAdmissionBlocked", "LFNotificationPendingResolved",
}


def outbound(name, start, seconds):
    need(name in NOTICES and isint(start, 1) and (seconds is None or isint(seconds)), "event format")
    return dict(alertname=name, site="nodeb",
                startsAt=datetime.datetime.fromtimestamp(start, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                remaining_seconds=seconds)


def notify(event):
    exact(event, "alertname site startsAt remaining_seconds")
    stamp = datetime.datetime.strptime(event["startsAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    need(same(event, outbound(event["alertname"], int(stamp.timestamp()), event["remaining_seconds"])),
         "notification projection")
    message = " ".join(str(event[k]) for k in ("alertname", "site", "startsAt", "remaining_seconds"))
    script = 'on run argv\ndisplay notification (item 1 of argv) with title "Agent-Infra"\nend run'
    return subprocess.run(["/usr/bin/osascript", "-e", script, message], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


class ReporterBase:
    def __init__(self, store, health, clock):
        self.store, self.health, self.clock = store, health, clock

    def notice(self, event_id, event):
        """ACK means fsynced locally. Mac notification has its own receipt and retries."""
        exact(event, "approval_ref approval_revision run_id kind business_until service_cap")
        ref, rev, kind = (event[k] for k in ("approval_ref","approval_revision","kind"))
        until = event["business_until"]
        need(valid(ref) and valid(event["run_id"]) and isint(rev,1) and kind in DEADLINES
             and isint(until,1,SERVICE_END) and event["service_cap"] is (until == SERVICE_END)
             and event_id == digest([ref,rev,kind])
             and self.clock() >= until - (86400 if kind=="expires_24h" else 0), "invalid notice")
        return self._record(event_id, digest(event), DEADLINES[kind], until, once=True)

    def alert(self, run, reason):
        # Keep the reason and Run out of logs, files and AppleScript arguments.
        name = ALERTS.get(run, "LFAdmissionBlocked")
        if str(reason).startswith("route incomplete"):
            name = "LFRouteIncomplete"
        elif str(reason).startswith("poll incomplete") or reason in ("lost observer","empty unresolved"):
            name = "LFObservationIncomplete"
        key = digest([GEN, name, str(run)])
        return self._record(key, key, name, None)

    def _record(self, key, check, name, until, once=False):
        t = self.clock()
        with self.store.transaction() as db:
            events = db.setdefault("events",{})
            row = events.get(key)
            if row and row.get("resolved") is not None and row["sent_at"] is not None and t-row["sent_at"] >= 300:
                row = None
            if row:
                need(row["check"] == check, "changed event")
                if once or row["sent_at"] is None or t-row["sent_at"] < 300:
                    return True
            start = row["created_at"] if row else t
            seconds = None if until is None else max(0, until-t)
            events[key] = dict(body=outbound(name,start,seconds), check=check, created_at=start,
                               until=until, sent_at=None, attempt_at=None, attempts=0)
        return True

    def publish(self, result):
        t = self.clock()
        need(result["generation"]==GEN and type(result["occupied"]) is bool
             and isint(result["at"], t-3,t), "bad driver heartbeat")
        with self.health.transaction() as db:
            db.update(result,pid=os.getpid())

    def readback(self, sup):
        report = getattr(self.health, "snapshot", self.health.read)()
        t = self.clock()
        need(fields(report,dict(generation=GEN)) and type(report["occupied"]) is bool
             and isint(report["at"], t-3,t) and isint(report["pid"],1), "driver readback")
        return report

    def watch(self):
        try:
            self.readback(None)
        except (ValueError, OSError, RuntimeError, KeyError, TypeError):
            return self.alert("driver-readback","stale")
        # Atomically enqueue recovery once. Preserve an undelivered original.
        k = digest([GEN,ALERTS["driver-readback"],"driver-readback"])
        with self.store.transaction() as db:
            row = db.get("events",{}).get(k)
            if row is not None and not row.get("resolved"):
                t = self.clock()
                row["resolved"] = t
                new = digest([k,row["created_at"],"clear"])
                db["events"][new] = dict(body=outbound("LFDriverHeartbeatLostResolved",row["created_at"],None),
                    check=new,created_at=t,until=None,sent_at=None,attempt_at=None,attempts=0)
        return True

    def dispatch(self, post=notify):
        """One GUI agent. Claim before external I/O. Do not hold any ledger while posting."""
        t = self.clock()
        with self.store.transaction() as db:
            pending = []
            for k,r in db.get("events",{}).items():
                if r["sent_at"] is not None:
                    continue
                attempt = r["attempt_at"]
                if attempt is None or t-attempt >= min(60, 5 * 2**min(4,r["attempts"]-1)):
                    pending.append((r["created_at"], r["body"]["alertname"].endswith("Resolved"), k))
            if not pending:
                return False
            _, _, key = min(pending)
            r = db["events"][key]
            r.update(attempt_at=t,attempts=r["attempts"]+1)
            body = dict(r["body"])
            if r["until"] is not None:
                body["remaining_seconds"] = max(0, r["until"]-t)
            token = (r["created_at"],r["check"],r["attempts"],r["attempt_at"])
        try:
            ok = post(body) is True
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
            ok = False
        if ok:
            with self.store.transaction() as db:
                r = db["events"][key]
                need((r["created_at"],r["check"],r["attempts"],r["attempt_at"])==token, "delivery changed")
                r["sent_at"] = self.clock()
        return ok
