#!/usr/bin/env python3
"""Read-only health checks for the resident compute control plane."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent
STATE = ROOT / "last.json"
DOCKER = ["@@DOCKER_BIN@@", "--context", "colima"]
CONTROLLER = "local.@@ACCOUNT@@.@@NAMESPACE@@.production-identity-window"
SCHEDULER = (
    "@@COMPOSE_PROJECT@@-cm-production-1",
    "@@COMPOSE_PROJECT@@-submit-production-1",
)
AKMATORI = (
    "@@COMPOSE_PROJECT@@-akmatori-agent-1",
    "@@COMPOSE_PROJECT@@-akmatori-api-1",
)
ALERTMANAGER = "@@COMPOSE_PROJECT@@-alertmanager-1"
POSTGRES = "@@COMPOSE_PROJECT@@-postgres-1"
SITES = ("mac", "nodeb")
SERVICES = SCHEDULER + AKMATORI + (ALERTMANAGER,)
NAMES = {
    "controller": "ComputeIdentityControllerUnavailable",
    "intake": "ComputeResidentIntakeClosed",
    "scheduler": "ComputeResidentSchedulerUnavailable",
    "mac": "ComputeMacExecutionLeaseUnhealthy",
    "nodeb": "ComputeNODEBExecutionLeaseUnhealthy",
    "akmatori": "ComputeAkmatoriUnavailable",
    "alertmanager": "ComputeAlertDeliveryUnavailable",
    "storage_preview": "ComputeStoragePreviewFailed",
    "nodeb_bookings": "ComputeNODEBBookingsNotRefreshed",
    "akmatori_investigation": "ComputeAkmatoriInvestigationFailing",
}
PREVIEW = ROOT.parent / "storage/reports/health.json"
# Nothing waits for the preview, so it may fail for three of its rounds before anybody hears of it, and then only as a warning.
# The booking table is counted again every three minutes and is good for ten: the warning comes while the last one still stands.
BOOKINGS = ROOT.parent / "jobs/bookings.json"
PATIENCE = {"storage_preview": 900, "nodeb_bookings": 300, "akmatori_investigation": 0}
INVESTIGATION_STUCK_SECONDS = 1800
INVESTIGATION_SQL = (
    "SELECT 'done', status, COALESCE(floor(extract(epoch FROM completed_at))::bigint, 0) "
    "FROM (SELECT status, completed_at FROM public.agent_runs "
    "WHERE status <> 'running' AND completed_at IS NOT NULL "
    "ORDER BY completed_at DESC LIMIT 2) d "
    "UNION ALL "
    "SELECT 'run', status, COALESCE(floor(extract(epoch FROM COALESCE(started_at, created_at)))::bigint, 0) "
    "FROM (SELECT status, started_at, created_at FROM public.agent_runs "
    "WHERE status = 'running' "
    "ORDER BY COALESCE(started_at, created_at) ASC LIMIT 1) r"
)


def run(argv):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, encoding="utf-8", timeout=8, check=True)
    if len(result.stdout) > 16384:
        raise ValueError("oversize health response")
    return result.stdout


def state(path):
    return json.loads(path.read_text(encoding="utf-8"))


def intake_ready(now):
    supervisor = ROOT.parent / "supervisor-retry-02"
    legacy = (Path.home() / "Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@"
              / "production-20261228/retry-02-@@CHECKPOINT_DIR@@/bundle")
    if any(os.path.lexists(path) for path in (legacy / "STOP", supervisor / "STOP", supervisor / "ROTATION-PAUSE")):
        return False
    try:
        open_receipt = state(supervisor / "OPEN.json")
        plan = state(supervisor / "plan.json")
        address = plan["schedd_address"]
        submit = plan["submit_container_id"]
        if (open_receipt["generation"] != "@@GENERATION@@"
                or type(open_receipt["not_after"]) is not int or open_receipt["not_after"] <= now
                or not re.fullmatch(r"[a-f0-9]{64}", submit) or not address.startswith("<")):
            return False
        current = run([*DOCKER, "exec", "--user", "0:0", "--env", "CONDOR_CONFIG=/etc/condor/condor_config",
                       submit, "/usr/bin/condor_config_val", "-schedd", "-address", address,
                       "@@NAMESPACE_UPPER@@_ProductionAdmission"])
        return current.rstrip().upper() == "TRUE"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return False


def sample(now):
    try:
        output = run(["/bin/launchctl", "print", f"gui/{os.getuid()}/{CONTROLLER}"])
        controller_ok = bool(re.search(r"^\s*pid = [1-9][0-9]*$", output, re.MULTILINE))
    except (OSError, ValueError, subprocess.SubprocessError):
        controller_ok = False

    try:
        raw = run([*DOCKER, "container", "inspect", "--format",
                   '{{.Name}} {{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}',
                   *SERVICES])
        healthy = {line.split()[0].lstrip("/") for line in raw.splitlines()
                   if line.split()[1:] == ["true", "healthy"]}
    except (OSError, ValueError, subprocess.SubprocessError):
        healthy = set()

    try:
        active = state(ROOT.parent / "supervisor-retry-02" / "active-readback.json")
        fresh = (active["generation"] == "@@GENERATION@@"
                 and 0 <= now - active["observed_at"] <= 120)
        sites = {site: fresh and active["sites"][site]["route_verified"] is True
                 and active["sites"][site]["lease_end"] > now + 240 for site in SITES}
    except (OSError, ValueError, KeyError, TypeError):
        sites = dict.fromkeys(SITES, False)

    return {"controller": controller_ok, "intake": intake_ready(now), "scheduler": set(SCHEDULER) <= healthy,
            "akmatori": set(AKMATORI) <= healthy, "alertmanager": ALERTMANAGER in healthy, **sites}


def preview_ok(now):
    """The preview job's own record: both nodes passed, in one of its last three rounds. A passed round means
    that today's report exists, so a day without a report shows here too. Not one of the checks in sample():
    the installer and the recovery after a reboot want those all true, and must not wait for a preview."""
    try:
        rows = state(PREVIEW)
        return all(rows[node]["ok"] is True and
                   -5 <= now - datetime.fromisoformat(rows[node]["checked_utc"]).timestamp() <= 900
                   for node in ("Mac", "NODEB"))
    except (OSError, ValueError, KeyError, TypeError):
        return False


def bookings_ok(now):
    """The generic jobs program's own record of the shared NODEB booking table: the last look at it brought a table that stands, and the next look
    is not overdue. The reason of a failure is in the record."""
    try:
        row = state(BOOKINGS)
        return (row["ok"] is True and type(row["at"]) is int and type(row["again_at"]) is int
                and row["at"] - 5 <= now <= row["again_at"] + 60)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def bookings_reason(now):
    """Failure reason from jobs/bookings.json, normalized and truncated to 200 characters."""
    try:
        row = state(BOOKINGS)
    except (OSError, ValueError) as error:
        text = f"cannot read bookings.json ({type(error).__name__})"
    else:
        if type(row) is not dict:
            text = "bookings.json is not a JSON object"
        elif row.get("ok") is not True:
            raw = row.get("reason")
            text = " ".join(raw.split()) if type(raw) is str and raw.strip() else "refresh failed without reason"
        elif type(row.get("at")) is not int or type(row.get("again_at")) is not int:
            text = "invalid timestamp in bookings.json"
        elif now < row["at"] - 5:
            text = f"bookings.json timestamp ahead of clock (at={row['at']}, now={now})"
        elif now > row["again_at"] + 60:
            text = f"refresh overdue by {now - row['again_at']}s"
        else:
            return ""
    return text[:200]


def investigation_ok(now):
    """Read-only check of Akmatori's agent_runs: fail if the last two finished runs failed or any running run exceeds 30 minutes.
    Database read failures return True so they are handled by the existing Akmatori container check rather than misreported here."""
    try:
        output = run([
            *DOCKER, "exec", "--env", "PGOPTIONS=-c default_transaction_read_only=on",
            POSTGRES, "psql", "-XAt", "-v", "ON_ERROR_STOP=1",
            "-U", "akmatori", "-d", "akmatori", "-c", INVESTIGATION_SQL,
        ])
        done, running = [], []
        for line in output.splitlines():
            if not line.strip():
                continue
            kind, status, epoch_text = line.split("|")
            epoch = int(epoch_text)
            if kind == "done":
                done.append(status)
            elif kind == "run" and status == "running":
                running.append(epoch)
            else:
                raise ValueError("unexpected investigation row")
        if len(done) == 2 and all(status == "failed" for status in done):
            return False
        if any(epoch > 0 and now - epoch > INVESTIGATION_STUCK_SECONDS for epoch in running):
            return False
        return True
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return True


def timestamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def save(snapshot):
    fd, name = tempfile.mkstemp(dir=ROOT, prefix=".last-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, STATE)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def main():
    now = int(time.time())
    current = sample(now)
    if sys.argv[1:] == ["--read-only"]:
        print(json.dumps({"at": now, "checks": current}, sort_keys=True))
        return
    if sys.argv[1:]:
        raise SystemExit("unsupported argument")
    try:
        previous = state(STATE)
    except (OSError, ValueError):
        previous = {}
    consecutive = 0 < now - previous.get("at", 0) <= 150
    failures = {}
    alerts = []
    for component, ok in {**current, "storage_preview": preview_ok(now), "nodeb_bookings": bookings_ok(now),
                          "akmatori_investigation": investigation_ok(now)}.items():
        old = previous.get("failures", {}).get(component, {})
        active = not ok and (consecutive and bool(old) or old.get("sent", False))
        starts = old.get("since", now) if consecutive or old.get("sent") else now
        active = active and now - starts >= PATIENCE.get(component, 0)
        if not ok:
            failures[component] = {"since": starts, "sent": old.get("sent", False)}
        if active or (ok and old.get("sent")):
            summary = "Resident infrastructure health check: " + component
            if component == "nodeb_bookings" and not ok:
                reason = bookings_reason(now)
                if reason:
                    summary += ": " + reason
            alerts.append((component, ok, {
                "labels": {"alertname": NAMES[component], "job": "agent-infra-resident-health",
                           "severity": "warning" if component in PATIENCE else "critical"},
                "annotations": {"summary": summary},
                "startsAt": timestamp(starts), "endsAt": timestamp(now if ok else now + 180),
            }))
    delivery_error = None
    if alerts:
        try:
            run([*DOCKER, "exec", ALERTMANAGER, "/bin/wget", "-qO-", "-T", "5",
                 "--header", "Content-Type: application/json", "--post-data",
                 json.dumps([entry for _, _, entry in alerts]), "http://127.0.0.1:9093/api/v2/alerts"])
            for component, ok, _ in alerts:
                if not ok:
                    failures[component]["sent"] = True
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            delivery_error = type(error).__name__
            for component, ok, _ in alerts:
                if ok:
                    failures[component] = previous["failures"][component]
    save({"at": now, "checks": current, "failures": failures, "delivery_error": delivery_error})


if __name__ == "__main__":
    main()
