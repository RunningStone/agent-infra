"""Read only the existing controller evidence. Publish bounded numeric measurements."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import tempfile
import sys
import time
from xml.parsers.expat import ExpatError

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from nodeb_login import LoginWait, asked, dial
try:
    import remote_ops as nodeb_ops
    from remote_probe import DAILY_LOOKAHEAD
except ModuleNotFoundError:
    import nodeb_ops
    from nodeb_probe import DAILY_LOOKAHEAD
PROBE_FILE = "remote_probe.py" if (HERE / "remote_probe.py").exists() else "nodeb_probe.py"
BASE = HERE.parent
SUPPORT = Path.home() / "Library/Application Support" / "@@COMPUTE@@"
AGENT = "local.@@ACCOUNT@@.@@NAMESPACE@@.production-identity-window.plist"
ROOT = Path("@@PLACE_RENEWAL_BASE@@")
DOCKER = ["@@DOCKER_BIN@@", "--context", "colima", "exec"]
CONTAINERS = "@@COMPOSE_PROJECT@@-"
DESTINATION = "@@NODEB_SSH@@"
EVAL_CODE = "@@PLACE_NODEB@@/eval-long/code"
ORIGINAL_REGISTRATIONS = "@@NODEB_HOME@@/@@REMOTE_COMMITMENTS_REL@@"
GEN = "@@GENERATION@@"
BATCH = r"b(?:[0-9]{6}|[0-9]{10})"
MSG = r"msg_[0-9a-f]{12}"
LOGIN = HERE / "item07/login.json"
BOOKINGS = BASE / "jobs/bookings.json"
LF_MANAGEMENT = Path("@@PLACE_DEV_SLOT_HOME@@").parent / "lf-dev/management/state.json"
APPROVAL = 12 * 3600     # Tailscale lets logins pass this long after the owner approves one.
DAILY_LIMIT = 300
DAILY_RETRY = 600
DAILY_TRIES = 3
RECORD = (0o400, 0o600)  # A cold start leaves activation.json at 0400, a hot renewal at 0600.
ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
          subprocess.SubprocessError, RecursionError)


def require(value):
    if not value:
        raise ValueError("missing or inconsistent evidence")


def unique(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs))
    return row


def integer(value):
    require(type(value) is int and 0 < value < 253402300800)
    return value


def raw(path, mode=None, limit=1048576):
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
                and not st.st_mode & 0o022 and st.st_size <= limit)
        if mode is not None:
            require(stat.S_IMODE(st.st_mode) in (mode if type(mode) is tuple else (mode,)))
        data = source.read(limit + 1)
        end = os.fstat(fd)
        require(len(data) == st.st_size == end.st_size and st.st_mtime_ns == end.st_mtime_ns
                and st.st_ctime_ns == end.st_ctime_ns and os.path.samestat(end, path.lstat()))
        return data


def read(path, mode=None):
    row = json.loads(raw(path, mode), object_pairs_hook=unique)
    require(type(row) is dict)
    return row


def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def directory(p, private=False):
    st = p.lstat()
    require(p.resolve(strict=True) == p and stat.S_ISDIR(st.st_mode)
            and st.st_uid == os.getuid() and not st.st_mode & 0o022)
    if private:
        require(stat.S_IMODE(st.st_mode) == 0o700)
    return p


def atomic(path, data, mode=0o600):
    directory(path.parent, True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            if exists(Path(f.name)):
                os.unlink(f.name)


def batch_name(due):
    n = 400000 + due - int("@@BATCH_EPOCH@@")
    require(n > 0)
    return f"b{n:06d}" if n <= 999999 else f"b{due:010d}"


def lease(row, now):
    end = integer(row["common_not_after"])
    require(row["generation"] == GEN and integer(row["activated_at"]) <= now + 3
            and row["activated_at"] < end and integer(row["renew_at"]) == end - 1200)
    return row


def activation(root, order, now):
    """A cold anchor is pinned by the installation. Later hot cuts require both receipts."""
    anchor = order["anchor_batch"]
    require(order["generation"] == GEN and re.fullmatch(BATCH, anchor)
            and re.fullmatch(MSG, order["go"]))
    data = raw(root / anchor / "activation.json", RECORD)
    require(hashlib.sha256(data).hexdigest() == order["anchor_activation_sha256"])
    best = json.loads(data, object_pairs_hook=unique)
    require(best["batch"] == anchor)
    lease(best, now)
    for path in root.iterdir():
        if not re.fullmatch(BATCH, path.name) or path.name == anchor:
            continue
        try:
            if not exists(path / "activation.json") or not exists(path / "a2-hot-cut-complete.json"):
                continue
            if exists(path / "a2-hot-rollback-verified.json"):
                continue
            item = read(path / "activation.json", RECORD)
            if item.get("go") != order["go"] or integer(item["activated_at"]) < best["activated_at"]:
                continue
            complete = read(path / "a2-hot-cut-complete.json", 0o600)
            require(item["batch"] == complete["batch"] == path.name and complete["go"] == order["go"]
                    and item["activated_at"] != best["activated_at"])
            best = lease(item, now)
        except ERRORS:
            # One damaged record hides only itself. If it is the batch in use, renewal() finds
            # that the status names another one and reports unhealthy with the earlier expiry.
            continue
    return best


def deadlines(active):
    end = active["common_not_after"]
    short = end - active["activated_at"] < 7200
    return {"renewal_expiry_seconds": end, "renewal_latest_start_seconds": end - 1200,
            "renewal_warning_seconds": end - (1200 if short else 10800),
            "renewal_critical_seconds": end - (300 if short else 3600)}


def renewal_control(plist=None):
    """Read the active renewal continuity directory from the launchd agent plist."""
    if plist is None:
        plist = Path.home() / "Library/LaunchAgents" / AGENT
    try:
        row = plistlib.loads(raw(plist))
    except ExpatError as exc:
        raise ValueError("invalid plist") from exc
    require(type(row) is dict)
    args = row.get("ProgramArguments")
    require(type(args) is list and all(type(item) is str for item in args))
    matches = [Path(item) for item in args if item.endswith("/release/continuity/window-rotation.py")]
    require(len(matches) == 1)
    program = matches[0]
    require(program.is_absolute() and len(program.parts) >= 5
            and program.parts[-3:] == ("release", "continuity", "window-rotation.py")
            and re.fullmatch(r"a2-controller-r[0-9]+", program.parts[-4]))
    return directory(program.parent)


def renewal(now, control=None, root=None, base=None):
    if root is None:
        root = ROOT
    if base is None:
        base = BASE
    directory(root)
    if control is None:
        control = renewal_control()
    order = read(control / "authority.json")
    require(re.fullmatch(MSG, order["go"]))
    scope = directory(control / ("window-" + order["go"]))
    a = activation(root, order, now)
    m = deadlines(a)
    m["renewal_failed"] = int(exists(scope / "FAILED.json") or exists(root / "REVOKED.json"))
    m["renewal_healthy"] = 0
    try:
        status = read(scope / "status.json", 0o600)
        loaded = read(base / "transport/hot-epochs.loaded.json", 0o400)
        require(status["batch"] == a["batch"] == loaded["active"]
                and status["common_not_after"] == a["common_not_after"]
                and -3 <= now - integer(status["at"]) <= 60
                and -3 <= now - integer(loaded["at"]) <= 70
                and read(control / "authority.json")["go"] == order["go"])
        login = status["login_ok"]
        require(type(login) is bool or login is None)
        wait = login is False
        if status["failed"] is True:
            m["renewal_failed"] = 1
            require(status["next_attempt"] is None)
        else:
            require(status["failed"] is False or
                    (type(status["failed"]) is int and status["failed"] >= 0))
            attempt = integer(status["next_attempt"])
            m["renewal_next_seconds"] = attempt
            m["renewal_retries"] = int(status["failed"])
            staged = status["staged"]
            require(staged is None or re.fullmatch(BATCH, staged))
            batch = staged or batch_name(attempt)
            pending = root / batch
            if staged or exists(pending / "stage-attempt.json") or exists(pending / "stage-ready.json"):
                wait = False
            elif login is not True:
                for group in ("early", "stage"):
                    for suffix, mode in (("-alert.json", 0o400), (".json", 0o600)):
                        evidence = scope / f"ssh-{group}-{batch}{suffix}"
                        if exists(evidence):
                            require(read(evidence, mode)["batch"] == batch)
                            wait = True
            m["renewal_deferred"] = int(any(exists(pending / f) for f in
                ("long-deferred.json", "long-deferred-alert.json", "cut-deferred.json")))
        m.update(renewal_healthy=1, renewal_login_wait=int(wait))
    except ERRORS:
        # Never discard a known expiry because a heartbeat is missing.
        pass
    return m


def inspection(now, here=HERE):
    result = {"inspection_healthy": 0, "delivery_healthy": 0}
    for filename, key in (("last.json", "inspection"), ("notice.json", "delivery")):
        try:
            state = read(here / "item07" / filename if key == "delivery" else here / filename, 0o600)
            at = integer(state["at"])
            result[key + "_timestamp_seconds"] = at
            if key == "inspection":
                require(-3 <= now - at <= 180 and type(state["checks"]["intake"]) is bool)
                result["admission_closed"] = int(not state["checks"]["intake"])
            else:
                require(-3 <= now - at <= 75 and state["complete"] is True)
                result["budget_resolution_failed"] = int(state["budget_check_failed"] is True)
            result[key + "_healthy"] = 1
        except ERRORS:
            pass
    return result


def call(args, timeout, data=b"", limit=65536, *, capture_stderr=False):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE if capture_stderr else subprocess.DEVNULL,
                            timeout=timeout, check=True)
    require(len(result.stdout) <= limit)
    return (result.stdout, result.stderr) if capture_stderr else result.stdout


def known_login(path):
    """What login.json says. A damaged file counts as nothing known: the next login writes it anew."""
    try:
        row = read(path, 0o600)
        require(set(row) <= {"ok_at", "wait_at", "approved_at"})
        return {key: integer(value) for key, value in row.items()}
    except ERRORS:
        return {}


def sign_in(ssh, path=LOGIN):
    """Log in alone before the probe, and keep when that passed or waited for the owner. Tailscale tells nobody on either machine when an
    approval ends. The last login that waited, right before one that passed, is the latest proven moment without the new approval,
    so the estimate counts from there and errs early. Any other failure says nothing about the approval."""
    row = known_login(path)
    try:
        dial(ssh)
    except LoginWait:
        row.pop("ok_at", None)
        atomic(path, json.dumps({**row, "wait_at": int(time.time())}).encode())
        raise
    now = int(time.time())
    if "wait_at" in row:
        row["approved_at"] = row.pop("wait_at")
    if now > row.get("approved_at", now) + APPROVAL + 120:
        del row["approved_at"]                      # logins still pass: it was approved again unseen, so the estimate is worth nothing
    atomic(path, json.dumps({**row, "ok_at": now}).encode())


def login(now, path=LOGIN):
    row, result = known_login(path), {}
    for key, value in (("ok_at", 1), ("wait_at", 0)):       # a wait counts more than an earlier pass
        if key in row and -20 <= now - row[key] <= 90:
            result["nodeb_login_ok"] = value
    if "approved_at" in row:
        result["nodeb_login_expiry_seconds"] = row["approved_at"] + APPROVAL
    return result


def probe_args():
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,252}", DESTINATION)
            and DESTINATION.count("@") <= 1)
    return ["/usr/bin/ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
            "-oUpdateHostKeys=no", "-oClearAllForwardings=yes", "-oForwardAgent=no",
            "-oConnectTimeout=4", "-oConnectionAttempts=1", "-oControlMaster=no", "-oControlPath=none",
            "--", DESTINATION, "/usr/bin/python3", "-IBS", "-"]


def probe_frames(args, request, timeout):
    payload = ("NODEB_WATCH_REQUEST = " + repr(request) + "\n").encode() + raw(HERE / PROBE_FILE)
    limit = 196608
    capture_login = request.get("daily_seconds", 0) > 0
    said = b""
    try:
        if capture_login:
            data, said = call(args, timeout, payload, limit, capture_stderr=True)
        else:
            data = call(args, timeout, payload, limit)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        data = exc.output or b""
        if capture_login:
            said = exc.stderr or b""
    require(len(data) <= limit)
    frames = []
    for line in data.split(b"\n")[:-1][:8]:   # fast frame, followed by daily results or a busy marker
        try:
            frame = json.loads(line, object_pairs_hook=unique)
            if type(frame) is dict:
                frames.append(frame)
        except ERRORS:
            pass
    if capture_login and not any("at" in frame or "daily" in frame for frame in frames) and asked(said):
        raise LoginWait()
    require(b"\n" in data)
    yield from frames


def collect_remote(request=None):
    args = probe_args()
    sign_in(args[:-3])
    if request is None:
        return json.loads(call(args, 14, raw(HERE / PROBE_FILE)), object_pairs_hook=unique)
    frames = probe_frames(args, request, 25 if request["detail"] else 14)
    row = next(frames, {})
    for frame in frames:
        if set(frame) == {"detail"}:
            row.update(frame)
    return row


def collect_daily(config, previous, deadline):
    args, started = probe_args(), int(time.time())
    dial(args[:-3])                          # the minute sampler alone owns login.json
    left = deadline - time.monotonic()
    require(left > 3)
    ask = dict(home=config["home"], daily_seconds=left-3,
               eval_code=EVAL_CODE, original_registrations=ORIGINAL_REGISTRATIONS,
               directories={key: path for key, path in config["directories"].items() if key not in previous["sizes"]},
               stats=not previous["docker_stats_read"], storage=len(previous["storage"]) < 2)
    fast, daily, busy = {}, {"sizes": {}}, False
    for frame in probe_frames(args, ask, left):
        if set(frame) == {"daily"} and type(frame["daily"]) is dict:
            for key, value in frame["daily"].items():
                if key == "sizes" and type(value) is dict:
                    daily["sizes"].update(value)
                elif key in ("stats", "storage"):
                    daily[key] = value
                elif key == "busy" and value is True:
                    busy = True
        elif "at" in frame:
            try:
                stamp = integer(frame["at"])
                require(started - 5 <= stamp <= int(time.time()) + 5)
                fast = resource_metrics(frame, stamp)
            except ERRORS:
                pass
    return fast, {**nodeb_ops.daily_values(daily, config), "busy": busy}


def sizes(values, count):
    require(type(values) is list and len(values) == count
            and all(type(v) is int and 0 <= v < 2 ** 63 for v in values))
    return values


def resource_metrics(report, now):
    stamp = integer(report["at"])
    require(-5 <= now - stamp <= 75)
    cpu = report["cpu"]
    require(type(cpu) in (float, int) and 0 <= cpu <= 100)
    total, avail, swap, free = sizes(report["memory"], 4)
    require(0 < total and avail <= total and free <= swap)
    result = {"nodeb_sample_seconds": stamp, "nodeb_cpu_percent": cpu,
              "nodeb_memory_total_bytes": total, "nodeb_memory_available_bytes": avail,
              "nodeb_swap_total_bytes": swap, "nodeb_swap_free_bytes": free}
    for key, count in (("uptime", 1), ("load", 3), ("paging", 2)):
        if key not in report:
            continue                                # old cache or a partly observed fast probe
        value = [report[key]] if key == "uptime" else report[key]
        if (type(value) is not list or len(value) != count or
                not all(type(x) in (int, float) and 0 <= x < 2**63 for x in value) or
                (key == "paging" and any(type(x) is not int for x in value))):
            continue
        if key == "uptime":
            result["nodeb_uptime_seconds"] = value[0]
        elif key == "load":
            result.update({nodeb_ops.labels("load", "minutes", n): x for n, x in zip(("1","5","15"), value)})
        else:
            result.update({nodeb_ops.labels("swap_pages_total", "direction", n): x
                           for n, x in zip(("in","out"), value)})
    require(set(report["disks"]) == {"root", "data"})
    for volume in ("root", "data"):
        row = report["disks"][volume]
        label = '{volume="' + volume + '"}'
        require(type(row) is dict and (set(row) == {"mounted", "total", "used", "available"}
                                       or set(row) == {"mounted"}) and row["mounted"] in (0, 1, None))
        mounted = type(row["mounted"]) is int and row["mounted"] == 1
        result["nodeb_disk_mounted" + label] = int(mounted)
        if mounted:
            capacity, used, remaining = sizes([row["total"], row["used"], row["available"]], 3)
            require(0 < used + remaining <= capacity)
            result["nodeb_disk_total_bytes" + label] = capacity
            result["nodeb_disk_available_bytes" + label] = remaining
            result["nodeb_disk_used_bytes" + label] = used
            result["nodeb_disk_percent" + label] = round(100 * used / (used + remaining), 5)
    cards = report["gpu"]
    require(type(cards) is dict and len(cards) <= 64)
    result["nodeb_gpu_ok"] = int(bool(cards))
    for index, fields in cards.items():
        require(re.fullmatch(r"0|[1-9][0-9]?", index) and int(index) < 64)
        load, used, capacity = sizes(fields, 3)
        require(load <= 100 and 0 < capacity and used <= capacity)
        label = '{gpu="' + index + '"}'
        result["nodeb_gpu_percent" + label] = load
        result["nodeb_vram_used_bytes" + label] = used
        result["nodeb_vram_total_bytes" + label] = capacity
    if "devslot_bypass" in report:
        bypass = report["devslot_bypass"]
        if type(bypass) is int and 0 <= bypass < 2**63:
            result["nodeb_devslot_test_bypass_seconds"] = bypass
    return result


def optional(path, mode=0o600):
    try:
        return read(path, mode)
    except ERRORS:
        return {}


def watch_config():
    try:
        return nodeb_ops.watch(read(HERE / "nodeb_watch.json", (0o600, 0o644)))
    except ERRORS:
        return None


def daily_folder(state):
    path = state / "nodeb-daily"
    path.mkdir(mode=0o700, exist_ok=True)
    return directory(path, True)


def resources(cache, now, collect=None):
    old = optional(cache)
    try:
        if 0 <= now - integer(old["at"]) < 50:
            return resource_metrics(old, now)
    except ERRORS:
        pass
    config = watch_config()
    details = cache.with_name("nodeb-detail.json")
    prior = optional(details) if config else {}
    slow = config and (not nodeb_ops.same_inventory(prior, config) or
                       not nodeb_ops.unsigned(prior.get("attempt")) or
                       not 0 <= now - prior["attempt"] < nodeb_ops.DETAIL_INTERVAL)
    request = (dict(home=config["home"], containers=config["containers"], directories=config["directories"],
                    detail=bool(slow)) if config else None)
    row = collect() if collect else collect_remote(request)
    observed = int(time.time())
    result = resource_metrics(row, observed)
    raw_detail = row.pop("detail", None)
    # Cache only the validated numeric output, never arbitrary remote fields.
    require(set(row) <= {"at", "cpu", "gpu", "memory", "disks", "uptime", "load", "paging", "devslot_bypass"})
    for key, needed in (("uptime", "nodeb_uptime_seconds"), ("load", 'nodeb_load{minutes="1"}'),
                        ("paging", 'nodeb_swap_pages_total{direction="in"}'),
                        ("devslot_bypass", "nodeb_devslot_test_bypass_seconds")):
        if needed not in result:
            row.pop(key, None)
    atomic(cache, json.dumps(row, allow_nan=False).encode())
    if slow:
        try:
            prior = nodeb_ops.remember_detail(raw_detail, prior, config, observed)
            atomic(details, json.dumps(prior).encode())
        except ERRORS:
            pass                                    # the minute sample survives a failed detail cache write
    return result


# Only the fixed target, never the scheduler collector's pool.prom or its input files.
PUBLISH = """
import os, sys, tempfile
from pathlib import Path
p = Path('/metrics/resident.prom')
data = sys.stdin.buffer.read(32769)
if not data.endswith(b'\\n') or len(data) > 32768:
    raise ValueError()
with tempfile.NamedTemporaryFile(dir=p.parent, delete=False) as f:
    try:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.fchmod(f.fileno(), 0o644)
        os.replace(f.name, p)
    finally:
        if Path(f.name).exists():
            os.unlink(f.name)
if p.read_bytes() != data:
    raise OSError()
"""


def bookings_closing(now, path=None):
    """Closing original-entrance registrations from Mac jobs/bookings.json -> {metric: first_seen_epoch}."""
    row = optional(path or BOOKINGS, (0o400, 0o600))
    try:
        require(-20 <= now - integer(row.get("at")) <= 900)
        closing = row.get("closing")
        require(type(closing) is dict)
    except ERRORS:
        return {}
    result = {}
    for name, since in closing.items():
        if type(name) is not str or not name:
            continue
        try:
            started = integer(since)
            require(started <= now + 5)
        except ERRORS:
            continue
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:128] or "unknown"
        key = f'nodeb_bookings_closing_since_seconds{{registration="{safe}"}}'
        result[key] = min(result[key], started) if key in result else started
    return result


def snapshot(now, cache):
    m = {"renewal_healthy": 0, "nodeb_ok": 0}
    m.update(inspection(now))
    try:
        m.update(renewal(now))
    except ERRORS:
        pass
    try:
        m.update(resources(cache, now))
        m["nodeb_ok"] = 1
    except ERRORS:
        pass
    if cache is not None:
        config = watch_config()
        if config:
            detail = optional(cache.with_name("nodeb-detail.json"))
            m.update(nodeb_ops.detail_metrics(detail, config, int(time.time())))
    m.update(login(now))
    m.update(bookings_closing(now))
    blocked = optional(LF_MANAGEMENT).get("admin_blocked")
    for reason in ("route_changed", "budget_exhausted", "budget_invalid"):
        m[f'lf_management_blocked{{reason="{reason}"}}'] = int(reason == blocked)
    m["resident_sample_seconds"] = int(time.time())   # exporter heartbeat, distinct from the remote measurement time
    return "".join(f"ci_{key} {value}\n" for key, value in sorted(m.items())).encode("ascii")


def private():
    path = HERE / "item07"
    path.mkdir(mode=0o700, exist_ok=True)
    return directory(path, True)


def done_today(folder, day):
    return (optional(folder / "published.json").get("date") == day.isoformat()
            and (folder / "nodeb-ops.html").is_file())


def start_daily(state, now, *, nodeb_ok):
    day = nodeb_ops.day_due(now)
    if day is None or watch_config() is None:
        return
    cutoff = nodeb_ops.day_cutoff(now)
    if not cutoff and (not nodeb_ok or "wait_at" in known_login(state / "login.json")):
        return
    folder = daily_folder(state)
    pending = optional(folder / "attempt.json")
    if done_today(folder, day):
        return
    if not exists(nodeb_ops.archive_path(folder, day)):
        started = pending.get("date") == day.isoformat()
        if (cutoff and not (nodeb_ok or started)) or (not cutoff and started and now < pending["again"]):
            return
    subprocess.Popen([sys.executable, "-IBS", str(HERE / "resident_metrics.py"), "--nodeb-daily"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     close_fds=True, start_new_session=True)


def store_json(path, data):
    atomic(path, json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8"))


def daily_complete(fast, readings, config):
    return (bool(fast) and readings["docker_stats_read"] and len(readings["storage"]) == 2
            and set(config["directories"]) <= readings["sizes"].keys())


def quiet_blocked(folder, now):
    path = folder / "quiet.json"
    try:
        return exists(path) and nodeb_ops.quiet_overlaps(read(path, 0o600), now, DAILY_LOOKAHEAD)
    except ERRORS:
        return True


def daily_attempt(folder, state, config, day, now):
    """Called under the daily file lock. A saved archive can be published again without scanning."""
    dated, pending = nodeb_ops.archive_path(folder, day), folder / "attempt.json"
    if exists(dated):
        record = read(dated, 0o600)
        require(record["schema"] == nodeb_ops.DAILY_SCHEMA and record["date"] == day.isoformat())
        return record

    progress = read(pending, 0o600) if exists(pending) else {}
    if progress.get("date") != day.isoformat():
        progress = dict(date=day.isoformat(), tries=0, again=0, fast={}, daily=nodeb_ops.daily_values(None, config))
    require(type(progress["tries"]) is int and 0 <= progress["tries"] <= DAILY_TRIES)
    require(nodeb_ops.unsigned(progress["again"]))
    cutoff = nodeb_ops.day_cutoff(now)
    if not cutoff and now < progress["again"]:
        return None
    readings, fast = progress["daily"], progress["fast"]
    if not cutoff and progress["tries"] < DAILY_TRIES and not daily_complete(fast, readings, config):
        if quiet_blocked(folder, now):
            progress["again"] = now + DAILY_RETRY
            store_json(pending, progress)
            return None
        progress["tries"] += 1
        progress["again"] = now + DAILY_LIMIT + DAILY_RETRY  # reserve the attempt even across a crash
        store_json(pending, progress)
        deferred = False
        try:
            new_fast, fresh = collect_daily(config, readings, time.monotonic() + DAILY_LIMIT)
            deferred = fresh.get("busy", False)
            if new_fast:
                fast = progress["fast"] = new_fast
            if fresh["docker_stats_read"]:
                readings["containers"] = fresh["containers"]
                readings["docker_stats_read"] = True
            elif not readings["docker_stats_read"]:
                readings["containers"].update(fresh["containers"])
            for key in ("storage", "sizes"):
                readings[key].update(fresh[key])
        except LoginWait:
            deferred = True
        except ERRORS:
            pass
        if deferred:
            progress["tries"] -= 1
        progress["again"] = int(time.time()) + DAILY_RETRY
        store_json(pending, progress)
        if deferred:
            return None
    if not cutoff and not daily_complete(fast, readings, config) and progress["tries"] < DAILY_TRIES:
        return None
    finished = int(time.time())
    if cutoff:
        fast = {}                             # show current cached readings, not this morning's fast frame
    if not fast:
        try:
            fast = resource_metrics(optional(state / "resource.json"), finished)
        except ERRORS:
            pass
    slow = nodeb_ops.detail_metrics(optional(state / "nodeb-detail.json"), config, finished)
    record = nodeb_ops.take_day(day, fast.get("nodeb_sample_seconds", finished), fast, slow, readings)
    if cutoff:
        record["no_window"] = True
    store_json(dated, record)
    return record


def run_daily(state):
    folder = daily_folder(state)
    fd = os.open(folder / "scan.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "wb") as lock:
        require(stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_uid == os.getuid())
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        now = int(time.time())
        day, config = nodeb_ops.day_due(now), watch_config()
        if day is None or config is None or done_today(folder, day):
            return
        record = daily_attempt(folder, state, config, day, now)
        if record is None:
            return
        atomic(folder / "nodeb-ops.html", nodeb_ops.render(record, config), mode=0o644)
        for path in nodeb_ops.expired(folder, day):
            old_page = optional(path)
            if (old_page.get("schema") == nodeb_ops.DAILY_SCHEMA and
                    path.name == "nodeb-ops-" + str(old_page.get("date")) + ".json"):
                path.unlink()
        store_json(folder / "published.json", {"date": day.isoformat()})


def main():
    os.umask(0o077)
    now, folder = int(time.time()), private()
    if sys.argv[1:] == ["--nodeb-daily"]:
        run_daily(folder)
        return
    require(not sys.argv[1:])
    nodeb_ok = False
    try:
        data = snapshot(now, folder / "resource.json")
        nodeb_ok = b"ci_nodeb_ok 1" in data.splitlines()
        call([*DOCKER, "-i", CONTAINERS + "submit-production-1", "/usr/bin/python3",
              "-IBS", "-c", PUBLISH], 6, data)
    finally:
        try:
            start_daily(folder, int(time.time()), nodeb_ok=nodeb_ok)
        except ERRORS:
            pass


if __name__ == "__main__":
    main()
