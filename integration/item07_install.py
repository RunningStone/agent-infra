"""Release actions for item 07. Run only through the combined installer, except verify."""
import argparse
import fcntl
import shutil
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import stat
import tempfile
import subprocess
import sys
import time
from urllib.parse import urlencode


ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):  # install-steps 可用 python -IBS 直接调用此文件
    sys.path.insert(0, str(ROOT))
from integration import sites
from integration.render import Refuse, SiteSource


def configure(site):
    global MANIFEST, DOCKER, PREFIX, JOURNAL, METRIC
    MANIFEST = site.path / "resident/manifest.json"
    docker = site.values.get("DOCKER_BIN") or shutil.which("docker") or shutil.which("docker", path=site.tool_path) or "docker"
    DOCKER = [docker, "--context", site.values.get("DOCKER_CONTEXT", "colima")]
    project = site.values.get("COMPOSE_PROJECT", site.values.get("PROJECT", "agent-infra"))
    PREFIX = site.values.get("CONTAINER_PREFIX", project + "-")
    JOURNAL = Path(site.values.get("ITEM07_JOURNAL", site.root / "resident-health-v1/item07/config.json")).expanduser()
    METRIC = site.metric


configure(sites.current)
LAUNCHCTL = "/bin/launchctl"
GUI = f"gui/{os.getuid()}"
JOBS = ("metrics", "notice")
MOUNTS = {
    "proxy07/proxy.conf": ("proxy", "/etc/nginx/conf.d/default.conf"),
    "monitor07/prometheus.yml": ("prometheus", "/etc/prometheus/prometheus.yml"),
    "monitor07/rules.yml": ("prometheus", "/etc/prometheus/rules.yml"),
    "monitor07/overview.json": ("grafana", "/opt/compute/overview.json"),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def run(argv, timeout=5):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=timeout).stdout


RESTARTABLE = ("prometheus", "grafana", "proxy")
PINNED = {}


def identities(healthy=False, only=None):
    names = [PREFIX + name + "-1" for name in RESTARTABLE]
    template = '{{.Name}} {{.Id}} {{.State.Running}} {{.State.Health.Status}} {{index .Config.Labels "com.docker.compose.service"}}'
    reports = run([*DOCKER, "container", "inspect", "--format", template, *names]).decode().splitlines()
    require(len(reports) == len(names), "monitoring identity count")
    result = {}
    for row in reports:
        name, cid, running, health, service = row.split()
        require(service in RESTARTABLE and service not in result and name == "/" + PREFIX + service + "-1"
                and re.fullmatch("[a-f0-9]{64}", cid) and running == "true", "monitoring identity")
        require(not healthy or only not in (None,service) or health == "healthy", "monitoring service unhealthy")
        result[service] = cid
    require(len(set(result.values())) == len(names), "monitoring IDs overlap")
    return result


def save(journal):
    where = JOURNAL.parent
    where.mkdir(mode=0o700, exist_ok=True)
    info = where.lstat()
    require(where.resolve() == where and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, "unsafe monitoring state")
    with tempfile.NamedTemporaryFile(mode='w', dir=where, delete=False) as stream:
        json.dump(journal, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
        os.replace(stream.name, JOURNAL)
    fd = os.open(where, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pin(component):
    require(re.fullmatch(r"[A-Za-z0-9_-]+", component), "invalid support directory")
    before()
    if not matches(expected(True)):
        # Finish the previous return under its own IDs and restart budget.
        previous = journal()
        require(previous["component"] == component, "previous monitoring directory differs")
        PINNED.update(previous["ids"])
        synced(True)
    pinned()
    save({"ids": identities(healthy=True), "component": component, "attempted": []})


def journal():
    st = JOURNAL.lstat()
    require(JOURNAL.resolve() == JOURNAL and stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1, "unsafe monitoring journal")
    doc = json.loads(JOURNAL.read_bytes())
    require(doc["ids"] == identities(), "monitoring container ID changed")
    require(re.fullmatch(r"[A-Za-z0-9_-]+", doc["component"]), "invalid support directory")
    return doc


def inside(service, *args):
    return run([*DOCKER, "exec", PINNED.get(service, PREFIX + service + "-1"), *args])


def expected(old):
    manifest = json.loads(MANIFEST.read_bytes())
    hashes = {}
    source = SiteSource.from_path(sites.current.path)
    for key in MOUNTS:
        place, target = key.split("/")
        if old:
            hashes[key] = manifest["baseline"][key]
        else:
            name = manifest["places"][place]["files"][target]
            file = source.resolve(name)
            hashes[key] = "sha256:" + hashlib.sha256(file.read_bytes()).hexdigest()
    return hashes


def mounted_digest(service, path):
    try:
        body = inside(service, "/bin/cat", path)
    except subprocess.CalledProcessError as error:
        if error.returncode != 1:
            raise
        return None  # A replaced single-file bind can disappear inside the container.
    return "sha256:" + hashlib.sha256(body).hexdigest()


def matches(hashes, only=None):
    return all(mounted_digest(service, path) == hashes[key]
               for key, (service, path) in MOUNTS.items() if only in (None, service))


def stale(old, doc):
    target, other = expected(old), expected(not old)
    places = json.loads(MANIFEST.read_bytes())["places"]
    stale_services = set()
    for key, (service, inside_path) in MOUNTS.items():
        place, name = key.split("/")
        folder = places[place]["to"].replace("@@COMPUTE@@", doc["component"])
        path = Path(folder).expanduser() / name
        require(path.resolve() == path and path.is_file()
                and "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() == target[key],
                "host config mismatch, no restart")
        actual = mounted_digest(service, inside_path)
        require(actual in (None, target[key], other[key]), "unknown configuration, no restart")
        if actual != target[key]:
            stale_services.add(service)
    return stale_services


def remount(old):
    # Only the three original IDs are eligible. Record the attempt before asking Docker.
    fd = os.open(JOURNAL.parent / "config.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        doc = journal()
        PINNED.update(doc["ids"])
        hashes = expected(old)
        todo = stale(old, doc)
        for service in RESTARTABLE:
            if service not in todo or service not in stale(old, doc):
                continue
            require(identities() == doc["ids"], "monitoring instance changed")
            attempt = ("restore/" if old else "install/") + service
            require(attempt not in doc["attempted"], "remount attempt already spent")
            doc["attempted"].append(attempt)
            save(doc)
            run([*DOCKER, "restart", "--timeout", "25", doc["ids"][service]], timeout=40)

            def ready():
                require(identities(healthy=True, only=service) == doc["ids"], "new identity")
                require(matches(hashes, only=service), "monitoring mount not ready")
            retry(ready, 90)
    finally:
        os.close(fd)
    retry(lambda: require(identities(healthy=True) == doc["ids"], "new identity"), 90)


def synced(old):
    hashes = expected(old)
    for attempt in range(2):
        until = time.monotonic() + (7 if attempt == 0 else 15)
        while time.monotonic() < until:
            if matches(hashes):
                time.sleep(0.4)
                if matches(hashes):
                    return
            time.sleep(0.8)
        if attempt == 0:
            remount(old)
    raise ValueError("mounted configuration differs, no reload")


def prom(path):
    return inside("prometheus", "/bin/wget", "-qO-", "-T", "3",
                  "http://127.0.0.1:9090/" + path)


def query(expression):
    data = json.loads(prom("api/v1/query?" + urlencode({"query": expression})))
    require(data["status"] == "success", "Prometheus query failed")
    return data["data"]["result"]


def healthy_config(old):
    rules = json.loads(prom("api/v1/rules?type=alert"))
    require(rules["status"] == "success", "rules not available")
    groups = rules["data"]["groups"]
    loaded = [g for g in groups if g["name"] == "resident"]
    require(any(g["name"] == "compute_health" for g in groups), "base group missing")
    require(len(loaded) == int(not old), "resident group mismatch")
    if loaded:
        keys = {r["name"] for r in loaded[0]["rules"]}
        source = (sites.current.path / "monitoring/rules.yml").read_text()
        resident = source.split("- name: resident\n", 1)[1]
        names = set(re.findall(r"^ +\- alert: (\w+)$", resident, re.MULTILINE))
        require(names and keys == names, "resident rules missing")
    # The self-scrape is 30s apart and can still report success from the previous reload.
    require(re.search(rb"^prometheus_config_last_reload_successful 1(?:\.0+)?$", prom("metrics"), re.M),
            "reload not confirmed")


def retry(check, timeout):
    end = time.monotonic() + timeout
    while True:
        try:
            check()
            return
        except (ValueError, OSError, subprocess.SubprocessError):
            if time.monotonic() >= end:
                raise
            time.sleep(2)


def reload_config(old):
    # Atomic host replacement need not change an already open single-file mount.
    if old and not JOURNAL.exists():
        config(True)
        return
    PINNED.update(journal()["ids"])
    synced(old)
    require(identities(healthy=True) == PINNED, "monitoring identity changed")
    inside("proxy", "/usr/sbin/nginx", "-t")
    inside("prometheus", "/bin/promtool", "check", "config", "/etc/prometheus/prometheus.yml")
    require(inside("prometheus", "/bin/cat", "/proc/1/comm").strip() == b"prometheus",
            "unexpected monitoring process")
    require(matches(expected(old)), "mount changed before reload")
    inside("proxy", "/usr/sbin/nginx", "-s", "reload")
    # Signal only the verified Prometheus process in its own container PID namespace.
    inside("prometheus", "/bin/kill", "-HUP", "1")
    retry(lambda: healthy_config(old), 20)


def job(name):
    require(name in JOBS and os.getuid() != 0, "wrong GUI user or job")
    label = "local." + pwd.getpwuid(os.getuid()).pw_name + f".{sites.current.namespace}.resident-" + name
    return GUI + "/" + label, Path.home() / "Library/LaunchAgents" / (label + ".plist")


def loaded(name):
    target, path = job(name)
    try:
        report = run([LAUNCHCTL, "print", target]).decode()
    except subprocess.CalledProcessError as error:
        if error.returncode != 113:
            raise
        run([LAUNCHCTL, "print", GUI])
        return False
    require(any(line.strip() == "path = " + str(path) for line in report.splitlines()),
            "existing label belongs to a different plist")
    return True


def agents(on):
    for name in JOBS if on else reversed(JOBS):
        target, path = job(name)
        if loaded(name) == on:
            continue
        if on:
            cfg = plistlib.loads(path.read_bytes())
            script = JOURNAL.parents[1] / (
                "resident_" + name + ".py")
            require(cfg["Label"] == target.split("/")[-1]
                    and cfg["ProgramArguments"] == ["/usr/bin/python3", "-IBS", str(script)]
                    and cfg["RunAtLoad"] is True, "unexpected LaunchAgent")
            run([LAUNCHCTL, "bootstrap", GUI, str(path)], timeout=15)
        else:
            try:
                run([LAUNCHCTL, "bootout", target], timeout=20)
            except subprocess.CalledProcessError as error:
                if error.returncode != 36:
                    raise
    if not on:
        retry(unloaded, 20)


def unloaded():
    require(not any(loaded(name) for name in JOBS), "item07 agents still registered")


def supported():
    require(os.getuid() != 0, "login GUI owner required")
    run([LAUNCHCTL, "print", GUI])


def before():
    supported()
    unloaded()
    identities(healthy=True)
    if not matches(expected(True)):
        # Read-only. Only pin() may repair a known previous mount.
        doc = journal()
        PINNED.update(doc["ids"])
        stale(True, doc)


def pinned():
    unloaded()
    identities(healthy=True)
    require(matches(expected(True)), "original monitoring mounts differ")


def config(old):
    identities(healthy=True)
    require(matches(expected(old)), "configuration bytes differ")
    healthy_config(old)


def samples():
    # A green scrape or an old cached gauge alone does not constitute acceptance.
    data = query('{job="resident"}')
    rows = {(r["metric"]["__name__"], r["metric"].get("volume"), r["metric"].get("gpu")):
            float(r["value"][1]) for r in data}
    def value(metric, volume=None, gpu=None):
        require((metric, volume, gpu) in rows, "no measurement for " + metric)
        return rows[(metric, volume, gpu)]
    for name in ("up", METRIC + "ok", METRIC + "gpu_ok", "ci_delivery_healthy",
                 "ci_renewal_healthy", "ci_inspection_healthy"):
        require(value(name) == 1, name + " unhealthy")
    now = time.time()
    for name, age in (("ci_resident_sample_seconds", 55), (METRIC + "sample_seconds", 90),
                      ("ci_delivery_timestamp_seconds", 75)):
        require(-5 <= now - value(name) <= age, "stale " + name)
    require(0 <= value(METRIC + "cpu_percent") <= 100 and value(METRIC + "memory_total_bytes") > 0
            and value("ci_renewal_expiry_seconds") > now and value("ci_renewal_next_seconds") > 0
            and value("ci_renewal_failed") == 0, "site or renewal evidence missing")
    for volume in ("root", "data"):
        require(0 <= value(METRIC + "disk_percent", volume) <= 100, "disk evidence missing")
    gpus = {gpu for metric, _, gpu in rows if metric == METRIC + "gpu_percent" and gpu is not None}
    require(gpus, "GPU telemetry missing")
    for index in gpus:
        require(0 <= value(METRIC + "gpu_percent", gpu=index) <= 100 and
                0 <= value(METRIC + "vram_used_bytes", gpu=index)
                <= value(METRIC + "vram_total_bytes", gpu=index), "bad GPU reading")


def verify():
    config(False)
    require(all(loaded(name) for name in JOBS), "LaunchAgent missing")
    try:
        retry(samples, 30)
    except (ValueError, KeyError, OSError, TypeError, subprocess.SubprocessError) as issue:
        # Configuration, live processes and the loaded rule group remain mandatory.
        config(False)
        reason = str(issue) if isinstance(issue, ValueError) else type(issue).__name__
        print("item07 WARNING 缺测", reason[:160])


ACTIONS = {"before": before, "pinned": pinned, "supported": supported, "reload": lambda: reload_config(False),
           "restore": lambda: reload_config(True), "config": lambda: config(False),
           "restored": lambda: config(True), "start": lambda: agents(True), "verify": verify,
           "unload": lambda: agents(False), "unloaded": unloaded}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sites.arguments(parser)
    parser.add_argument("action", choices=["pin", *ACTIONS])
    parser.add_argument("value", nargs="?")
    args = parser.parse_args()
    try:
        configure(sites.select(args.site_dir))
    except Refuse as exc:
        parser.error(str(exc))
    if args.action == "pin" and args.value:
        pin(args.value)
    elif args.action in ACTIONS and not args.value:
        ACTIONS[args.action]()
    else:
        sys.exit("expected one item07 action")
    print("item07", args.action, "OK")
