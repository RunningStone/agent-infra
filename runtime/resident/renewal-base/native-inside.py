"""Trusted Linux helper. Stdout is public JSON except during the private send operation."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time

GEN = "@@GENERATION@@"
CHANGE = "@@MSG_CHANGE@@"
DOMAIN = "compute.internal"
SUBJECTS = {"mac": "stock-ep-mac@compute.internal", "nodeb": "@@REMOTE_EP_IDENTITY@@@compute.internal"}
KIDS = {"mac": "EP_MAC_PROD_V1", "nodeb": "EP_NODEB_PROD_V1"}
SCOPES = ("READ", "ADVERTISE_STARTD")
KEYS, BATCH, TARGET, STATE = map(Path, ("/keys", "/batch", "/target", "/scratch"))
PREVIOUS = Path("/previous")
PORT = 19642
ACTIVE = set()
EVIDENCE = []


def require(ok):
    if not ok:
        raise ValueError("native gate")


def metadata(path, uid, mode, directory=False):
    info = path.lstat()
    require((stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode))
    require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (uid, uid, mode))
    require(directory or (info.st_nlink == 1 and 0 < info.st_size <= 8192))
    return {"uid": uid, "gid": uid, "mode": format(mode, "04o")}


def exclusive(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def atomic_json(path, obj):
    exclusive(path, (json.dumps(obj, sort_keys=True) + "\n").encode())


def stop_child(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        # Preserve the PID namespace until the pending process exits.
        child.communicate()
    ACTIVE.discard(child)


def on_term(_sig, _frame):
    raise InterruptedError("native helper TERM")


def native(binary, config, *args, output=None):
    started = int(time.time())
    child = subprocess.Popen([binary, *args], stdin=subprocess.DEVNULL,
                             stdout=output if output is not None else subprocess.PIPE,
                             stderr=subprocess.DEVNULL,
                             env={"PATH": "/usr/bin:/usr/sbin:/bin", "LC_ALL": "C",
                                  "CONDOR_CONFIG": str(config)})
    ACTIVE.add(child)
    try:
        data, _ = child.communicate(timeout=10)
    finally:
        stop_child(child)
    fact = {"operation": Path(binary).name, "exit": child.returncode, "pid": child.pid,
            "started": started, "finished": int(time.time())}
    if data is not None:
        fact["public_sha256"] = hashlib.sha256(data).hexdigest()
    EVIDENCE.append(fact)
    return child.returncode, data


def config(name, key_dir, tokens, server=False, state_dir=STATE):
    path = state_dir / name
    server_policy = ""
    if server:
        allow = ",".join(f"{subject}/127.0.0.1" for subject in SUBJECTS.values())
        server_policy = f"""
COLLECTOR_NAME = @@COLLECTOR_REVIEW_NAME@@
ALLOW_READ = {allow}
ALLOW_ADVERTISE_STARTD = {allow}
ALLOW_WRITE = {allow}
ALLOW_DAEMON = {allow}
ALLOW_ADMINISTRATOR = {allow}
"""
    path.write_text(f"""RELEASE_DIR = /usr
LOCAL_DIR = {state_dir}
LOG = {state_dir}/log
LOCK = {state_dir}/lock
SPOOL = {state_dir}/spool
RUN = {state_dir}/run
LOCAL_CONFIG_FILE =
LOCAL_CONFIG_DIR =
REQUIRE_LOCAL_CONFIG_FILE = FALSE
ENABLE_RUNTIME_CONFIG = FALSE
ENABLE_PERSISTENT_CONFIG = FALSE
ENABLE_IPV6 = FALSE
ENABLE_IPV4 = TRUE
BIND_ALL_INTERFACES = FALSE
NETWORK_INTERFACE = 127.0.0.1
USE_SHARED_PORT = FALSE
COLLECTOR_USES_SHARED_PORT = FALSE
COLLECTOR_HOST = 127.0.0.1:{PORT}
COLLECTOR_PORT = {PORT}
CONDOR_HOST = 127.0.0.1
UID_DOMAIN = {DOMAIN}
TRUST_DOMAIN = {DOMAIN}
SEC_PASSWORD_DIRECTORY = {key_dir}
SEC_TOKEN_POOL_SIGNING_KEY_FILE = {state_dir}/empty/absent
SEC_PASSWORD_FILE = {state_dir}/empty/absent
SEC_TOKEN_DIRECTORY = {tokens}
SEC_TOKEN_SYSTEM_DIRECTORY = {state_dir}/empty
SEC_DEFAULT_AUTHENTICATION = REQUIRED
SEC_CLIENT_AUTHENTICATION = REQUIRED
SEC_DEFAULT_AUTHENTICATION_METHODS = IDTOKENS
SEC_CLIENT_AUTHENTICATION_METHODS = IDTOKENS
SEC_DEFAULT_ENCRYPTION = REQUIRED
SEC_DEFAULT_INTEGRITY = REQUIRED
SEC_ENABLE_TOKEN_FETCH = FALSE
SEC_ENABLE_TOKEN_REQUEST = FALSE
SEC_ENABLE_MATCH_PASSWORD_AUTHENTICATION = FALSE
SEC_TCP_SESSION_TIMEOUT = 3
SEC_TCP_SESSION_DEADLINE = 5
MAX_DEFAULT_LOG = 262144
MAX_DEFAULT_LOG_ROTATIONS = 1
{server_policy}
""")
    return path


def key_facts():
    return {"directory": metadata(KEYS, 0, 0o700, True),
            "keys": {kid: metadata(KEYS / kid, 0, 0o600) for kid in KIDS.values()}}


def init_keys():
    require(not list(KEYS.iterdir()))
    KEYS.chmod(0o700)
    for kid in KIDS.values():
        exclusive(KEYS / kid, secrets.token_hex(32).encode("ascii"))
    return key_facts()


def decode_claim(data, site, start, expires):
    require(0 < len(data) <= 8192)
    fields = data.strip().split(b".")
    require(len(fields) == 3 and all(fields))
    def field(part):
        return json.loads(base64.b64decode(part + b"=" * (-len(part) % 4),
                                           altchars=b"-_", validate=True))
    header, payload = map(field, fields[:2])
    require(header.get("kid") == KIDS[site] and header.get("alg") == "HS256")
    require(payload.get("iss") == DOMAIN and payload.get("sub") == SUBJECTS[site])
    issued, end = payload.get("iat"), payload.get("exp")
    now = int(time.time())
    require(type(issued) is int and type(end) is int and start <= issued <= now
            and now + 120 <= end <= expires and 0 < end - issued <= 86400)
    require(payload.get("scope", "").split() and sorted(payload["scope"].split()) ==
            sorted("condor:/" + scope for scope in SCOPES))
    return {"site": site, "subject": SUBJECTS[site], "kid": KIDS[site],
            "issuer": DOMAIN, "issued_at": issued, "expires_at": end,
            "scopes": list(SCOPES)}


def token_path(site):
    return BATCH / site / "session"


def issue():
    key_facts()
    require(not list(BATCH.iterdir()))
    BATCH.chmod(0o700)
    atomic_json(BATCH / "binding.json", binding)
    conf = config("issuer.conf", KEYS, STATE / "empty")
    code, version = native("/usr/bin/condor_version", conf)
    require(code == 0 and b"CondorVersion: 26.0.3 " in version)
    facts = {}
    for site, kid in KIDS.items():
        path = token_path(site)
        path.parent.mkdir(mode=0o700)
        fd = os.open(path, os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as output:
            lifetime = expires - int(time.time()) - 3
            require(240 <= lifetime <= 86400)
            flags = [flag for scope in SCOPES for flag in ("-authz", scope)]
            code, _ = native("/usr/bin/condor_token_create", conf,
                             "-identity", SUBJECTS[site], "-key", kid, "-lifetime", str(lifetime),
                             *flags, output=output)
            require(code == 0)
            os.fsync(output.fileno())
        metadata(path, 0, 0o600)
        facts[site] = decode_claim(path.read_bytes(), site, begin, expires)
    return facts


def batch_check():
    metadata(BATCH, 0, 0o700, True)
    binding_path = BATCH / "binding.json"
    metadata(binding_path, 0, 0o600)
    require(json.loads(binding_path.read_bytes()) == binding)


def review():
    key_facts()
    batch_check()
    # The review collector shares the proven UID64 loopback setup; its shadow keys live only on tmpfs.
    STATE.chmod(0o711)
    daemon = STATE / "verifier"
    daemon.mkdir(mode=0o700)
    os.chown(daemon, 64, 64)
    for name in ("verify.d", "empty", "run", "log", "lock", "spool"):
        entry = daemon / name
        entry.mkdir(mode=0o700)
        os.chown(entry, 64, 64)
    for kid in KIDS.values():
        shadow = daemon / "verify.d" / kid
        exclusive(shadow, (KEYS / kid).read_bytes())
        os.chown(shadow, 64, 64)
    conf = config("collector.conf", daemon / "verify.d", daemon / "empty", server=True, state_dir=daemon)
    os.chown(conf, 64, 64)
    started = int(time.time())
    with open(os.devnull, "wb") as log:
        child = subprocess.Popen(["/usr/sbin/condor_collector", "-f", "-p", str(PORT)],
                                 user=64, group=64, extra_groups=[], cwd=daemon,
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 env={"PATH": "/usr/bin:/usr/sbin:/bin", "LC_ALL": "C",
                                      "CONDOR_CONFIG": str(conf)})
        ACTIVE.add(child)
        try:
            for _ in range(45):
                require(child.poll() is None)
                try:
                    with socket.create_connection(("127.0.0.1", PORT), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise ValueError("review listener unavailable")
            facts = {}
            for site in SUBJECTS:
                path = token_path(site)
                metadata(path, 0, 0o600)
                require(list(path.parent.iterdir()) == [path])
                token = decode_claim(path.read_bytes(), site, begin, expires)
                probe = config(f"probe-{site}.conf", STATE / "empty", path.parent)
                checks = {}
                for command in ("READ", "ADVERTISE_STARTD", "WRITE", "DAEMON", "ADMINISTRATOR"):
                    rc, public = ping(probe, command)
                    allowed = command in SCOPES
                    parts = public.decode("ascii", errors="replace").split()
                    if allowed:
                        require(rc == 0 and "IDTOKENS" in parts and "ALLOW" in parts
                                and token["subject"] in parts)
                    else:
                        require(rc > 0 and "ALLOW" not in parts)
                    checks[command] = {"exit": rc, "expected": "allow" if allowed else "deny"}
                facts[site] = {"claims": token, "checks": checks}
            empty = config("empty.conf", STATE / "empty", STATE / "empty")
            rc, out = ping(empty, "READ")
            require(rc > 0 and b"ALLOW" not in out.split())
            require(child.poll() is None)
        finally:
            stop_child(child)
        require(child.returncode in (0, -signal.SIGTERM))
    return {"sites": facts, "no_token": {"command": "READ", "exit": rc},
            "collector": {"pid": child.pid, "port": PORT, "exit": child.returncode,
                          "started": started, "finished": int(time.time()), "signal": "TERM"}}


def ping(probe, command):
    return native("/usr/bin/condor_ping", probe, "-address", f"<127.0.0.1:{PORT}>",
                  "-type", "COLLECTOR", "-table", command)


def send(site):
    batch_check()
    path = token_path(site)
    metadata(path, 0, 0o600)
    data = path.read_bytes()
    decode_claim(data, site, begin, expires)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def readback(site):
    token = TARGET / "session"
    return {"site": site, "directory": metadata(TARGET, 64, 0o700, True),
            "session": metadata(token, 64, 0o600),
            "entries": sorted(p.name for p in TARGET.iterdir())}


def install_token(data):
    pending = TARGET / ".@@NAMESPACE@@-pending"
    if os.path.lexists(pending):
        info = pending.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid in (0, 64) and stat.S_IMODE(info.st_mode) == 0o600
                and pending.read_bytes() == data)
    else:
        exclusive(pending, data)
    os.chown(pending, 64, 64)
    os.replace(pending, TARGET / "session")
    directory_fd = os.open(TARGET, os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def deliver(site, previous):
    data = sys.stdin.buffer.read(8193)
    claims = decode_claim(data, site, begin, expires)
    token = TARGET / "session"
    children = list(TARGET.iterdir())
    if previous:
        require(token in children and set(children) <= {token, TARGET / ".@@NAMESPACE@@-pending"})
        metadata(TARGET, 64, 0o700, True)
        metadata(token, 64, 0o600)
        archive = PREVIOUS
        saved = archive / f"retained-{site}.token"
        require(os.stat(archive).st_uid == 0 and set(archive.iterdir()) <= {saved})
        archive.chmod(0o700)
        current = token.read_bytes()
        if os.path.lexists(saved):
            metadata(saved, 0, 0o600)
            original = saved.read_bytes()
            require(decode_claim(original, site, 0, expires)["issued_at"] < claims["issued_at"]
                    and (current == original or current == data))
        else:
            require(not os.path.lexists(TARGET / ".@@NAMESPACE@@-pending")
                    and decode_claim(current, site, 0, expires)["issued_at"] < claims["issued_at"])
            exclusive(saved, current)
            archive_fd = os.open(archive, os.O_DIRECTORY)
            try:
                os.fsync(archive_fd)
            finally:
                os.close(archive_fd)
    else:
        require(not children)
        os.chown(TARGET, 64, 64)
        TARGET.chmod(0o700)
    install_token(data)
    return {"mount": readback(site), "claims": claims}


def restore(site):
    """Restore the same batch's retained prior session without emitting either token."""
    archive = PREVIOUS
    saved = archive / f"retained-{site}.token"
    interrupted = archive / f"interrupted-{site}.token"
    target = TARGET / "session"
    pending = TARGET / ".@@NAMESPACE@@-pending"
    require(os.stat(archive).st_uid == 0 and set(archive.iterdir()) <= {saved, interrupted})
    metadata(TARGET, 64, 0o700, True)
    metadata(target, 64, 0o600)
    current = target.read_bytes()
    current_claim = decode_claim(current, site, 0, expires)
    if not os.path.lexists(saved):
        require(current_claim["issued_at"] < begin and not os.path.lexists(pending))
        return {"mount": readback(site), "restored": False}
    metadata(saved, 0, 0o600)
    original = saved.read_bytes()
    require(decode_claim(original, site, 0, expires)["issued_at"] < begin
            and (current == original or current_claim["issued_at"] >= begin))
    if os.path.lexists(pending):
        info = pending.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid in (0, 64)
                and stat.S_IMODE(info.st_mode) == 0o600
                and decode_claim(pending.read_bytes(), site, begin, expires)["issued_at"] >= begin)
        raw = pending.read_bytes()
        if os.path.lexists(interrupted):
            metadata(interrupted, 0, 0o600)
            require(interrupted.read_bytes() == raw)
        else:
            exclusive(interrupted, raw)
        fd = os.open(archive, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        pending.unlink()
    if current != original:
        install_token(original)
    else:
        fd = os.open(TARGET, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return {"mount": readback(site), "restored": current != original}


def main():
    require(os.getuid() == 0 and os.getgid() == 0)
    op, batch, command_go, raw_begin, raw_expires, site, raw_previous = sys.argv[1:]
    global binding, begin, expires
    begin, expires = int(raw_begin), int(raw_expires)
    require(begin <= int(time.time()) < expires)
    binding = {"generation": GEN, "change_ref": CHANGE, "batch": batch, "go": command_go,
               "not_before": begin, "not_after": expires}
    expected = {"keys": {KEYS: False}, "key-facts": {KEYS: True}, "issue": {KEYS: True, BATCH: False},
                "review": {KEYS: True, BATCH: True}, "send": {BATCH: True},
                "deliver": {TARGET: False}, "readback": {TARGET: True},
                "restore": {TARGET: False, PREVIOUS: False}}[op]
    if raw_previous == "1":
        require(op == "deliver")
        expected[PREVIOUS] = False
    with open("/proc/self/mountinfo", encoding="ascii") as mounts:
        mounted = {line.split()[4] for line in mounts}
    for path, ro in expected.items():
        require(str(path) in mounted and bool(os.statvfs(path).f_flag & os.ST_RDONLY) == ro)
    for directory in ("log", "lock", "spool", "run", "empty"):
        (STATE / directory).mkdir(mode=0o700)
    if op == "send":
        send(site)
        return
    operations = {"keys": init_keys, "key-facts": key_facts, "issue": issue, "review": review,
                  "deliver": lambda: deliver(site, raw_previous == "1"),
                  "readback": lambda: readback(site), "restore": lambda: restore(site)}
    started = int(time.time())
    result = operations[op]()
    print(json.dumps({**binding, "operation": op, "site": site, "exit": 0, "pid": os.getpid(),
                      "started": started, "finished": int(time.time()), "result": result,
                      "native_evidence": EVIDENCE}, sort_keys=True))


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, on_term)
    try:
        main()
    except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError):
        print("native operation closed", file=sys.stderr)
        sys.exit(2)
    finally:
        for process in tuple(ACTIVE):
            stop_child(process)
