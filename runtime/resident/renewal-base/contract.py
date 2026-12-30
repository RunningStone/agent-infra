"""Common production identity policy; contains public information only."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time

GENERATION = "@@GENERATION@@"
CHANGE = "@@MSG_CHANGE@@"
ROOT = Path(__file__).resolve().parent
PREFIX = "@@CERT_PREFIX@@-" + GENERATION
KEYS = PREFIX + "-auth-keys"
SITES = ("mac", "nodeb")
NAMES = {"mac": "@@LOCAL_TRANSPORT_DNS@@",
         "nodeb": "@@REMOTE_TRANSPORT_DNS@@"}
STOP_FILE = ROOT / "REVOKED.json"
MAX_TTL = 86400          # the longest life of an identity, tokens and certificates alike. Programs that run alone on a host carry the same number, 86400
ISSUE_FOR = MAX_TTL-10   # what is signed. Set it to 3590 to go back to hourly identities; nothing else has to change

SSH = ["/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
       "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=8", "-T",
       "@@NODEB_SSH@@"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(path):
    def unique(parts):
        value = dict(parts)
        require(len(value) == len(parts), "duplicate field")
        return value

    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def put_json(path, obj):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as out:
        json.dump(obj, out, indent=2, sort_keys=True)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())


def control_file(path, name):
    require(path.is_absolute() and path.resolve(strict=True) == path, name + " must use a physical absolute path")
    controls = {0, os.getuid()}
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid in controls
            and stat.S_IMODE(info.st_mode) in {0o400, 0o600} and 0 < info.st_size <= 4096,
            name + " must be held by the authorized host operator")
    for parent in path.parents:
        info = parent.lstat()
        require(info.st_uid in controls and not info.st_mode & 0o022, name + " has an untrusted parent")
    return read_json(path)


def grant(path, action):
    require(not os.path.lexists(STOP_FILE), "production identity issuance is fenced")
    data = control_file(path, "release")
    require(set(data) == {"generation", "change_ref", "go", "batch", "not_before", "not_after",
                          "stop_actions", "actions"},
            "release fields")
    require(data["generation"] == GENERATION and data["change_ref"] == CHANGE, "release binding")
    require(isinstance(data["go"], str) and re.fullmatch(r"msg_[0-9a-f]{12}", data["go"])
            and data["go"] != CHANGE, "a distinct release message is required")
    require(isinstance(data["batch"], str) and re.fullmatch(r"b[0-9]{6,12}", data["batch"]),
            "batch must be b plus 6–12 digits")
    begin, end, stop = (data[key] for key in ("not_before", "not_after", "stop_actions"))
    require(all(type(x) is int for x in (begin, end, stop))
            and begin <= int(time.time()) < stop <= end - 120
            and 0 < end - begin <= MAX_TTL, "release window closed")
    known = {"native-init", "native-renew", "tls-enroll", "mount-proof"}
    require(type(data["actions"]) is list and all(x in known for x in data["actions"])
            and len(set(data["actions"])) == len(data["actions"]) and action in data["actions"],
            "action outside release")
    require(not {"native-init", "native-renew"} <= set(data["actions"]), "ambiguous native release")
    return data


def open_window(release):
    require(not os.path.lexists(STOP_FILE) and int(time.time()) < release["stop_actions"],
            "issuance or delivery window closed")


@contextmanager
def single_operator(component):
    # Fence orders deliberately bypass issuance locks and close the next stage.
    path = ROOT / ("." + component + ".lock")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1,
                "invalid issuance lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)
