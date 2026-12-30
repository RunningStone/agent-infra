"""Bounded TLS context rotation for the current fixed transport. No socket setup here."""
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import ssl
import stat
import time

HASH = re.compile(r"[0-9a-f]{64}")
GENERATION = "@@GENERATION@@"


def require(test, reason):
    if not test:
        raise ValueError(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate epoch field")
    return result


def private(path, size):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and not info.st_mode & 0o077 and 0 < info.st_size <= size, "sealed epoch material")
        data = stream.read(size + 1)
    require(len(data) == info.st_size, "epoch input changed")
    return data


@dataclass(frozen=True)
class Epoch:
    batch: str
    profile: dict
    issued: int
    expires: int


@dataclass(frozen=True)
class Contexts:
    epoch: Epoch
    peers: dict
    server: ssl.SSLContext
    client: ssl.SSLContext
    authority_end: int

    def peer_expiry(self, writer):
        connection = writer.get_extra_info("ssl_object")
        leaf = connection.getpeercert(binary_form=True)
        require(bool(leaf), "missing mutual TLS leaf")
        peer = self.peers.get(sha256(leaf).hexdigest())
        require(peer is not None, "another site's or unsigned epoch leaf")
        deadline = min(self.epoch.expires, peer, self.authority_end)
        require(time.time() < deadline, "rotated TLS identity expired")
        return deadline


class EpochFile:
    """Pointer changes adjust future TLS sessions without moving the listener."""
    def __init__(self, path, route, authority_end):
        self.path = path
        self.route = route
        self.authority_end = authority_end
        self.cache = None
        self.last = None
        self.last_mark = 0
        self.accepted = []

    def current(self):
        raw = private(self.path, 32768)
        digest = sha256(raw).hexdigest()
        now = int(time.time())
        if self.cache is not None and self.last == digest:
            require(now < min(self.cache.epoch.expires, self.authority_end), "active epoch expired")
            if now - self.last_mark >= 10:
                accepted = [epoch for epoch in self.accepted if epoch.expires > now]
                self.mark_loaded(digest, self.cache.epoch.profile["site"], self.cache.epoch, accepted)
            return self.cache
        record = json.loads(raw, object_pairs_hook=unique)
        require(set(record) == {"generation", "site", "active", "epochs"}
                and record["generation"] == GENERATION and record["site"] in self.route.UNDERLAY
                and type(record["epochs"]) is list and 1 <= len(record["epochs"]) <= 2
                and now < self.authority_end, "approved overlap shape")
        epochs, accepted = {}, []
        for value in record["epochs"]:
            require(set(value) == {"batch", "profile", "issued_at", "expires_at", "transport_not_after", "pair", "pair_sha256"}
                    and re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})", value["batch"]) and value["batch"] not in epochs
                    and HASH.fullmatch(value["pair_sha256"]), "reviewed epoch identity")
            initial, end = value["issued_at"], value["expires_at"]
            route_end = value["transport_not_after"]
            path = Path(value["profile"])
            require(type(initial) is int and type(end) is int and type(route_end) is int
                    and 0 < end - initial <= 86400 and initial < route_end <= end and initial <= now and path.is_absolute() and path.resolve(strict=True) == path,
                    "short-lived epoch interval")
            # Expired grace identities are never loaded or accepted for new connections.
            if route_end <= now:
                continue
            proof_path = Path(value["pair"])
            require(proof_path.is_absolute() and proof_path.resolve(strict=True) == proof_path,
                    "reviewed pair receipt path")
            proof_raw = private(proof_path, 32768)
            proof = json.loads(proof_raw, object_pairs_hook=unique)
            require(sha256(proof_raw).hexdigest() == value["pair_sha256"]
                    and proof["generation"] == GENERATION and proof["batch"] == value["batch"]
                    and proof["port"] == self.route.HOST_PORT and proof["lanes"] == ["C", "S", "E"]
                    and proof["not_after"] == end, "reviewed TLS pair binding")
            config = self.route.profile(path, False)
            projection = proof["profiles"][record["site"]]
            require(all(config[name] == projection[name] for name in
                        ("cert_file","key_file","ca_file","peer_name","peer_sha256")),
                    "TLS inputs differ from reviewed pair")
            require(config["site"] == record["site"] and config["not_after"] == route_end
                    and Path(config["key_file"]).parent.parent.name == value["batch"],
                    "exact reviewed local profile and its batch")
            epoch = Epoch(value["batch"], config, initial, config["not_after"])
            epochs[epoch.batch] = epoch
            accepted.append(epoch)
        active = epochs.get(record["active"])
        require(active is not None, "no live selected epoch")
        if self.cache is not None and self.cache.epoch.batch != active.batch:
            existing = self.cache.epoch
            if active.issued <= existing.issued:
                note_path = self.path.with_name("hot-" + existing.batch + "-rollback-ok.json")
                note = json.loads(private(note_path, 4096), object_pairs_hook=unique)
                require(note == {"generation": GENERATION, "site": record["site"], "from": existing.batch,
                                 "to": active.batch, "from_sha256": self.last, "to_sha256": digest,
                                 "valid_until": note.get("valid_until")}
                        and type(note["valid_until"]) is int
                        and now < note["valid_until"] <= min(now + 120, active.expires)
                        and set(epochs) == {active.batch, existing.batch},
                        "only exact commissioned rollback can reselect a live predecessor")
        # The site's normal native CA and exact peer leaf checks remain in use.
        cas, peers = [], {}
        for epoch in accepted:
            pin = epoch.profile["peer_sha256"]
            require(HASH.fullmatch(pin) and pin not in peers and
                    epoch.profile["peer_name"] == active.profile["peer_name"], "same site and distinct peer leaf")
            cas.append(private(Path(epoch.profile["ca_file"]), 16384).decode("ascii"))
            peers[pin] = epoch.expires
        contexts = self.route.contexts(active.profile)
        for context in contexts:
            context.load_verify_locations(cadata="\n".join(cas))
            context.options |= ssl.OP_NO_TICKET
        updated = Contexts(active, peers, *contexts, self.authority_end)
        self.mark_loaded(digest, record["site"], active, accepted)
        self.last, self.cache, self.accepted = digest, updated, accepted
        return updated

    def mark_loaded(self, digest, site, active, accepted):
        self.last_mark = int(time.time())
        target = self.path.with_name("hot-epochs.loaded.json")
        tmp = target.with_name("." + target.name + "." + str(os.getpid()))
        payload = {"generation": GENERATION, "site": site, "pid": os.getpid(),
                   "pointer_sha256": digest, "active": active.batch,
                   "accepted": sorted(epoch.batch for epoch in accepted), "at": int(time.time())}
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
        with os.fdopen(fd, "w") as stream:
            json.dump(payload, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
        fd = os.open(target.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
