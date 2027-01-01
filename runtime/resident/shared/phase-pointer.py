#!/usr/bin/env python3
"""Stage/promote a verified TLS overlap pointer, retaining all batch inputs.

This component runs within the same production rotation controller on each host.
It starts no daemons, runs no probes, and does not submit or manipulate native jobs.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import time

SITES = ("mac","nodeb")
GEN = "@@GENERATION@@"
ROOTS = {"mac": (int("@@MAC_OPERATOR_UID@@"),Path("@@MAC_HOME@@")), "nodeb": (int("@@REMOTE_OPERATOR_UID@@"),Path("@@NODEB_HOME@@"))}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def load(path):
    stat_ = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(stat_.st_mode) and
            stat_.st_uid == os.geteuid() and stat_.st_nlink == 1 and
            stat.S_IMODE(stat_.st_mode) in (0o400, 0o600) and 0 < stat_.st_size <= 32768, "sealed pointer data")
    raw = path.read_bytes()
    return raw, json.loads(raw)


def write(path, contents):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o400), "wb") as f:
        f.write(contents)
        f.flush()
        os.fsync(f.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def publish(pointer, candidate_raw, archive):
    previous = pointer.read_bytes()
    if os.path.lexists(archive):
        require(load(archive)[0] == previous, "same predecessor for interrupted publish")
    else:
        write(archive,previous)
    pending = pointer.with_name("." + pointer.name + "-" + str(os.getpid()))
    write(pending,candidate_raw)
    os.replace(pending,pointer)
    directory = os.open(pointer.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def root_for(site):
    uid,home=ROOTS[site]
    require(uid==os.getuid()==os.geteuid(),"authorized host role")
    root=home/"@@RESIDENT_DOTDIR@@"/GEN/"transport"
    info=root.lstat()
    require(root.resolve(strict=True)==root and info.st_uid==uid and
            stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode)==0o700,"private transport root")
    return root


def run(site, phase, stanza):
    root = root_for(site)
    pointer=root/"hot-epochs.json"
    scope_raw,scope=load(root/"locator-envelope.json")
    require(scope["generation"]==GEN and scope["site"]==site and scope["not_before"]<=time.time()<scope["not_after"],
            "sealed launcher data-locator contract")
    new_raw,new=load(stanza)
    old_raw,old=load(pointer)
    for obj in (old,new):
        require(set(obj)=={"generation","site","active","epochs"} and obj["generation"]==GEN and obj["site"]==site,
                "same fixed transport role")
    candidate_batch = stanza.parent.name.removeprefix("hot-")
    require(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})", candidate_batch)
            and stanza.parent == root / ("hot-" + candidate_batch), "exact host batch record")
    archive = root / ("hot-" + candidate_batch + "-" + phase + "-prior.json")
    if old_raw == new_raw:
        _, prior = load(archive)
        print(json.dumps({"generation": GEN, "site": site, "phase": phase, "old": prior["active"],
                          "next": candidate_batch, "pointer_sha256": sha256(new_raw).hexdigest(),
                          "locator_sha256": sha256(scope_raw).hexdigest(), "at": int(time.time())}))
        return
    if phase in ("rollback", "discard"):
        prior = {item["batch"]: item for item in old["epochs"]}
        restored = new["active"]
        require(set(prior) == {restored, candidate_batch} and restored != candidate_batch,
                "one prior reviewed pair and one candidate")
        previous = prior[restored]
        require(time.time() + 45 < previous["transport_not_after"] <= scope["not_after"],
                "valid original TLS overlap for recovery")
        if phase == "rollback":
            require(old["active"] == candidate_batch and old["epochs"] == new["epochs"],
                    "restore selection within the exact existing overlap")
            _, preserved = load(root / ("hot-" + candidate_batch + "-promote-prior.json"))
            require(preserved == new, "the prior pointer must be byte-equivalent to pre-promotion")
            receipt = {"generation": GEN, "site": site, "from": candidate_batch, "to": restored,
                       "from_sha256": sha256(old_raw).hexdigest(), "to_sha256": sha256(new_raw).hexdigest(),
                       "valid_until": min(int(time.time()) + 120, previous["transport_not_after"]-15)}
            permission = root / ("hot-" + candidate_batch + "-rollback-ok.json")
            if os.path.lexists(permission):
                prior = load(permission)[1]
                require(prior["valid_until"] > time.time()
                        and {**receipt, "valid_until": prior["valid_until"]} == prior,
                        "same authorized rollback pointer")
            else:
                write(permission, (json.dumps(receipt, sort_keys=True) + "\n").encode())
        else:
            require(old["active"] == restored and new["epochs"] == [previous], "withdraw only failed overlap")
        publish(pointer, new_raw, archive)
        print(json.dumps({"generation": GEN, "site": site, "phase": phase,
                          "old": old["active"], "next": candidate_batch,
                          "pointer_sha256": sha256(new_raw).hexdigest(), "at": int(time.time())}))
        return
    require(len(new["epochs"])==2,"one exact overlap")
    prior={x["batch"]:x for x in old["epochs"]}
    update={x["batch"]:x for x in new["epochs"]}
    old_batch=old["active"]
    require(old_batch in prior and old_batch in update and prior[old_batch]==update[old_batch],"keep old valid phase")
    advanced=list(set(update)-{old_batch})[0]
    require(re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",advanced) and
            update[advanced]["issued_at"]>prior[old_batch]["issued_at"],"new reviewed epoch")
    for item in update.values():
        proof_raw,proof=load(Path(item["pair"]))
        require(sha256(proof_raw).hexdigest()==item["pair_sha256"] and proof["generation"]==GEN
                and proof["batch"]==item["batch"] and 0<item["expires_at"]-item["issued_at"]<=86400
                and item["issued_at"]<=time.time()<item["transport_not_after"]<=item["expires_at"]
                <=scope["not_after"],"short reviewed material within locator window")
    if phase=="prepare":
        require(new["active"]==old_batch,"staging cannot change active identity")
    else:
        require(stanza.parent == root / ("hot-"+advanced), "exact overlap receipt directory")
        require(old["epochs"]==new["epochs"] and new["active"]==advanced,"promote already loaded dual overlap")
        _, local=load(root/"hot-epochs.loaded.json")
        require(local.get("pointer_sha256")==sha256(old_raw).hexdigest() and local.get("site")==site
                and local.get("active")==old_batch and local.get("accepted")==sorted(update)
                and 0 <= time.time()-local["at"] <= 120,
                "live local application loaded exact dual overlap")
        for role in SITES:
            _,note=load(stanza.parent/("prepared-"+role+".json"))
            require(note["generation"]==GEN and note["site"]==role and note["old"]==old_batch
                    and note["next"]==advanced and note["loaded_dual_overlap"] is True
                    and note["pair_sha256"] == update[advanced]["pair_sha256"]
                    and 0 <= time.time()-note["at"] <= 120, "both commissioned hosts loaded overlap")
    publish(pointer, new_raw, archive)
    print(json.dumps({"generation":GEN,"site":site,"phase":phase,"old":old_batch,"next":advanced,
                      "pointer_sha256":sha256(new_raw).hexdigest(),"locator_sha256":sha256(scope_raw).hexdigest(),
                      "at":int(time.time())}))


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site",choices=SITES)
    parser.add_argument("phase",choices=("prepare","promote","rollback","discard"))
    parser.add_argument("verified_pointer",type=Path)
    opts=parser.parse_args()
    run(opts.site,opts.phase,opts.verified_pointer)
