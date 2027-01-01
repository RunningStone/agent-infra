#!/usr/bin/env python3
"""Production HTCondor named-key issue, native review and sealed daemon delivery."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from contract import CHANGE, GENERATION, KEYS, MAX_TTL, PREFIX, ROOT, SITES, SSH, STOP_FILE
from contract import control_file, grant, open_window, put_json, require, single_operator

DOCKER_MAC = ["@@DOCKER_BIN@@", "--config",
              "@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/resident-20261227-r3/cli",
              "--host", "unix://@@MAC_HOME@@/.colima/default/docker.sock"]
DOCKER_NODEB = ["/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
               "@@NODEB_HOME@@/@@REMOTE_ROOTLESS_DOCKER_REL@@",
               "--config", "/nonexistent/@@CERT_PREFIX@@-config", "--host", "unix:///run/user/@@REMOTE_OPERATOR_UID@@/docker.sock"]
CM_IMAGE = "htcondor/cm:26.0.3-el9@sha256:631785feff70682b93ec70208d9f1872e67e7d3d77db80c726baeefe2d2cc33d"
NODEB_IMAGE = "sha256:dcbe5a91abc1d2991d267026eb83a1ac65c7fa081d1633759cacf4818ba9e2d9"
ID = re.compile(r"[0-9a-f]{64}")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(Path.home())}
TARGETS = {site: PREFIX + "-ep-" + site for site in SITES}
IMAGE_TMPFS = {}


def docker(site, *args):
    if site == "nodeb":
        return SSH + [shlex.join([*DOCKER_NODEB, *args])]
    return [*DOCKER_MAC, *args]


def command(site, *args, checked=True, timeout=12):
    result = subprocess.run(docker(site, *args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=ENV, timeout=timeout)
    require(not checked or result.returncode == 0, "Docker action failed")
    return result


def labels(role):
    return {"io.@@ACCOUNT@@.generation": GENERATION, "io.@@ACCOUNT@@.change": CHANGE,
            "io.@@ACCOUNT@@.protect": "true", "io.@@ACCOUNT@@.role": role}


def volume_metadata(site, name, role):
    raw = command(site, "volume", "inspect", "--format",
                  '{{json .Name}} {{json .Driver}} {{json .Labels}} {{json .Options}}', name).stdout
    decoder = json.JSONDecoder()
    rest = raw.decode("utf-8").strip()
    fields = []
    for _ in range(4):
        value, end = decoder.raw_decode(rest)
        fields.append(value)
        rest = rest[end:].lstrip()
    require(not rest and fields[:3] == [name, "local", labels(role)] and fields[3] in (None, {}),
            "volume metadata differs")
    return {"name": name, "driver": "local", "labels": labels(role)}


def new_volume(site, name, role):
    require(command(site, "volume", "inspect", "--format", "{{.Name}}", name, checked=False)
            .returncode != 0, "protected volume already present")
    flags = [part for pair in labels(role).items() for part in ("--label", "=".join(pair))]
    result = command(site, "volume", "create", "--driver", "local", *flags, name)
    require(result.stdout.decode("ascii").strip() == name, "volume name differs")
    return volume_metadata(site, name, role)


def mount(name, target, readonly=True):
    mode = ",readonly" if readonly else ""
    return f"type=volume,src={name},dst={target},volume-nocopy{mode}"


def make_helper(site, operation, release, mounts, role_site="-", previous=False, suffix=""):
    open_window(release)
    caps = {
        "keys": (), "key-facts": (), "issue": (), "review": ("SETUID", "SETGID", "KILL", "CHOWN", "DAC_OVERRIDE"),
        "send": (), "deliver": ("CHOWN", "DAC_OVERRIDE", "FOWNER"),
        "readback": ("DAC_OVERRIDE",), "restore": ("CHOWN", "DAC_OVERRIDE", "FOWNER"),
    }[operation]
    name = f"{PREFIX}-{release['batch']}-{operation}-{role_site}".rstrip("-") + suffix
    args = ["container", "create", "--pull", "never", "--name", name, "--network", "none", "--ipc", "none",
            "--platform", "linux/amd64" if site == "nodeb" else "linux/arm64",
            "--user", "0:0", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--read-only", "--restart", "no", "--no-healthcheck", "--log-driver", "none",
            "--cpus", "0.10", "--memory", "80m", "--memory-swap", "80m", "--pids-limit", "40",
            "--tmpfs", "/scratch:rw,nosuid,nodev,noexec,size=8m,mode=0700",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=2m,mode=1777"]
    if operation == "deliver":
        args.append("--interactive")
    for path in sorted(IMAGE_TMPFS[site]):
        args.extend(("--tmpfs", path + ":rw,nosuid,nodev,noexec,size=512k,mode=0700"))
    for cap in caps:
        args.extend(("--cap-add", cap))
    for value in mounts:
        args.extend(("--mount", value))
    for key, value in labels("managed-native").items():
        args.extend(("--label", f"{key}={value}"))
    # Docker's entry point receives public code only.
    args.extend(("--entrypoint", "/usr/bin/python3", NODEB_IMAGE if site == "nodeb" else CM_IMAGE,
                 "-IBS", "-c", (ROOT / "native-inside.py").read_text(), operation,
                 release["batch"], release["go"], str(release["not_before"]), str(release["not_after"]),
                 role_site, "1" if previous else "0"))
    full = command(site, *args).stdout.decode("ascii").strip()
    require(ID.fullmatch(full), "unresolved helper ID")
    return full


def state(site, full_id):
    raw = command(site, "container", "inspect", "--format",
                  "{{.Id}} {{.State.Running}} {{.State.ExitCode}}", full_id).stdout.decode().split()
    require(len(raw) == 3 and raw[0] == full_id and raw[1] in {"true", "false"}, "helper identity changed")
    return raw[1] == "true", int(raw[2])


def terminate(site, full_id):
    if state(site, full_id)[0]:
        command(site, "container", "kill", "--signal", "TERM", full_id, checked=False)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline and state(site, full_id)[0]:
            time.sleep(0.3)
    return state(site, full_id)


def receipt(site, full_id, raw, operation, release, where, role_site="-"):
    require(state(site, full_id) == (False, 0), "native helper did not exit successfully")
    require(0 < len(raw) <= 256000, "missing or excessive native evidence")
    fact = json.loads(raw)
    require(type(fact) is dict and fact.get("generation") == GENERATION and fact.get("change_ref") == CHANGE
            and fact.get("go") == release["go"] and fact.get("batch") == release["batch"]
            and fact.get("operation") == operation and fact.get("site") == role_site and fact.get("exit") == 0,
            "native evidence binding differs")
    fact["helper_id"] = full_id
    put_json(where / (operation + ("-" + role_site if role_site != "-" else "") + ".json"), fact)
    return fact


def run_helper(site, operation, release, mounts, where, role_site="-", suffix=""):
    full = make_helper(site, operation, release, mounts, role_site, suffix=suffix)
    put_json(where / f"intent-{operation}-{role_site}.json", {"site": site, "id": full})
    try:
        open_window(release)
        result = command(site, "container", "start", "-a", full, timeout=95, checked=False)
    except subprocess.TimeoutExpired:
        terminate(site, full)
        raise ValueError("native helper timed out") from None
    require(result.returncode == 0, "native helper command failed")
    return receipt(site, full, result.stdout, operation, release, where, role_site)


def pipeline(release, batch, site, previous, where, suffix=""):
    source = make_helper("mac", "send", release, (mount(batch, "/batch"),), site, suffix=suffix)
    target_mounts = [mount(TARGETS[site], "/target", False)]
    if previous:
        target_mounts.append(mount(PREFIX + "-" + release["batch"] + "-retained-" + site,
                                   "/previous", False))
    sink = make_helper(site, "deliver", release, target_mounts, site, previous, suffix=suffix)
    put_json(where / f"intent-deliver-{site}.json", {"source_id": source, "target_id": sink, "site": site})
    open_window(release)
    # The host forwards a pipe descriptor. Neither the wrapper nor a Docker log reads its bytes.
    with subprocess.Popen(docker("mac", "container", "start", "-a", source), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV) as sender:
        try:
            with subprocess.Popen(docker(site, "container", "start", "-ai", sink), stdin=sender.stdout,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV) as receiver:
                sender.stdout.close()
                try:
                    public, _ = receiver.communicate(timeout=40)
                    send_exit = sender.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    terminate(site, sink)
                    terminate("mac", source)
                    receiver.terminate()
                    sender.terminate()
                    raise ValueError("private delivery timed out") from None
        finally:
            if sender.poll() is None:
                terminate("mac", source)
                sender.terminate()
    require(send_exit == receiver.returncode == 0 and state("mac", source) == (False, 0),
            "protected delivery failed")
    return receipt(site, sink, public, "deliver", release, where, site)


def previous_volume(batch, site):
    return PREFIX + "-" + batch + "-retained-" + site


def stopped_delivery(where, site):
    intent = where / f"intent-deliver-{site}.json"
    if not intent.exists():
        return False
    objects = read_json(intent)
    require(objects["site"] == site, "same delivery intent site")
    for node, key in (("mac", "source_id"), (site, "target_id")):
        ident = objects[key]
        require(ID.fullmatch(ident) and not state(node, ident)[0],
                "prior delivery still running or cannot be verified")
    return True


def deliver_reconciled(release, batch, site, where, expected):
    """Deliver into the original volume with one protected archive and a fresh helper name on replay."""
    complete = where / f"deliver-{site}.json"
    replay = where / "native-retry"
    for evidence in (where, replay):
        result = evidence / complete.name
        if result.exists():
            proof = read_json(result)
            require(proof["result"]["claims"] == expected and proof["batch"] == release["batch"]
                    and proof["site"] == site and state(site, proof["helper_id"]) == (False, 0),
                    "recorded native deliver identity")
            return proof
    original_stopped = stopped_delivery(where, site)
    alternate = original_stopped or bool(command(site, "container", "inspect", "--format", "{{.Id}}",
                     f"{PREFIX}-{release['batch']}-deliver-{site}", checked=False).returncode == 0)
    saved = previous_volume(release["batch"], site)
    role = "retained-ep-" + site
    if command(site, "volume", "inspect", "--format", "{{.Name}}", saved, checked=False).returncode == 0:
        volume_metadata(site, saved, role)
    else:
        new_volume(site, saved, role)
    if alternate:
        replay.mkdir(mode=0o700, exist_ok=True)
    evidence = replay if alternate else where
    proof = pipeline(release, batch, site, True, evidence, suffix="-retry" if alternate else "")
    require(proof["result"]["claims"] == expected, "delivered token differs from reviewed claims")
    return proof


def restore_retained(release, site, where):
    intents = [stopped_delivery(directory, site) for directory in (where, where / "native-retry")]
    if not any(intents):
        return {"restored": False, "delivery_started": False}
    saved = previous_volume(release["batch"], site)
    volume_metadata(site, saved, "retained-ep-" + site)
    restore = where / "native-rollback"
    restore.mkdir(mode=0o700, exist_ok=True)
    result = run_helper(site, "restore", release, (mount(TARGETS[site], "/target", False),
                       mount(saved, "/previous", False)), restore, site)
    require(result["result"]["mount"]["entries"] == ["session"], "restored native token path")
    return result["result"]


def readback_reconciled(release, site, where):
    receipt = where / f"readback-{site}.json"
    intent = where / f"intent-readback-{site}.json"
    if receipt.exists():
        result = read_json(receipt)
        require(result["site"] == site and result["batch"] == release["batch"]
                and ID.fullmatch(result["helper_id"]) and state(site, result["helper_id"]) == (False, 0),
                "same readback helper identity")
        return result
    replay = intent.exists()
    if replay:
        previous = read_json(intent)
        require(previous["site"] == site and ID.fullmatch(previous["id"]) and not state(site, previous["id"])[0],
                "prior readback helper still running or unverified")
        where = where / "native-readback-retry"
        where.mkdir(mode=0o700, exist_ok=True)
    return run_helper(site, "readback", release, (mount(TARGETS[site], "/target"),), where, site,
                      suffix="-retry" if replay else "")


def preflight_images():
    for site, image, arch in (("mac", CM_IMAGE, "arm64"), ("nodeb", NODEB_IMAGE, "amd64")):
        fmt = '{{.Id}} {{.Os}} {{.Architecture}} {{json (index .Config "Volumes")}}'
        image_id, os_name, architecture, volumes = command(site, "image", "inspect", "--format",
                                                           fmt, image).stdout.decode().strip().split(" ", 3)
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) and os_name == "linux"
                and architecture == arch and (site == "mac" or image_id == NODEB_IMAGE),
                "locked helper image differs")
        declared = json.loads(volumes) or {}
        require(type(declared) is dict and all(path in {"/etc/condor", "/var/lib/condor",
                 "/var/log/condor", "/var/run/condor", "/run/condor", "/tmp"} for path in declared),
                "unrecognized locked image volume paths")
        IMAGE_TMPFS[site] = set(declared) - {"/tmp"}


def native(release, initial):
    where = ROOT / release["batch"]
    where.mkdir(mode=0o700, exist_ok=True)
    put_json(where / "native-attempt.json", {"generation": GENERATION, "go": release["go"], "initial": initial})
    preflight_images()
    for site in SITES:
        if initial:
            require(command(site, "volume", "inspect", "--format", "{{.Name}}", TARGETS[site], checked=False)
                    .returncode != 0, "an EP volume already exists")
        else:
            volume_metadata(site, TARGETS[site], "ep-" + site)
    if initial:
        meta = new_volume("mac", KEYS, "cm-signing")
        key_receipt = run_helper("mac", "keys", release, (mount(KEYS, "/keys", False),), where)
    else:
        meta = volume_metadata("mac", KEYS, "cm-signing")
        key_receipt = run_helper("mac", "key-facts", release, (mount(KEYS, "/keys"),), where)
    put_json(where / "cm-signing-volume.json", {**meta, "permissions": key_receipt["result"],
                                                "reviewer_id": key_receipt["helper_id"]})
    batch = PREFIX + "-" + release["batch"] + "-native"
    new_volume("mac", batch, "native-batch")
    run_helper("mac", "issue", release, (mount(KEYS, "/keys"), mount(batch, "/batch", False)), where)
    review = run_helper("mac", "review", release, (mount(KEYS, "/keys"), mount(batch, "/batch")), where)
    for site in SITES:
        open_window(release)
        if initial:
            new_volume(site, TARGETS[site], "ep-" + site)
        else:
            new_volume(site, PREFIX + "-" + release["batch"] + "-retained-" + site,
                       "retained-ep-" + site)
        delivered = pipeline(release, batch, site, not initial, where)
        require(delivered["result"]["claims"] == review["result"]["sites"][site]["claims"],
                "delivery differs from independently reviewed claims")
        verified = run_helper(site, "readback", release, (mount(TARGETS[site], "/target"),), where, site)
        require(verified["result"]["entries"] == ["session"], "unexpected daemon directory")
    put_json(where / "native-ready.json", {"generation": GENERATION, "change_ref": CHANGE,
                                           "go": release["go"], "batch": release["batch"],
                                           "volumes": TARGETS, "result": review["result"]})


def mount_proof(release, role, full):
    require(ID.fullmatch(full) and role in {"cm", *SITES}, "exact full container ID required")
    site = "nodeb" if role == "nodeb" else "mac"
    name = KEYS if role == "cm" else TARGETS[role]
    target = "/run/@@NAMESPACE@@-prod-signing" if role == "cm" else "/run/@@NAMESPACE@@/managed"
    fmt = '{{.Id}}{{"\t"}}{{.State.Running}}{{"\t"}}{{json .Mounts}}'
    got_id, running, raw = command(site, "container", "inspect", "--format", fmt, full).stdout.decode().split("\t", 2)
    require(got_id == full and running == "true", "exact running container required")
    matches = [m for m in json.loads(raw) if m.get("Destination") == target]
    require(len(matches) == 1 and matches[0].get("Type") == "volume" and matches[0].get("Name") == name
            and matches[0].get("RW") is False and matches[0].get("Driver") == "local", "read-only mount differs")
    metadata = volume_metadata(site, name, "cm-signing" if role == "cm" else "ep-" + role)
    proof = {"generation": GENERATION, "change_ref": CHANGE, "go": release["go"], "role": role,
             "container": full, "mount": {k: matches[0][k] for k in ("Type", "Name", "Source",
                                                                    "Destination", "Driver", "RW")},
             "volume": metadata, "observed_at": int(time.time())}
    where = ROOT / release["batch"]
    put_json(where / f"mount-proof-{role}.json", proof)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("preview", "native-init", "native-renew", "mount-proof", "fence"))
    cli.add_argument("--execute", action="store_true")
    cli.add_argument("--permit", type=Path)
    cli.add_argument("--role", choices=("cm", *SITES))
    cli.add_argument("--id")
    args = cli.parse_args()
    if args.action == "preview":
        print(json.dumps({"generation": GENERATION, "change_ref": CHANGE, "issuer_image": CM_IMAGE,
                          "collector_mount": {"volume": KEYS, "destination": "/run/@@NAMESPACE@@-prod-signing",
                                              "readonly": True, "labels": labels("cm-signing")},
                          "execute_mount": {"volumes": TARGETS, "destination": "/run/@@NAMESPACE@@/managed",
                                            "readonly": True},
                          "scope": ["READ", "ADVERTISE_STARTD"], "maximum_seconds": MAX_TTL}, indent=2))
        return
    require(args.execute and args.permit, "live actions need --execute and a protected release")
    if args.action == "fence":
        order = control_file(args.permit, "fence order")
        require(set(order) == {"generation", "change_ref", "go", "action"}
                and order["generation"] == GENERATION and order["change_ref"] == CHANGE
                and order["action"] == "fence" and re.fullmatch(r"msg_[0-9a-f]{12}", order["go"])
                and order["go"] != CHANGE, "fence order binding")
        put_json(STOP_FILE, {**order, "fenced_at": int(time.time())})
        return
    release = grant(args.permit, args.action)
    if args.action == "mount-proof":
        require(args.role and args.id, "mount proof requires role and full ID")
        mount_proof(release, args.role, args.id)
    else:
        with single_operator("native"):
            open_window(release)
            native(release, args.action == "native-init")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        sys.exit("protected production native operation closed")
