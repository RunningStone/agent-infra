#!/usr/bin/env python3
"""Enroll two host-local keys under an independent, batch-specific production CA."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

from contract import CHANGE, GENERATION, NAMES, PREFIX, ROOT, SITES, SSH
from contract import grant, open_window, put_json, require, single_operator

SOURCE = ("contract.py", "rotation_policy.py", "tls-inside.py", "openssl-profile.cnf")
PEER = {"mac": "nodeb", "nodeb": "mac"}
REMOTE_ROOT = Path("@@NODEB_HOME@@/@@TLS_REMOTE_DOTDIR@@")
MAC_OPENSSL = "@@OPENSSL_BIN@@"
NODEB_OPENSSL = "/usr/bin/openssl"
PUBLIC_LIMIT = 131072


def remote(args, data=b""):
    result = subprocess.run([*SSH, shlex.join(map(str, args))], input=data, check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=45)
    require(len(result.stdout) <= PUBLIC_LIMIT, "unexpected remote output")
    return result.stdout


def put_public(path, data, site):
    require(0 < len(data) <= PUBLIC_LIMIT, "public handoff size")
    if site == "nodeb":
        script = ("import os,sys; os.umask(0o077); data=sys.stdin.buffer.read(131073); "
                  "assert 0<len(data)<=131072; "
                  "fd=os.open(sys.argv[1],os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY|os.O_CREAT,0o600); "
                  "f=os.fdopen(fd,'wb'); f.write(data); f.flush(); os.fsync(f.fileno()); f.close()")
        remote(["/usr/bin/python3", "-IBS", "-c", script, path], data)
    else:
        with os.fdopen(os.open(path, os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())


def managed(site, code, directory, release, action, extra):
    open_window(release)
    python, openssl = (("/usr/bin/python3", NODEB_OPENSSL) if site == "nodeb"
                       else (sys.executable, MAC_OPENSSL))
    args = [python, "-B", code / "tls-inside.py", "--execute", "--release",
            json.dumps(release, separators=(",", ":")), "--openssl", openssl,
            "--directory", directory, action, *extra]
    if site == "nodeb":
        native = remote(args)
    else:
        native = subprocess.run(list(map(str, args)), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=45).stdout
    require(0 < len(native) <= PUBLIC_LIMIT, "TLS receipt missing")
    receipt = json.loads(native)
    require(receipt.get("generation") == GENERATION and receipt.get("change_ref") == CHANGE
            and receipt.get("go") == release["go"] and receipt.get("batch") == release["batch"]
            and receipt.get("operation") == action and receipt.get("exit") == 0, "TLS receipt binding")
    return receipt


def tls(release):
    batch, end = release["batch"], release["not_after"]
    require(int(time.time()) + 300 < end, "insufficient TLS lifetime")
    where = ROOT / batch
    where.mkdir(mode=0o700, exist_ok=True)
    put_json(where / "tls-attempt.json", {"generation": GENERATION, "change_ref": CHANGE,
                                          "batch": batch, "go": release["go"]})
    ca = where / (PREFIX + "-ca")
    mac = where / (PREFIX + "-transport")
    nodeb_base = REMOTE_ROOT / batch
    nodeb = nodeb_base / (PREFIX + "-transport")
    code = nodeb_base / "code"
    ca.mkdir(mode=0o700)
    mac.mkdir(mode=0o700)
    remote(["/usr/bin/mkdir", "-p", "-m", "700", REMOTE_ROOT])
    remote(["/usr/bin/mkdir", "-m", "700", nodeb_base])
    remote(["/usr/bin/mkdir", "-m", "700", code, nodeb])
    for name in SOURCE:
        put_public(code / name, (ROOT / name).read_bytes(), "nodeb")
    ca_receipt = managed("mac", ROOT, ca, release, "init-ca", ["--expires", str(end)])
    put_json(where / "tls-ca-public.json", {k: v for k, v in ca_receipt.items() if k != "result"}
             | {k: ca_receipt["result"][k] for k in ("ca_sha256", "not_before", "not_after")})
    dirs = {"mac": mac, "nodeb": nodeb}
    codes = {"mac": ROOT, "nodeb": code}
    for site in SITES:
        managed(site, codes[site], dirs[site], release, "init-site", ["--site", site])
        csr_path = dirs[site] / "request.pem"
        csr = remote(["/usr/bin/cat", csr_path]) if site == "nodeb" else csr_path.read_bytes()
        require(csr.startswith(b"-----BEGIN " + b"CERTIFICATE REQUEST-----\n")
                and csr.strip().endswith(b"-----END " + b"CERTIFICATE REQUEST-----") and len(csr) <= 16384,
                "CSR is not a bounded public object")
        put_public(ca / (site + ".csr"), csr, "mac")
    for site in SITES:
        signed = managed("mac", ROOT, ca, release, "issue",
                         ["--site", site, "--expires", str(end)])
        require(signed["site"] == site, "leaf signing site differs")
        for src, dest in ((site + ".pem", "leaf.pem"), ("ca.pem", "ca.pem")):
            data = (ca / src).read_bytes()
            require(data.startswith(b"-----BEGIN " + b"CERTIFICATE-----\n")
                    and data.strip().endswith(b"-----END " + b"CERTIFICATE-----") and len(data) <= 16384,
                    "certificate is not a bounded public object")
            put_public(dirs[site] / dest, data, site)
    reviews = {}
    for site in SITES:
        review = managed(site, codes[site], dirs[site], release, "review",
                         ["--site", site, "--ca-sha256", ca_receipt["result"]["ca_sha256"]])
        result = review["result"]
        require(review["site"] == site and result["leaf"]["dns"] == NAMES[site]
                and result["leaf"]["directory"] == str(dirs[site]) and result["leaf"]["not_after"] == end
                and result["key_pair"]["exit"] == 0, "host leaf receipt differs")
        put_json(where / f"tls-{site}-review.json", review)
        reviews[site] = result["leaf"]
    for field in ("leaf_sha256", "spki_sha256"):
        require(reviews["mac"][field] != reviews["nodeb"][field], "site TLS keys or leaves are shared")
    profiles = {}
    for site in SITES:
        directory = dirs[site]
        peer = PEER[site]
        profiles[site] = {"cert_file": str(directory / "leaf.pem"),
                          "key_file": str(directory / "leaf.key"),
                          "ca_file": str(directory / "ca.pem"),
                          "peer_name": NAMES[peer], "peer_sha256": reviews[peer]["leaf_sha256"]}
    put_json(where / "tls-pair.json", {"generation": GENERATION, "change_ref": CHANGE,
                                       "go": release["go"], "batch": batch, "port": 19641,
                                       "lanes": ["C", "S", "E"], "profiles": profiles,
                                       "leafs": reviews, "ca_sha256": ca_receipt["result"]["ca_sha256"],
                                       "not_after": end, "reviewed_at": int(time.time())})


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("preview", "tls-enroll"))
    cli.add_argument("--execute", action="store_true")
    cli.add_argument("--permit", type=Path)
    args = cli.parse_args()
    if args.action == "preview":
        print(json.dumps({"generation": GENERATION, "change_ref": CHANGE, "port": 19641,
                          "lanes": ["C", "S", "E"], "SAN": NAMES, "nodeb_state_root": str(REMOTE_ROOT),
                          "public_source_sha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                                   for name in SOURCE}}, indent=2))
        return
    require(args.execute and args.permit, "TLS enrollment needs --execute and a protected release")
    release = grant(args.permit, args.action)
    with single_operator("tls"):
        open_window(release)
        tls(release)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        sys.exit("protected production TLS operation closed")
