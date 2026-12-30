#!/usr/bin/env python3
"""Run this only as the authorized isolated TLS manager or verifier."""

import argparse
import hashlib
import json
import os
import re
import secrets
import ssl
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from contract import CHANGE, GENERATION, MAX_TTL, NAMES, SITES
from rotation_policy import STAGE_AUTHORITY, RENEWAL_BATCH
from types import SimpleNamespace


def dns(site):
    return NAMES[site]


PROFILE = Path(__file__).resolve().with_name("openssl-profile.cnf")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"}
PEM_CERT = re.compile(rb"-----BEGIN " + rb"CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END " + rb"CERTIFICATE-----\n?")


def check(condition):
    if not condition:
        raise ValueError("managed TLS validation closed")


def managed_directory(value, name):
    path = Path(value)
    check(path.is_absolute() and path.name == name and path.resolve(strict=True) == path)
    for parent in (*path.parents, path):
        info = parent.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid in {0, os.geteuid()}
              and info.st_mode & 0o022 == 0)
    info = path.lstat()
    check(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
    return path


def file_check(path, secret=False):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
          and 0 < info.st_size <= 16384 and info.st_mode & (0o077 if secret else 0o022) == 0)


def create(path, content=b""):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())


def bind(directory, go, role):
    create(directory / "generation.json",
           (json.dumps({"generation": GENERATION, "go": go, "role": role}) + "\n").encode())


def check_binding(directory, go, role):
    marker = directory / "generation.json"
    file_check(marker, secret=True)
    check(json.loads(marker.read_bytes()) == {"generation": GENERATION, "go": go, "role": role})


def openssl(yes_path, action, args, evidence, data=None, public_output=True):
    started = int(time.time())
    with subprocess.Popen([yes_path, action, *map(str, args)], env=ENV,
                          stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                          stdout=subprocess.PIPE if public_output else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            output, _ = child.communicate(data, timeout=12)
        except subprocess.TimeoutExpired:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.wait()
            raise ValueError("managed TLS operation timed out") from None
        evidence.append({
            "operation": action,
            "pid": child.pid,
            "exit": child.returncode,
            "started": started,
            "finished": int(time.time()),
            "public_output_sha256": hashlib.sha256(output).hexdigest() if output is not None else None,
        })
        check(child.returncode == 0)
        return output


def ssl_tool(path, evidence, needs_exact_dates):
    check(Path(path).is_absolute())
    version = openssl(path, "version", [], evidence)
    version = re.match(rb"OpenSSL 3\.(\d+)\.", version)
    check(version and (not needs_exact_dates or int(version.group(1)) >= 5))


def date_string(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y%m%d%H%M%SZ")


def dates(run, path):
    output = run("x509", ["-in", path, "-noout", "-dates"]).decode("ascii").splitlines()
    check(len(output) == 2 and output[0].startswith("notBefore=") and output[1].startswith("notAfter="))
    return tuple(int(datetime.strptime(line.split("=", 1)[1], "%b %d %H:%M:%S %Y GMT")
                     .replace(tzinfo=timezone.utc).timestamp()) for line in output)


def key(run, path):
    create(path)
    run("genpkey", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path],
        public_output=False)
    file_check(path, secret=True)


def init_ca(run, directory, args, now):
    check(now + 245 <= args.expires <= min(now + MAX_TTL, CREDENTIAL_END))
    check(not any(directory.iterdir()))
    bind(directory, args.go, "ca")
    private = directory / "ca.key"
    ca = directory / "ca.pem"
    key(run, private)
    create(ca)
    run("req", ["-x509", "-new", "-config", PROFILE, "-extensions", "root",
                "-key", private, "-subj", f"/CN=@@CERT_PREFIX@@-{GENERATION}-transport-root",
                "-not_before", date_string(now), "-not_after", date_string(args.expires), "-out", ca],
        public_output=False)
    return {"ca_file": str(ca), "ca_sha256": sha_certificate(ca),
            "not_before": now, "not_after": args.expires}


def init_site(run, directory, args):
    check(not any(directory.iterdir()))
    bind(directory, args.go, args.site)
    private = directory / "leaf.key"
    request = directory / "request.pem"
    key(run, private)
    create(request)
    run("req", ["-new", "-config", PROFILE, "-key", private, "-subj", f"/CN={dns(args.site)}",
                "-out", request], public_output=False)
    return {"csr_file": str(request)}


def public_key(run, path, fmt):
    output = run(fmt, ["-in", path, "-noout", "-pubkey"])
    return hashlib.sha256(run("pkey", ["-pubin", "-outform", "DER"], data=output)).hexdigest()


def issue(run, directory, args, now):
    check_binding(directory, args.go, "ca")
    ca = directory / "ca.pem"
    private = directory / "ca.key"
    file_check(ca)
    file_check(private, secret=True)
    valid_from, valid_until = dates(run, ca)
    check(valid_from <= now and now + 245 <= args.expires <= valid_until <= CREDENTIAL_END
          and valid_until - valid_from <= MAX_TTL)
    request = {site: directory / f"{site}.csr" for site in SITES}
    for site, csr in request.items():
        file_check(csr)
        run("req", ["-in", csr, "-verify", "-noout"])
        subject = run("req", ["-in", csr, "-noout", "-subject", "-nameopt", "RFC2253"])
        check(subject.strip() == f"subject=CN={dns(site)}".encode("ascii"))
    check(public_key(run, request["mac"], "req") != public_key(run, request["nodeb"], "req"))
    result = directory / f"{args.site}.pem"
    create(result)
    run("x509", ["-req", "-in", request[args.site], "-CA", ca, "-CAkey", private,
                 "-set_serial", f"0x{secrets.token_hex(16)}", "-extfile", PROFILE,
                 "-extensions", args.site, "-copy_extensions", "none",
                 "-not_before", date_string(now), "-not_after", date_string(args.expires),
                 "-out", result], public_output=False)
    return {"leaf_file": str(result)}


def sha_certificate(path):
    raw = path.read_bytes()
    check(PEM_CERT.fullmatch(raw) is not None)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(raw.decode("ascii"))).hexdigest()


def extension(run, path, name):
    output = run("x509", ["-in", path, "-noout", "-ext", name]).decode("ascii").splitlines()
    check(len(output) == 2)
    return output[1].strip()


def review(run, directory, args, now):
    check_binding(directory, args.go, args.site)
    ca, leaf, private = (directory / name for name in ("ca.pem", "leaf.pem", "leaf.key"))
    file_check(ca)
    file_check(leaf)
    file_check(private, secret=True)
    ca_sha = sha_certificate(ca)
    check(ca_sha == args.ca_sha256)
    subject = run("x509", ["-in", ca, "-noout", "-subject", "-nameopt", "RFC2253"])
    check(subject.strip() == f"subject=CN=@@CERT_PREFIX@@-{GENERATION}-transport-root".encode("ascii"))
    check(extension(run, ca, "basicConstraints") == "CA:TRUE, pathlen:0")
    check(extension(run, leaf, "basicConstraints") == "CA:FALSE")
    check(extension(run, leaf, "subjectAltName") == f"DNS:{dns(args.site)}")
    ekus = extension(run, leaf, "extendedKeyUsage").split(", ")
    check(len(ekus) == 2 and set(ekus) == {"TLS Web Server Authentication", "TLS Web Client Authentication"})
    strict = ["-x509_strict", "-verify_depth", "0", "-trusted", ca]
    run("verify", [*strict, "-check_ss_sig", ca])
    run("verify", [*strict, "-purpose", "sslserver", "-verify_hostname", dns(args.site), leaf])
    run("verify", [*strict, "-purpose", "sslclient", leaf])
    ca_from, ca_until = dates(run, ca)
    leaf_from, leaf_until = dates(run, leaf)
    check(WINDOW_START <= ca_from <= leaf_from <= now < leaf_until <= ca_until <= CREDENTIAL_END
          and ca_until - ca_from <= MAX_TTL and leaf_until - leaf_from <= MAX_TTL)
    started = int(time.time())
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(leaf), str(private), password=b"")
    return {
        "key_pair": {"pid": os.getpid(), "started": started, "finished": int(time.time()), "exit": 0},
        "ca": {"sha256": ca_sha, "not_before": ca_from, "not_after": ca_until},
        "leaf": {"dns": dns(args.site), "leaf_sha256": sha_certificate(leaf),
                 "spki_sha256": public_key(run, leaf, "x509"), "directory": str(directory),
                 "not_before": leaf_from, "not_after": leaf_until},
    }


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--release", required=True)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--directory", required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("init-ca").add_argument("--expires", required=True, type=int)
    commands.add_parser("init-site").add_argument("--site", required=True, choices=SITES)
    issuer = commands.add_parser("issue")
    issuer.add_argument("--site", required=True, choices=SITES)
    issuer.add_argument("--expires", required=True, type=int)
    verifier = commands.add_parser("review")
    verifier.add_argument("--site", required=True, choices=SITES)
    verifier.add_argument("--ca-sha256", required=True)
    args = parser.parse_args()
    try:
        release = json.loads(args.release, object_hook=lambda d: SimpleNamespace(**d))
        now = int(time.time())
        global CREDENTIAL_END, WINDOW_START
        CREDENTIAL_END, WINDOW_START = release.not_after, release.not_before
        check(args.execute and release.generation == GENERATION and release.change_ref == CHANGE
              and (re.fullmatch(r"msg_[0-9a-f]{12}", release.go) and release.go != CHANGE
                   or release.go == STAGE_AUTHORITY and release.batch == RENEWAL_BATCH
                   and release.actions == ["tls-enroll"])
              and WINDOW_START <= now < release.stop_actions <= CREDENTIAL_END - 120
              and 0 < CREDENTIAL_END - WINDOW_START <= MAX_TTL and "tls-enroll" in release.actions)
        check(re.fullmatch(r"b[0-9]{6,12}", release.batch))
        args.go = release.go
        check(release.batch in Path(args.directory).parts)
        root_action = args.action in {"init-ca", "issue"}
        check(os.geteuid() != 0)
        name = f"@@CERT_PREFIX@@-{GENERATION}-" + ("ca" if root_action else "transport")
        directory = managed_directory(args.directory, name)
        evidence = []
        ssl_tool(args.openssl, evidence, needs_exact_dates=root_action)

        def run(action, flags, **kwargs):
            return openssl(args.openssl, action, flags, evidence, **kwargs)

        if args.action == "init-ca":
            result = init_ca(run, directory, args, now)
        elif args.action == "init-site":
            result = init_site(run, directory, args)
        elif args.action == "issue":
            result = issue(run, directory, args, now)
        else:
            result = review(run, directory, args, now)
        print(json.dumps({"generation": GENERATION, "go": args.go, "change_ref": CHANGE, "batch": release.batch, "operation": args.action,
                          "site": getattr(args, "site", "ca"), "pid": os.getpid(), "exit": 0,
                          "started": now, "finished": int(time.time()),
                          "result": result, "native_evidence": evidence}, indent=2))
    except (OSError, ValueError, TypeError, AttributeError, UnicodeError, ssl.SSLError, RecursionError):
        print("managed TLS closed; no sensitive diagnostic printed", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
