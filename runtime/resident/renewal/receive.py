#!/usr/bin/python3 -IBS
"""Receive the original named A2 result after exact resident terminal receipt."""
from hashlib import sha256
import os
import selectors
from pathlib import Path
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from coexist import RETURN_SECONDS, GLOBAL, need
from custody import MAX_BYTES, MAX_FILES, relative
from joint import SSH, SITE, STATE, approved, decode, encoded, login, pinned, put, syncdir


def receive(run, target):
    _, scope = approved(run)
    where = STATE/run
    expected = decode(pinned(where/"result-receipt.json", 32768))
    destination = target.resolve(strict=True)
    st = destination.stat()
    need(destination == target and st.st_uid == os.getuid() and st.st_mode & 0o077 == 0
         and not (destination/run).exists() and GLOBAL.fullmatch(expected["global_job_id"]),
         "distinct operator-owned result destination")
    result = destination/run
    result.mkdir(mode=0o700)
    syncdir(destination)
    terminal = expected["terminal"]
    limit = deadline(where)
    login(run)
    process = subprocess.Popen([*SSH, "/usr/bin/python3", "-IBS", SITE, "archive"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               close_fds=True)
    try:
        process.stdin.write(encoded({"scope":scope, "global_job_id":expected["global_job_id"]}))
        process.stdin.close()
        with selectors.DefaultSelector() as sel:
            sel.register(process.stdout, selectors.EVENT_READ)
            receive_stream(BoundedRead(process.stdout.fileno(), sel, limit), result, terminal, limit)
        need(process.wait(timeout=max(.1, limit-time.time())) == 0, "NODEB archive endpoint failed")
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=.5)
            except subprocess.TimeoutExpired:
                pass
    put(result/"received.json", {"run_id":run,"global_job_id":expected["global_job_id"],
                               "manifest_sha256":terminal["result_sha256"],"received_at":int(time.time())})
    return result


def deadline(where):
    intent = decode(pinned(where/"native-held.json"))
    ticket = intent["ticket"]
    now = int(time.time())
    end = min(ticket["opens"]+RETURN_SECONDS,ticket["locator_until"])
    need(now < end,"result receipt window closed")
    return end


class BoundedRead:
    def __init__(self, fd, selector, end):
        self.fd = fd
        self.selector = selector
        self.monotonic_end = time.monotonic() + max(0, end-time.time())
        self.end = end

    def read(self, size):
        remaining = min(self.end-time.time(), self.monotonic_end-time.monotonic())
        need(remaining > 0 and self.selector.select(remaining), "original return stream elapsed")
        return os.read(self.fd, size)


def receive_stream(stream, root, terminal, limit):
    with tarfile.open(fileobj=stream, mode="r|", errorlevel=2) as package:
        first = package.next()
        need(first is not None and first.isfile() and first.name == "manifest.json" and
             0 < first.size <= 1_048_576, "bounded original result manifest required")
        buffer = package.extractfile(first).read(first.size+1)
        need(sha256(buffer).hexdigest() == terminal["result_sha256"], "original manifest digest")
        manifest = decode(buffer)
        need(manifest["global_job_id"] == terminal["global_job_id"] and manifest["run_id"] == terminal["run_id"]
             and manifest["invocation_id"] == terminal["invocation_id"] and
             manifest["result_bytes"] == terminal["result_bytes"], "same native and writer identity")
        desired = {row["path"]: row for row in manifest["files"]}
        need(len(desired) == len(manifest["files"]) <= MAX_FILES and
             sum(row["size"] for row in desired.values()) == manifest["result_bytes"] <= MAX_BYTES,
             "original sealed result count and bytes")
        put(root/"manifest.json", manifest)
        for item in iter(package.next, None):
            need(time.time() < limit and item.isfile() and item.name.startswith("result/"),
                 "archive member or receipt time invalid")
            name = item.name.removeprefix("result/")
            row = desired.pop(name, None)
            need(row is not None and item.size == row["size"], "unapproved or duplicate result path")
            out = root.joinpath("result",*relative(name))
            out.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            digest = sha256()
            inbound = package.extractfile(item)
            remaining = item.size
            with os.fdopen(os.open(out,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o400),"wb") as saved:
                while remaining:
                    need(time.time() < limit, "original return deadline")
                    block = inbound.read(min(remaining,1024*1024))
                    need(block, "truncated native result")
                    saved.write(block)
                    digest.update(block)
                    remaining -= len(block)
                saved.flush()
                os.fsync(saved.fileno())
            need(digest.hexdigest() == row["sha256"], "received original result digest")
            syncdir(out.parent)
        need(not desired, "original result incomplete")


if __name__ == "__main__":
    need(len(sys.argv) == 3, "usage: receive.py RUN EXISTING_PROTECTED_ABSOLUTE_DIRECTORY")
    os.umask(0o077)
    print(receive(sys.argv[1], Path(sys.argv[2])))
