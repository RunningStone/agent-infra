"""Hash ten bounded stdin frames. The sandbox never sees a host pathname."""
import hashlib
import json
import struct
import sys

SIZE = 1 << 20
REASONS = {
    1: "missing_directory", 2: "missing_file", 3: "unsafe_path", 4: "not_regular_file",
    5: "unsafe_owner_or_mode", 6: "file_exceeds_1MiB", 7: "changed_during_read", 8: "read_error",
}


def read(size):
    raw = sys.stdin.buffer.read(size)
    if len(raw) != size:
        raise ValueError("truncated local frame")
    return raw


def main():
    output = []
    for number in range(1, 11):
        status, length = struct.unpack("!BI", read(5))
        name = f"publication-cfd-{number:02d}/publication.json"
        if status == 0 and length <= SIZE:
            output.append({"name": name, "bytes": length,
                           "sha256": hashlib.sha256(read(length)).hexdigest(), "reason": None})
        elif status in REASONS and length == 0:
            output.append({"name": name, "bytes": None, "sha256": None, "reason": REASONS[status]})
        else:
            raise ValueError("invalid local frame")
    if sys.stdin.buffer.read(1):
        raise ValueError("extra bytes after fixed inventory")
    summary = {"format": "@@NAMESPACE@@.publication-digests/1",
               "status": "incomplete" if any(x["reason"] for x in output) else "ok", "items": output}
    raw = (json.dumps(summary, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(raw) > 16384:
        raise ValueError("output exceeds fixed bound")
    sys.stdout.buffer.write(raw)


if __name__ == "__main__":
    main()
