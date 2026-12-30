"""Local entry on @@REMOTE_NODE@@ for the watcher outside the seat. One JSON object on stdin, seat.json's content on stdout.
  lf_seat_cli.py want   {"task": "...", "ttl_s": 120, "version": N}     repeat every 30 s while there is work; N as in the copy of the switch
  lf_seat_cli.py done   {"task": "..."}
  lf_seat_cli.py status {}
Only a direct child of the main process of devslot-watch.service is answered. exit 0: read. exit 75: ask again."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lf_ipc as ipc

SOCKET = os.environ.get("LF_SEAT_FAKE_SOCKET") or "/run/user/%d/@@NAMESPACE@@-lf/seat/seat.sock" % os.getuid()


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("want", "done", "status"):
        raise ValueError("operation")
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096:
        raise ValueError("input size")
    sock = ipc.connect(SOCKET, 2)
    sock.settimeout(8)
    ipc.send(sock, dict(ipc.unpack(raw or b"{}"), op=sys.argv[1]))
    out = ipc.recv(sock, ipc.WIRE)[0]
    if out.get("event") == "denied":
        raise ValueError("denied")
    sys.stdout.buffer.write(ipc.pack(out))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as exc:
        sys.stderr.write("lf-seat: no usable answer ("+type(exc).__name__+")\n")
        sys.exit(75)
