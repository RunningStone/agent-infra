"""lf-site-v1 OP (or seat): the managed login's only entry. One JSON object on stdin, one on stdout, nothing on the command line.
exit 0: a business reply was printed (read its code). Any other exit, or no complete line: the outcome is unknown,
ask again with the same bytes. It holds no lock and keeps no state, so losing the login changes nothing at the site."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lf_ipc as ipc

SOCKET = os.environ.get("LF_SITE_FAKE_ADMIN") or "/run/user/%d/@@NAMESPACE@@-lf/admin/admin.sock" % os.getuid()


def main():
    if len(sys.argv) != 2:
        raise ValueError("lf-site-v1 OP")
    raw = sys.stdin.buffer.read(ipc.WIRE+1)
    if not 0 < len(raw) <= ipc.WIRE:
        raise ValueError("input size")
    packet = ipc.unpack(raw)
    if packet.get("op") != sys.argv[1]:
        raise ValueError("operation differs from the request")
    sock = ipc.connect(SOCKET, 2)
    sock.settimeout(12)
    ipc.send(sock, packet)
    reply = ipc.recv(sock, ipc.WIRE+16)[0]
    sys.stdout.buffer.write(ipc.pack(reply))
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.stderr.write("lf-site-v1: no usable answer ("+type(exc).__name__+")\n")
        sys.exit(75)
