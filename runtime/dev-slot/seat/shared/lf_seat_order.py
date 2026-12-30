"""The seat's installation order, the same bytes on both machines. The digest in lf_seat_pin.py makes it approved.
Mac: next to this file. @@REMOTE_NODE@@: lf-site/authority/seat-order.json. Mode 0400."""
from pathlib import Path

from lf_protocol import SHA, decode, digest, exact, isint, need, valid

WORK = "@@NAMESPACE@@-dev-seat"
RUNNER = "dev-seat-nodeb"
PROVIDER = "@@NAMESPACE@@-seat"
WANT_S = 120                    # an opening request that is not repeated ends by itself
IDLE_S = 1800
ACCEPT_S = 14400                # after this no new task; 55 minutes to finish
LAST_S = 17700                  # after this the script is told to stop; the ticket itself ends at 18000
CLOSE_S = 600                   # an ordered closing never waits longer
FLOOR_MIB = 40960               # @@REMOTE_NODE@@ memory left for everybody else
HARD_FLOOR_MIB = 24576          # below this one there are no ten minutes left to wait
LOW_S = 60                      # below that floor for so long: give way, whoever uses it
STALE_S = 60                    # a status older than this says nothing about being idle


def load(path, pin):
    raw = Path(path).read_bytes()
    need(valid(pin, SHA) and digest(raw) == pin, "seat order is not the approved one")
    o = decode(raw)
    exact(o, "schema go rollback_go order_from order_until script script_sha256 manifest manifest_sha256 home env network allow")
    need(o["schema"] == "@@NAMESPACE@@.lf-seat-order/1" and valid(o["go"]) and valid(o["rollback_go"]) and o["go"] != o["rollback_go"]
         and isint(o["order_from"], 1) and isint(o["order_until"], o["order_from"]+1)
         and valid(o["script_sha256"], SHA) and valid(o["manifest_sha256"], SHA)
         and o["network"] in ("NARROW", "HOST"), "seat order content")
    need(type(o["env"]) is dict and all(type(v) is str for v in o["env"].values())
         and type(o["allow"]) is list and 1 <= len(o["allow"]) <= 8
         and all(type(a) is list and len(a) == 2 and type(a[0]) is str and isint(a[1], 1, 65535) for a in o["allow"]), "seat order lists")
    return o


def sealed(o):
    """The script and its manifest as approved; the script checks its other files against that manifest itself."""
    for name in ("script", "manifest"):
        path = Path(o[name])
        need(path.is_absolute() and path.resolve(strict=True) == path and digest(path.read_bytes()) == o[name+"_sha256"], "changed seat "+name)
    return o["script"]
