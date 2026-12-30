"""Mac side. The same names as lf_nodeb.Endpoint and lf_route_v1.Route, spoken over the managed login.
call(op, raw) -> bytes is supplied by the controller's own transport; nothing here logs in or retries."""
from lf_policy import ep_gate
from lf_protocol import Refused, Wait, decode, digest, encode, fields, key, need, response


class SiteClient:
    def __init__(self, call):
        self.call = call

    def ask(self, op, c=None, **body):
        if op=="seat" and c is not None:
            need(type(c) is dict and not body, "ambiguous seat request")
            body,c=c,None
        scope = None if c is None else key(c)
        packet = dict(v=1, op=op, key=scope, body=body, id="lf-"+digest([op, scope, body]))
        raw = self.call(op, encode(packet))
        try:
            code, out = response(packet, decode(raw))
        except Refused:
            raise
        except (UnicodeError, ValueError, TypeError) as exc:
            raise TimeoutError("station reply unconfirmed") from exc
        if code == "OK":
            return out
        raise (Wait if code == "BUSY" else Refused)(out.get("why", code) if code != "STALE" else "STALE")

    def revision(self, c):
        return self.ask("revision", c)["revision"]

    def arm_status(self, c):
        return self.ask("arm_status", c)

    def verify_all_gates(self, c, expected):
        need(expected == ep_gate(), "use readback for an open matcher")
        return self.ask("readback", c, expected="closed")["confirmed"]

    def readback(self, c, held, release):
        return self.ask("readback", c, expected=dict(held=held, release=release))["confirmed"]

    def change_matcher(self, c, held, release, cold, image):
        need(cold == ep_gate() and image == ep_gate(c, held, release), "matcher image")
        return self.ask("open_matcher", c, held=held, release=release)

    def seal_matcher(self, c, running, cold):
        need(cold == ep_gate(), "bad closed image")
        return self.ask("close_matcher", c, running=running)

    def owner_verified(self, c, running):
        return self.ask("owner", c, running=running)["confirmed"]

    def evidence(self, c):
        return self.ask("evidence", c)

    def retirement(self, c, history_sha256, manifest_sha256, job):
        return self.ask("retirement", c, history_sha256=history_sha256, manifest_sha256=manifest_sha256, job=job)
