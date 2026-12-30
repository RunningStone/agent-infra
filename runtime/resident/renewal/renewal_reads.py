"""A per-cut allowance for a single extra native read, sharing the cut's two clocks."""
import time


class Budget:
    def __init__(self, until, note, *, clock=time):
        self.clock = clock
        self.used = False
        self.settle_left = 45
        self.note = note
        self.until = until
        self.monotonic_end = clock.monotonic() + max(0, until-clock.time())

    def remaining(self):
        return min(self.until-self.clock.time(), self.monotonic_end-self.clock.monotonic())

    def read(self, tool, once, seconds=4):
        if tool not in ("condor_q", "condor_status"):
            raise ValueError("only read-only queue and slot queries")
        for attempt in (1, 2):
            limit = min(seconds, self.remaining()-1)  # reap child and discard any late answer
            if limit <= 0:
                raise TimeoutError("no renewal query time left")
            try:
                data = once(limit)
            except ValueError as exc:
                if str(exc) != "native query timeout" or getattr(exc,"can_retry",False) is not True:
                    raise
                # Preserve the controller's compensation budget. No retry around a cut or a release.
                if self.used or self.remaining() <= 25 + seconds + 1:
                    raise
                self.used = True
                self.note({"tool": tool, "at": int(self.clock.time()), "cause": "query-timeout",
                           "remaining": int(self.remaining())})
                if self.remaining() <= 25 + seconds + 1:
                    raise
                continue
            if self.remaining() <= 0:
                raise TimeoutError("late native read")
            return data
