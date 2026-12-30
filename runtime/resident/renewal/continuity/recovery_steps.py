"""A single bounded retry for operations that can reconcile their prior writes."""
import subprocess
import time


ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError,
          subprocess.SubprocessError)


class RemoteFailure(ValueError):
    def __init__(self, action, site, reason):
        super().__init__(f"{action}/{site}: {reason}")
        self.action, self.site, self.reason = action, site, reason


def classify(error):
    if isinstance(error, RemoteFailure):
        return error.reason
    if isinstance(error, subprocess.TimeoutExpired):
        return "client-timeout"
    if isinstance(error, subprocess.CalledProcessError):
        return "remote-command-error"
    return type(error).__name__


def evidence(error):
    result = {"cause": classify(error)}
    if not isinstance(error, (RemoteFailure, subprocess.SubprocessError)):
        result["message"] = str(error)[:300]
    if isinstance(error, RemoteFailure) and getattr(error, "states", None):
        result["states"] = error.states
    return result


class Steps:
    def __init__(self, until, record):
        self.until = until
        self.record = record
        self.retried = False

    def call(self, name, operation, *, replay=False, reserve=25):
        if time.time() >= self.until:
            raise ValueError("rotation step deadline")
        try:
            return operation()
        except ERRORS as error:
            self.record("step-failed-" + name, evidence(error))
            if not replay or self.retried or time.time() + reserve >= self.until:
                raise
            self.retried = True
            self.record("step-retry", {"operation": name, "cause": classify(error)})
        try:
            return operation()
        except ERRORS as error:
            self.record("step-retry-failed", {"operation": name, **evidence(error)})
            raise
