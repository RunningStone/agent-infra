"""Durable first-event log plus the LaunchAgent error stream. No business payload."""
import json
import os
import sys
import time
from protected_io import save


def notice(path,kind,**values):
    target=path.with_name(path.stem+"-alert.json")
    if os.path.lexists(target):
        return
    event=dict(event=kind,source=path.name,scope=path.parent.name,at=int(time.time()),**values)
    try:
        save(target,event)
    except FileExistsError:
        return  # another check has already published this Run's first event
    except OSError as error:
        print("@@NAMESPACE_UPPER@@_ALERT log failed "+type(error).__name__,file=sys.stderr,flush=True)
    print("@@NAMESPACE_UPPER@@_ALERT "+json.dumps(event,sort_keys=True),file=sys.stderr,flush=True)
