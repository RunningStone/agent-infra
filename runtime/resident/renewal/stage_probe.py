"""Before any stage intent, ask the real NODEB account using a new, bounded SSH session."""
import os
import subprocess
import time

from long_notices import notice

QUERY=("/usr/bin/ssh","-oBatchMode=yes","-oStrictHostKeyChecking=yes","-oClearAllForwardings=yes",
       "-oConnectTimeout=4","-oControlMaster=no","-oControlPath=none","-T",
       "@@NODEB_SSH@@","/usr/bin/id -u")


def available(scope,where,trigger,until,stop,cancelled):
    # One probe per pass. Back in maintain(), always re-read STOP, previous, authority and intent.
    def guard():
        if cancelled() or os.path.lexists(stop) or any(os.path.lexists(where/k) for k in
                ("CANCEL-STAGE","stage-attempt.json","stage-ready.json","activation.json")):
            raise ValueError("stage cancelled, started or revoked")
    guard()
    began=time.time()
    end=min(trigger+300,until-314)
    if not trigger<=began<end:
        raise ValueError("NODEB login not confirmed in stage window")
    try:
        result=subprocess.run(QUERY,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=min(6,end-began))
    except subprocess.TimeoutExpired:
        reason="timeout"
    else:
        if result.returncode==0:
            guard()
            if result.stdout!=b"@@REMOTE_OPERATOR_UID@@\n" or time.time()>=end:
                raise ValueError("unexpected or late NODEB login reply")
            return True
        if result.stdout:
            raise ValueError("unexpected NODEB login status")
        reason="unavailable"
    notice(scope/("ssh-stage-"+where.name+".json"),"stage-login-wait",batch=where.name,
           reason=reason,deadline=end,retry_seconds=10,blocked="stage",site="nodeb")
    delay=min(end,began+10)-time.time()
    if delay>0:
        time.sleep(delay)
    if time.time()>=end:
        raise ValueError("NODEB login unavailable at stage deadline")
    return False


def early(scope,where,trigger,previous):
    """Advisory only. No intent, pause, permission or positive cache for the real stage.
    (the attempt asked for, when to ask again, whether the login worked or None if it was not asked)"""
    now=time.time()
    if now<trigger-600:
        return trigger,trigger-600,None
    if now>=trigger:
        return None
    if previous and previous[0]==trigger and now<previous[1]:
        return previous
    retry=min(trigger,now+60)
    # Keep the mandatory stage check on time, including after a late controller restart.
    if trigger-now<1:
        return trigger,trigger,None
    try:
        result=subprocess.run(QUERY,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,timeout=min(6,trigger-now))
        if result.returncode==0 and result.stdout==b"@@REMOTE_OPERATOR_UID@@\n":
            return trigger,retry,True
        reason="unconfirmed"
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        reason=type(exc).__name__
    try:
        notice(scope/("ssh-early-"+where.name+".json"),"stage-login-early-warning",
               site="nodeb",batch=where.name,reason=reason,stage_at=trigger,
               retry_at=retry,action="confirm NODEB login before staging")
    except (OSError,ValueError,RuntimeError):
        # A full log or a failed alert write must not close intake.
        pass
    return trigger,retry,False
