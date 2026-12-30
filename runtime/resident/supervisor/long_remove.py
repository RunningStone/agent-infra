"""Conditional native removal only. Same-job retirement is still based on history and site custody."""
import os
import re
import subprocess
import time

import long_carry as c
import long_rpc
from coexist import LONG, need, matches
from joint import ADMIN
from long_policy import pred
from long_ticket import digest
from protected_io import save


def send(sup,t,base,row,go=None,*,_retry=None):
    starts=row["numjobstarts"]
    need(sup.admission_open() and c.claim()==(t,base) and matches(row,t.signature) and
         not row.get("remotehost") and not os.path.lexists(base/"remove-reply.json")
         and not os.path.lexists(base/"remove-retry.json")
         and (not os.path.lexists(base/"remove-intent.json") if _retry is None
              else c.file(base/"remove-intent.json")==_retry),"uncertain removal")
    if go is None:
        need(type(starts) is int and starts==0 and row["jobstatus"] in (1,5) and
             not row.get("lastremotehost") and time.time()>=t.cutoff,"not an expired, unstarted job")
        c.abandoned(t,c.file(base/"abandoned.json"))
        evidence=c.file(base/"abandoned.json")
        need(evidence["phase"]=="gone" and evidence["transfer_pending"] is False
             and evidence["result"]["starts"]==0,"possible transfer or different start count")
        reason="expired-unused"
    else:
        need(re.fullmatch("msg_[0-9a-f]{12}",go) and matches(row,dict(numjobstarts=1,jobstatus=5,lastremotehost=LONG)),
             "only a named post-start Held job")
        reason="held-after-start"
        permit=c.file(c.ROOT/"authority/approvals"/t.run/"remove.json")
        need(permit==dict(**c.identity(t),go=go,reason=reason),"no same-job removal order")
        expired=time.time()>=t.cutoff
        final=long_rpc.request("settle" if expired else "terminal",
              {**c.identity(t),**({"starts":1} if expired else {})})
        need(matches(final,{**c.identity(t),"phase":"gone","writer_gone":True,"loaded_closed":True,
             "transfer_pending":False,"restart_blocked":True}) and matches(final["result"],c.identity(t)),
             "writer or transfer still present")
    c.station(sup,{("Unclaimed","Idle")})
    same={**t.signature,"jobstatus":row["jobstatus"],"numjobstarts":starts}
    where=pred(same)+" && isUndefined(RemoteHost)"
    where+=" && "+(pred({"LastRemoteHost":LONG}) if starts else "isUndefined(LastRemoteHost)")
    from peers import own
    live,_=own(sup,t)
    need(len(live)==1 and matches(live[0],same) and not live[0].get("remotehost")
         and live[0].get("lastremotehost")==row.get("lastremotehost")
         and sup.admission_open() and c.claim()==(t,base),"claim changed")
    intent=dict(**c.identity(t),go=go,reason=reason,condition=digest(where.encode()))
    if _retry is not None:
        need(matches(_retry,intent),"removal condition changed")
    record=dict(**intent,at=int(time.time()))
    save(base/("remove-intent.json" if _retry is None else "remove-retry.json"),record)
    try:
        result=subprocess.run([*sup.submit_exec,"/usr/bin/condor_rm","-constraint",where],
                              stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              timeout=10,check=True)
    except subprocess.TimeoutExpired:
        if _retry is not None:
            raise
        # Same lock, verified exit of the timed-out local process. Re-check authority, custody,
        # slot and the exact live row. A missing or changed row cannot trigger a second command.
        live=[item for item in sup.queue() if item["globaljobid"]==t.job]
        if not live:
            return dict(job=t.job,phase="verify-history",retry=False)
        need(len(live)==1 and matches(live[0],same),"queue changed after removal timeout")
        return send(sup,t,base,live[0],go,_retry=record)
    save(base/"remove-reply.json",dict(**c.identity(t),sha256=digest(result.stdout)))
    return dict(job=t.job,phase="verify-history",retry=False)
