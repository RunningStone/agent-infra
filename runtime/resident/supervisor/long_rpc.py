"""Transport restricted to the fixed NODEB site module. One management socket and count per Run."""
import fcntl
import os
import stat
import subprocess
import time
from pathlib import Path

import dev_hooks as dev
from coexist import GEN, need, matches
from joint import ADMIN, HOST, LOGINS, WATCH_LOGINS, SSH, decode, directory, encoded
from order_model import SHA, shaped, RUN
from long_carry import ROOT
from nodeb_login import LoginWait, PAUSE, dial

SITE="@@NODEB_HOME@@/@@RESIDENT_DOTDIR@@/"+GEN+"/eval-long/code/long_site.py"
VERBS={"check","arm","close","start","observe","terminal","abandon","returned"}
quiet=0                        # no new login before this moment while the owner has not approved one


class Waiting(dev.Deferred):
    """NODEB has no room for this ticket now and wrote nothing for it. It is not used up; the same job is asked for again until its cutoff."""
    def __init__(self, gaps):
        super().__init__(("waiting for NODEB: "+", ".join(gaps))[:300])
        self.gaps=list(gaps)


def room(answer, done=None):
    """Whatever NODEB names as a gap is waited for, all of them alike. An order counts as not carried out only if the answer says so."""
    if answer.get("gaps") and (done is None or answer.get(done) is False):
        raise Waiting(answer["gaps"])


def debit(path, limit):
    fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1
             and stat.S_IMODE(info.st_mode)==0o600 and info.st_size<limit,"login limit or ledger")
        need(os.write(fd,b".")==1,"login not counted")
        os.fsync(fd)
    finally:
        os.close(fd)


def refund(path):
    # Only after LoginWait: that login never passed. Left debited if anything is in the way.
    try:
        fd=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            size=os.fstat(fd).st_size
            if size:
                os.ftruncate(fd,size-1)
                os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def connect(run, contract, limit=WATCH_LOGINS):
    """The mux of this Run, logged in. The login is tried and counted alone, before any verb is sent.
    LoginWait: the owner has not approved it, it is not counted and NODEB was asked nothing."""
    global quiet
    need(shaped(run,RUN) and shaped(contract,SHA),"invalid site RPC")
    bucket=directory(directory(ROOT/"connections")/run)
    socket=str(directory(ADMIN.parent/"lm")/contract[:16])
    need(len(os.fsencode(socket))<88,"mux path too long")
    mux="-oControlPath="+socket
    command=[mux if arg.startswith("-oControlPath=") else arg for arg in SSH]
    need(command.count(mux)==1 and command[-1]==HOST,"unreviewed login transport")
    if subprocess.run(["/usr/bin/ssh",mux,"-O","check",HOST],stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3).returncode:
        if time.monotonic()<quiet:
            raise LoginWait
        debit(bucket/"logins",limit)
        try:
            dial(command)
        except LoginWait:
            refund(bucket/"logins")
            quiet=time.monotonic()+PAUSE
            raise
    # A master might exit before exec. A mux-only command may fail, never dial a second
    # connection without a debit. No retry of the operation in this module.
    command=[arg if arg!="-oControlMaster=auto" else "-oControlMaster=no" for arg in command]
    command.insert(1,"-oProxyCommand=/usr/bin/false")
    return command


def forecast(run, seconds):
    # A mux check every 23 seconds, ControlPersist=75. Budget a reconnect
    # every 30 minutes (normal interval ~40 min), plus initial preflights.
    need(shaped(run,RUN) and type(seconds) is int and 0<seconds<=90000,"invalid login horizon")
    ledger=directory(directory(ROOT/"connections")/run)/"logins"
    info=ledger.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1
         and stat.S_IMODE(info.st_mode)==0o600,"invalid login ledger")
    planned=6+(seconds+1799)//1800
    need(info.st_size+planned<=WATCH_LOGINS and WATCH_LOGINS+32<=LOGINS,
         "insufficient observation or handback login reserve")
    return dict(used=info.st_size,planned=planned,watch=WATCH_LOGINS,limit=LOGINS)


def request(action, payload, timeout=12):
    terminal=action=="settle"
    if terminal:
        action="abandon"
    run=payload["run"]
    need(action in VERBS and shaped(run,RUN) and shaped(payload["contract"],SHA)
         and 0 < timeout <= 20 and payload["generation"]==GEN,"invalid site RPC")
    raw=encoded(payload)
    need(0<len(raw)<=16384,"bounded RPC")
    began=time.monotonic()
    command=connect(run,payload["contract"],LOGINS if terminal or action in ("close","terminal","returned") else WATCH_LOGINS)
    result=subprocess.run([*command,"/usr/bin/python3","-IBS",SITE,action],input=raw,
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=timeout-(time.monotonic()-began),check=True)
    need(0<len(result.stdout)<=32768,"unbounded NODEB answer")
    reply=decode(result.stdout)
    expected={k:payload[k] for k in ("generation","run","contract","job") if k in payload}
    need(matches(reply,expected),"another NODEB ticket")
    if action in ("check","arm","start") and reply.get("seat_wait"):
        import peers
        peers.seat_notice("long",run,reply)
    return reply
