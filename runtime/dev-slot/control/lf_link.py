"""A separate bounded resident SSH transport. No global ControlPath or additional login on mux failure."""
import os
import stat
import subprocess
import time
from lf_protocol import GEN, RUN,SHA,fields,same,digest,need,valid,exact,isint,Refused,Wait
from lf_transport import MAXIMUM,NORMAL
from lf_store import safe_root
from nodeb_login import LoginWait,PAUSE,dial

ADMIN_WINDOW = 24 * 60 * 60


class Mux:
    quiet=0                     # no new login before this moment while the owner has not approved one

    def __init__(self,installed,log,clock):
        from joint import ADMIN,SSH,MUX,HOST
        self.i,self.log,self.now=installed,log,clock
        self.bucket=ADMIN.parent/"lm"
        safe_root(self.bucket)
        self.command,self.mux,self.host=SSH,MUX,HOST
        need(SSH[-1]==HOST=="@@NODEB_SSH@@" and SSH[0]=="/usr/bin/ssh" and
             SSH.count(MUX)==1 and SSH.count("-oControlMaster=auto")==1 and
             {"-oBatchMode=yes","-oClearAllForwardings=yes","-oStrictHostKeyChecking=yes"}<=set(SSH),
             "wrong transport")
        self.reserve=self.refund=None

    def bind_budget(self,reserve,refund):
        need(callable(reserve) and callable(refund) and self.reserve is None,"duplicate budget")
        self.reserve,self.refund=reserve,refund
        return True

    def path(self,session,identity):
        safe_root(self.bucket)
        need(session=="lf-"+digest(identity) and fields(identity,dict(site="nodeb",generation=GEN)),
             "foreign session")
        socket=self.bucket/("d"+digest(identity)[:22])
        need(len(os.fsencode(socket))<88,"socket path too long")
        return socket

    def present(self,session,identity):
        """Asked before every debit, so a login that waits for the owner is neither tried nor counted too often."""
        live=self._live(session,identity)
        if not live and time.monotonic()<self.quiet:
            raise LoginWait
        return live

    def _live(self,session,identity):
        socket=self.path(session,identity)
        try:
            info=socket.lstat()
        except FileNotFoundError:
            return False
        need(stat.S_ISSOCK(info.st_mode) and info.st_nlink==1 and info.st_uid==os.getuid(),
             "foreign mux path")
        args=["/usr/bin/ssh","-oControlPath="+str(socket),"-O","check",self.host]
        return subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL,timeout=2).returncode==0

    def bound(self,session,identity):
        exact(identity,"site generation key")
        subject=identity["key"]
        exact(subject,"allocation_id contract_sha256")
        need(valid(subject["allocation_id"],RUN) and valid(subject["contract_sha256"],SHA),"missing run")
        return self.present(session,identity)

    def exchange(self,session,identity,argv,raw,seconds,debit):
        path=self.path(session,identity)
        cmd=[a if a!=self.mux else "-oControlPath="+str(path) for a in self.command]
        need(debit is None or isint(debit,1,128),"invalid debit")
        need(0<len(raw)<=16384 and isint(seconds,1,12),"unbounded call")
        began=time.monotonic()
        if debit is not None:
            # The login alone. Whoever took the debit gives it back on LoginWait: @@REMOTE_NODE@@ was asked nothing.
            try:
                dial(cmd,min(4,seconds))
            except LoginWait:
                self.quiet=time.monotonic()+PAUSE
                raise
        cmd[cmd.index("-oControlMaster=auto")]="-oControlMaster=no"
        cmd.insert(1,"-oProxyCommand=/usr/bin/false")
        try:
            result=subprocess.run([*cmd,*argv],input=raw,stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL,
                                  timeout=seconds-(time.monotonic()-began),check=True)
        except (OSError,subprocess.SubprocessError) as exc:
            raise TimeoutError("station reply not confirmed") from exc
        if not result.stdout or len(result.stdout)>16384 or not result.stdout.endswith(b"\n"):
            raise TimeoutError("station reply incomplete")
        return result.stdout

    def management(self,argv,raw,closing=False):
        # A different lifetime and a different control socket from any ticket or @@DEFAULT_TEAM@@ connection.
        route=dict(site="nodeb",generation=GEN)
        identity=dict(route,order=self.i.order["seat_order_sha256"],
                      change=self.i.order["change_id"])
        session="lf-"+digest(identity)
        debit=error=None
        with self.log.transaction() as db:
            log=db.setdefault("admin_budget",dict(identity=identity,count=0))
            if type(log) is not dict or not isint(log.get("count"),0,MAXIMUM):
                db["admin_blocked"]="budget_invalid"
                error=Refused("invalid management budget")
            elif not fields(log.get("identity"),route):
                db["admin_blocked"]="route_changed"
                error=Refused("changed site route")
            else:
                # An installation changes the management socket, while the site's login count follows the route.
                if not same(log["identity"],identity):
                    log["identity"]=identity
                now=self.now()
                start=log.get("window_started_at",log.get("at"))
                # An old at is the last debit. Use it conservatively. A backwards clock
                # anchors a full new window at now with the same count.
                if not isint(start,1,now):
                    start=now
                elif now-start>=ADMIN_WINDOW:
                    start=now
                    log["count"]=0
                log["window_started_at"]=start
                master=self.present(session,identity)
                if not master:
                    if log["count"]>=(MAXIMUM if closing else NORMAL):
                        db["admin_blocked"]="budget_exhausted"
                        error=Wait("management budget exhausted")
                    else:
                        debit=log["count"]+1
                        log.update(count=debit,at=now)
                if error is None and (master or not closing or log["count"]<NORMAL or
                                      db.get("admin_blocked")!="budget_exhausted"):
                    db.pop("admin_blocked",None)
        # Persist the specific rejection before returning it to the driver.
        if error is not None:
            raise error
        try:
            return self.exchange(session,identity,argv,raw,8,debit)
        except LoginWait:
            if debit is not None:
                with self.log.transaction() as db:
                    log=db["admin_budget"]
                    if fields(log,dict(identity=identity,window_started_at=start,count=debit,at=now)):
                        log["count"]=debit-1
            raise
