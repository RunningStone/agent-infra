"""Review the actual Submit identity and switch only the per-job HOLD exception.
Run inside the original queue lock. The post-A2 short baseline includes the installed duration ceiling.
"""
import dev_hooks as dev
import os
import subprocess
import time
from pathlib import Path

from coexist import matches, need
from joint import ADMIN, encoded, pinned
from long_carry import HELD, identity, file
from long_ticket import digest
from long_policy import hold
from protected_io import save
from long_short import cut
from long_short.short_policy import current_short


def own(record):
    """What a receipt says of the ticket itself. Without a seat the whole policy was the @@DEFAULT_TEAM@@ component."""
    sides={"eval_"+side:record.get("eval_"+side,record[side]) for side in ("before","after")}
    return {**{k:v for k,v in record.items() if k not in ("before","after")},**sides}


class Limits:
    def __init__(self, transport):
        self.call=transport
        self.base=current_short()

    def component(self,t):
        return self.base if t is None else hold(self.base,self.base,t)

    def image(self,t):
        return dev.compose(self.component(t),dev.carried(self.call(["/bin/cat",cut.LOCAL])))

    def parts(self,t):
        signature=self.verify(t)
        return dict(eval_sha256=digest(self.component(t)),effective_sha256=signature)

    def values(self,*names):
        result=self.call(["/usr/bin/condor_config_val","-schedd","-name",cut.ROLE,*names])
        return [line.strip() for line in result.decode("ascii").splitlines()]

    def verify(self,t):
        expected=self.image(t)
        need(self.call(["/bin/cat",cut.LOCAL])==expected,"other effective policy file")
        cut.verify_settings(self.values,expected,True)
        cut.check_gate(self.call(["/bin/cat",cut.GATE]),self.values)
        cut.verify_shadow(self.call)
        need(self.image(t)==expected,"development binding drift")
        return digest(expected)

    def restore(self,t,path,guard):
        guard()
        if not os.path.lexists(path/"hold-bind-intent.json"):
            return self.verify(None)
        if not os.path.lexists(path/"hold-retire-intent.json") and self.call(["/bin/cat",cut.LOCAL])==self.image(None):
            need(not os.path.lexists(path/"hold-bind-done.json"),"HOLD changed after bind")
            return self.verify(None)
        return self.change(t,path,False,guard)

    def change(self,t,path,install,guard):
        src,dst=(None,t) if install else (t,None)
        phase="hold-bind" if install else "hold-retire"
        pins=dev.carried(self.call(["/bin/cat",cut.LOCAL]))
        before,after=(dev.compose(self.component(x),pins) for x in (src,dst))
        original=guard
        def guard():
            original()
            need(self.call(["/bin/cat",cut.LOCAL]) in (before,after),"changed HOLD set during swap")
        intent=path/(phase+"-intent.json")
        done=path/(phase+"-done.json")
        record={**identity(t),"before":digest(before),"after":digest(after)}
        if pins:
            record.update(eval_before=digest(self.component(src)),eval_after=digest(self.component(dst)))
        guard()
        if os.path.lexists(intent):
            # The whole policy also holds the development seat's part, which may have come, gone or changed since. This ticket's own
            # part must be the recorded one. Below, the live file must be this part with the seat's present one, byte for byte.
            kept=file(intent)
            need(own(kept)==own(record), "different pending limit change")
            record=kept
            if os.path.lexists(done):
                need(file(done)==record,"changed completed limit change")
                self.verify(dst)
                return record
        else:
            need(not os.path.lexists(done),"limit receipt without intent")
            self.verify(src)
            guard()
            save(intent,record)
        current=self.call(["/bin/cat",cut.LOCAL])
        need(current in (before,after),"foreign HOLD bytes")
        if current==before:
            guard()
            self.call(["/usr/bin/python3","-IBS","-c",cut.SWAP,digest(before),digest(after)],after)
            need(self.call(["/bin/cat",cut.LOCAL])==after,"HOLD postimage differs")
        if not os.path.lexists(done):
            guard()
            self.call(["/usr/sbin/condor_reconfig","-name",cut.ROLE,"-daemon","schedd"])
            until=time.monotonic()+6
            while True:
                try:
                    self.verify(dst)
                    break
                except (ValueError,RuntimeError):
                    if time.monotonic()>=until:
                        raise
                    time.sleep(.25)
        guard()
        if not os.path.lexists(done):
            save(done,record)
        need(file(done)==record,"limit receipt differs")
        return record


def issue_for(client,sup,program):
    from long_pin import PIN
    import shadow_switch
    from long_entry import Issue
    def transport(argv,data=None,timeout=12):
        need(sup.p["submit_container_id"]==PIN["shadow"]["container"]==client.p["submit_id"],
             "rebuilt Submit")
        done=subprocess.run([*client.docker,"container","exec",*(["-i"] if data is not None else []),
            "--user","0:0","--env","CONDOR_CONFIG=/etc/condor/condor_config",client.p["submit_id"],*argv],
            input=data,stdin=subprocess.DEVNULL if data is None else None,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,env={"PATH":"/usr/bin:/bin","LANG":"C","HOME":"/var/empty"},
            timeout=timeout,check=True)
        need(len(done.stdout)<=131072,"oversized management reply")
        return done.stdout
    def reader(argv,data,timeout):
        need(data is None and argv[0] in ("/usr/bin/python3","/usr/bin/condor_q","/usr/bin/condor_config_val"),
             "unexpected Shadow inspection")
        return transport(argv,timeout=timeout)
    return Issue(client,sup,program,PIN,shadow_switch,reader,Limits(transport))


def dispatch(verb,run,client,program):
    from supervisor import Supervisor
    return issue_for(client,Supervisor(ADMIN),program).dispatch(verb,run)
