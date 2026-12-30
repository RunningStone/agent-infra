"""Operator-side adapter for the existing intake. No path, authority or job ID supplied by the payload."""
import os
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
if __name__=="__main__":
    sys.path.insert(0,str(HERE))

import order_model
import long_resident as resident
from long_bind import dispatch
from coexist import need
from joint import ADMIN, encoded
from long_ticket import PROFILE


def apply(args):
    removal=len(args)==6 and args[0]=="remove" and args[4]=="--go"
    if removal:
        job,go=args[3],args[5]
        args=args[:3]
    need(HERE==ADMIN/"a2-v2" and len(args)==3 and args[1]==PROFILE and
         (removal or args[0] in ("check","submit","status","fetch")) and order_model.shaped(args[2],order_model.RUN),
         "expected a named approved Run")
    verb,_,run=args
    local=resident.lock(resident.JOURNAL,resident.UID,"intake.lock")
    try:
        shared=resident.lock(resident.ORIGINAL_ADMIN,resident.UID)
        try:
            if removal:
                from supervisor import Supervisor
                from long_carry import claim
                from long_remove import send
                t,base=claim()
                need((run,job)==(t.run,t.job),"expected original Run and native ID")
                sup=Supervisor(ADMIN)
                from peers import own
                row,=own(sup,t)[0]
                return send(sup,t,base,row,go)
            return dispatch(verb,run,resident.Resident(),resident.PROGRAM)
        finally:
            os.close(shared)
    finally:
        os.close(local)


if __name__=="__main__":
    os.umask(0o077)
    try:
        answer=apply(sys.argv[1:])
    except Exception as exc:
        sys.stderr.buffer.write(encoded(dict(reason=type(exc).__name__,state="unknown",retry=False)))
        sys.exit(3)
    sys.stdout.buffer.write(encoded(answer))
    # A ticket that waits for NODEB is no success, but its answer is on standard output, with what is missing and until when.
    if sys.argv[1]=="submit" and answer.get("phase")!="held" or answer.get("phase")=="waiting":
        sys.exit(3)
