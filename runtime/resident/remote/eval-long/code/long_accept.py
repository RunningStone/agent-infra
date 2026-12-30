"""Scientific assessment of the retained, no-longer-written case. Cannot start a solver or a unit."""
import os
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
if __name__=="__main__":
    sys.path.insert(0,str(HERE))
from coexist import matches, need
from joint import encoded, directory, pinned
from long_owner import active, flow, get, identity
from long_resources import BASE,UID,WORK
from long_ticket import accepted,Ticket,digest
from order_model import MIB, RUN, SHA, shaped
from protected_io import artifact, save


def assess(run,receipt_sha256):
    need(shaped(run,RUN) and shaped(receipt_sha256,SHA),"use the Run and the submitted result digest")
    order=accepted(BASE,run)
    base=directory(directory(BASE/"runs")/run)
    terminal=get(base/"terminal.json")
    need(digest(encoded(terminal))==receipt_sha256,"returned result differs")
    t=Ticket.from_order(order,get(base/"bound.json")["job"])
    owner=get(base/"owner.json")
    process=get(base/"process.json")
    evidence=get(base/"custody.json")
    need(matches(terminal,{**identity(t),"outcome":"ok","manifest_sha256":digest(encoded(evidence))})
         and evidence["owner"]==owner and evidence["process"]==process
         and matches(process,{**identity(t),"invocation_id":owner["invocation_id"],"reason":"complete","rc":0})
         and evidence["acceptance"]==order[0]["acceptance_sha256"]
         and evidence["request"]==order[0]["input_sha256"] and active(t,owner,order)==(False,True),
         "receipt, ownership, exit or acceptance plan unconfirmed")
    case=directory(directory(directory(WORK)/run)/"case")
    need(process["inventory"]==artifact(case,"manifest.json",MIB),"output inventory changed after release")
    verdict=flow(order,"verify")["verify"](order,case)
    need(matches(verdict,dict(run=run,manifest_sha256=process["inventory"]["sha256"])) and
         type(verdict["accepted"]) is bool and active(t,owner,order)==(False,True),
         "no independent scientific verdict")
    answer={**identity(t),"returned":receipt_sha256,"assessment":verdict}
    path=base/"assessment.json"
    if not os.path.lexists(path):
        save(path,answer)
    need(pinned(path,1048576)==encoded(answer),"assessment changed")
    return answer


if __name__=="__main__":
    need(len(sys.argv)==3 and HERE==BASE/"code" and os.getuid()==os.geteuid()==UID and
         sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.no_site,"operator context required")
    result=assess(*sys.argv[1:])
    sys.stdout.buffer.write(encoded(result))
    sys.exit(0 if result["assessment"]["accepted"] else 65)
