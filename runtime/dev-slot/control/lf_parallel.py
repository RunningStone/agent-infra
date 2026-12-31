"""Portable projections for the sealed parallel pool. No second ledger or implicit permissions."""
from contextlib import contextmanager
import re

from lf_protocol import (MIB, GEN, SLOTS, digest, need, fields,
                         projection, native_ad, verify_native, same, isint, Wait)
from lf_booking_v1 import assess, memory_reservation, KINDS

ROLES = {"eval_long":"long","eval_short":"short","lf_dev":"development"}
NATIVE_LEASE = 2400
READBACK = ("JobStatus", "NumJobStarts", "NumShadowStarts", "RemoteHost",
            "LastRemoteHost", "JobCurrentStartDate")
SLOT_NAME = re.compile(r"slot[0-9]+(?:_[0-9]+)?@[a-zA-Z][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+)*")


def native_readback(row):
    """Only native state and slot names, even if another field in the ad was refused."""
    raw = {k.lower(): v for k, v in row.items()} if type(row) is dict else {}
    result = {}
    for key in READBACK:
        value = raw.get(key.lower())
        if key in ("RemoteHost", "LastRemoteHost"):
            if type(value) is str and len(value)<=128 and SLOT_NAME.fullmatch(value):
                result[key] = value
            else:
                result[key] = None
        else:
            result[key] = value if type(value) is int else None
    return result


@contextmanager
def native_checked(row):
    try:
        yield
    except (ValueError, KeyError, TypeError) as exc:
        if not hasattr(exc, "native_readback"):
            exc.native_readback = native_readback(row)
        raise


def native_state(row, slot, start=None):
    """Validate execution facts that may be absent from a changing queue row."""
    status, starts = row["jobstatus"], row.get("numjobstarts", 0)
    T, host = row.get("jobcurrentstartdate"), row.get("remotehost")
    need(isint(status, 1, 7) and isint(starts, 0, 1), "unexpected native status or starts")
    need(all(row.get(k) in (None, "", slot) for k in ("remotehost", "lastremotehost")),
         "wrong native slot")
    if T == 0 and starts == 0 and type(T) is int:
        T = None
    need(T is None or (isint(T, 1) and (start is None or T == start)), "other execution")
    if status == 2 and starts == 0 and "numshadowstarts" in row:
        need(isint(row["numshadowstarts"], 0, 1), "unexpected shadow starts")
    return status, starts, T, host


def native_attempt(c, held, row, release, now=None, start=None):
    need(fields(row, dict(projection(native_ad(c)), globaljobid=held["GlobalJobId"],
                          clusterid=held["ClusterId"], procid=0)), "wrong match identity")
    status,starts,T,host=native_state(row,c["slot"],start)
    if release is None:
        need(status in (1,3,5) and starts==0 and not host and not row.get("lastremotehost"),
             "unexpected execution before release")
    need(T is None or (isint(release) and c["opens"] <= release <= T < release+45 <= c["cutoff"]
                       and (now is None or T<=now)), "other execution")
    return status,starts,T,host


def observed_attempt(c, r, obs, now):
    row=projection(obs["row"])
    held=r["held"]
    window=(r.get("release_at"),now,r.get("start"))
    state=native_attempt(c,held,row,*window)
    if obs["source"]=="overlap":
        with native_checked(obs["history"]):
            native_attempt(c,held,projection(obs["history"]),*window)
        raise Wait("same job is moving to history")
    need(obs["source"] in ("queue","history"),"unknown native source")
    return row,state


def stable_native(row, slot, start=None):
    status, starts, T, host = native_state(row, slot, start)
    if status in (1, 4, 5, 6) or (status == 2 and (starts == 0 or not host or T is None)):
        raise Wait("native job is changing")
    need(status == 2, "native job is no longer running")
    return T


def peer_record(c, held, running, release, start=None):
    """Use the frozen contract and first Held binding. The live ad is only evidence."""
    bound=verify_native(c,held,held=True)
    job=bound["GlobalJobId"]
    signature=projection(dict(native_ad(c),ClusterId=bound["ClusterId"],GlobalJobId=job,
                              ProcId=0,JobLeaseDuration=NATIVE_LEASE))
    row = projection(running)
    need(fields(row, signature) and c["generation"]==GEN and c["slot"]==SLOTS[c["site"]],
         "wrong peer signature, lease or slot")
    native_attempt(c,bound,row,release,start=start)
    T = stable_native(row, c["slot"], start)
    return dict(site=c["site"],role="development",run=c["allocation_id"],contract=digest(c),
                job=job,slot=c["slot"],signature=signature,T=T)


def classify_one(pool, c, held, running, release):
    """Probe the actual parallel Ref rules for a single station. Never filter the production queue."""
    ref=peer_record(c,held,running,release)
    fields=("role","run","contract","job","slot","signature","site")
    item=pool.Ref(**{k:ref[k] for k in fields})
    rows=pool.classify([projection(running)],[item])
    need(set(rows)=={item.key} and same(rows[item.key],projection(running)),"upstream single development binding")
    return ref


def _devices(row,root,data):
    by_device={d["device"]:d for d in row["devices"]}
    need(len(by_device)==len(row["devices"]) and set(by_device)<={root,data},"unexpected storage")
    def amount(device):
        d=by_device.get(device)
        if d is None:
            return 0,0
        peak=d["peak_bytes"]
        return peak,min(peak,d["seen_bytes"] or 0)
    # Merged devices have already been accumulated once in snapshot_v1.
    return (amount(root),(0,0) if root==data else amount(data))


def project(pool, ledger, booking, facts, now, candidate, *, reserved_short=None):
    """Translate one immutable in-lock snapshot into pool.Booking rows. No calls to any host."""
    checked=assess(ledger,booking,facts,now,candidate,reserved_short=reserved_short)
    root,data=facts["root_device"],facts["data_device"]
    reserved=dict(booking)
    reserved["unrealized_cores"]+=facts["manager_cores"]
    siblings=lambda n:set(facts["siblings"][str(n)])
    protected=set()
    rows=[]
    for row in ledger["entries"]:
        (root_peak,root_seen),(data_peak,data_seen)=_devices(row,root,data)
        peak=row["memory_peak_bytes"]
        seen=min(peak,row["memory_seen_bytes"] or 0)
        role=ROLES.get(row["kind"])
        if role is None or row["phase"]=="RETAINED":
            for n in row["cores"]:
                protected.update(siblings(n))
            protected.update(row["protected_threads"])
            reserved["unrealized_memory"]+=memory_reservation(row,facts)
            reserved["unrealized_root"]+=root_peak-root_seen
            reserved["unrealized_data"]+=data_peak-data_seen
            continue
        need(KINDS[row["kind"]]==row["slot"],"foreign slot")
        owned={t for n in row["cores"] for t in siblings(n)}
        protected.update(set(row["protected_threads"])-owned)
        if row["phase"]=="RESERVED":
            need((seen,root_seen,data_seen)==(0,0,0),"new peak must be fully charged")
        rows.append(pool.Booking(role,row["run"],tuple(row["cores"]),peak+128*MIB,
                                 root_peak+32*MIB,data_peak,(seen,root_seen,data_seen)))
    request,=[x for x in rows if x.run==candidate]
    verdict=pool.fit(rows,request,facts,reserved,siblings,protected,same_device=root==data)
    if reserved_short is not None:
        need(candidate==reserved_short and request.role=="short","wrong released short")
        pool.reserved_start(verdict,facts)
    need(not verdict["gaps"] and fields(verdict,{k:checked[k] for k in ("memory_after","root_after","data_after")}),
         "parallel and development accounting disagree")
    return verdict
