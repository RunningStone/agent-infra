"""Portable projections for the sealed parallel pool. No second ledger or implicit permissions."""
from lf_protocol import (MIB, GEN, SLOTS, digest, need, fields,
                         projection, native_ad, verify_native, same)
from lf_booking_v1 import assess, KINDS

ROLES = {"eval_long":"long","eval_short":"short","lf_dev":"development"}
NATIVE_LEASE = 2400


def peer_record(c, held, running, release):
    """Use the frozen contract and first Held binding. The live ad is only evidence."""
    bound=verify_native(c,held,held=True)
    job=bound["GlobalJobId"]
    current=verify_native(c,running,job=job,release=release)
    need(fields(projection(running),dict(jobleaseduration=NATIVE_LEASE)) and
         c["generation"]==GEN and c["slot"]==SLOTS[c["site"]],"wrong lease or slot")
    signature=projection(dict(native_ad(c),ClusterId=bound["ClusterId"],GlobalJobId=job,
                              ProcId=0,JobLeaseDuration=NATIVE_LEASE))
    return dict(site=c["site"],role="development",run=c["allocation_id"],contract=digest(c),
                job=job,slot=c["slot"],signature=signature,T=current["JobCurrentStartDate"])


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
            reserved["unrealized_memory"]+=peak-seen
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
