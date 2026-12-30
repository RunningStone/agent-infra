"""Cold composition over a verified long-short-r2 tree. No subprocess/agent restart here."""
import json
from types import FunctionType
from lf_protocol import NODEB_SLOT, NODEB_DISK, nodeb_limits, same
from lf_protocol import (GEN, GID, SLOTS, SHORT, LONG, decode, digest, encode, fields,
                         isint, need, Refused, native_ad, profile, projection, valid, verify_native)

GATE = "/run/@@NAMESPACE@@/lf-dev-admission/98-gate.conf"
SHORT_GATE = "/run/@@NAMESPACE@@/admission/97-eval-declared.conf"
SHORT_KEYS = ("@@NAMESPACE_UPPER@@EvalAdmission","@@NAMESPACE_UPPER@@EvalUntil","@@NAMESPACE_UPPER@@EvalRun","@@NAMESPACE_UPPER@@EvalGlobal","@@NAMESPACE_UPPER@@EvalCluster",
              "@@NAMESPACE_UPPER@@EvalContract","@@NAMESPACE_UPPER@@EvalCpus","@@NAMESPACE_UPPER@@EvalMemoryMiB","@@NAMESPACE_UPPER@@EvalDiskMiB","@@NAMESPACE_UPPER@@EvalSeconds")
EXECUTE = "/state/lf-dev-control"
MAPPING = {"CIRunId":"Run","@@NAMESPACE_UPPER@@ContractSHA256":"Contract","GlobalJobId":"Global","ClusterId":"Cluster",
           "JobPrio":"Priority","@@NAMESPACE_UPPER@@BusinessKey":"Key","RequestCpus":"Cpu","RequestMemory":"Memory",
           "RequestDisk":"Disk","AllowedExecuteDuration":"Wall"}
POLICY = "SYSTEM_PERIODIC_HOLD = "


def bind(fn, **changes):
    """Rebind a sealed pure renderer locally without changing globals used by @@DEFAULT_TEAM@@."""
    return FunctionType(fn.__code__, {**fn.__globals__, **changes}, fn.__name__, fn.__defaults__, fn.__closure__)


def one(raw, old, new):
    need(raw.count(old) == 1, "unexpected baseline: "+old[:48])
    return raw.replace(old, new)


def scope(c):
    a = native_ad(c)
    return dict(run=a["CIRunId"], contract_sha256=a["@@NAMESPACE_UPPER@@ContractSHA256"], key=a["@@NAMESPACE_UPPER@@BusinessKey"],
                priority=a["JobPrio"], cpus=a["RequestCpus"], memory=a["RequestMemory"],
                disk=a["RequestDisk"], duration=a["AllowedExecuteDuration"])


def ep_values(c=None, held=None, release=None):
    result = {"@@NAMESPACE_UPPER@@DevAdmission":"FALSE","@@NAMESPACE_UPPER@@DevUntil":"0"}
    for k, name in MAPPING.items():
        result["@@NAMESPACE_UPPER@@Dev"+name] = "UNDEFINED" if name in ("Run","Contract","Global","Key") else "-1"
    if c:
        row = verify_native(c, held, held=True)
        need(isint(release) and c["opens"] <= release <= c["cutoff"]-45, "late release")
        result.update({"@@NAMESPACE_UPPER@@DevAdmission":"TRUE", "@@NAMESPACE_UPPER@@DevUntil":str(release+45)})
        result.update({"@@NAMESPACE_UPPER@@Dev"+v:json.dumps(row[k]) for k,v in MAPPING.items()})
    return result


def ep_gate(*args):
    return "".join(f"{k} = {v}\n" for k,v in ep_values(*args).items()).encode("ascii")


def append_hold(before, expected_hash, active):
    """Offline examples use exactly the same renderer and signature as the live bridge."""
    from lf_hooks import SIGNATURE
    import dev_hooks, pool
    need(digest(before)==expected_hash,"foreign HOLD")
    members=[]
    for c,held,release in active:
        h=verify_native(c,held,held=True)
        need(isint(release,c["opens"],c["cutoff"]-45),"late release")
        sig=projection(h)
        ref=pool.Ref("development",c["allocation_id"],digest(c),h["GlobalJobId"],c["slot"],
                     {k:sig[k] for k in SIGNATURE},site=c["site"])
        members.append(dev_hooks.Binding(ref,c["opens"],c["cutoff"],c["hard_until"],c["limits"]["wall_s"]))
    try:
        return dev_hooks.compose(before,tuple(members))
    except ValueError as exc:
        raise Refused("invalid development HOLD set") from exc


def nodeb_ep(raw, approved, spec, disk_percent):
    need(digest(raw) == approved and isint(disk_percent, 1, 100), "EP base or partition")
    need(same(spec,nodeb_limits()), "dev envelope")
    cpu,memory=NODEB_SLOT
    text = raw.decode("ascii")
    need("@@NAMESPACE_UPPER@@Dev" not in text and "SLOT3_EXECUTE" not in text, "preexisting developer gate")
    for old, new in (("NUM_CPUS = 5\n",f"NUM_CPUS = {5+cpu}\n"), ("NUM_SLOTS = 2\n","NUM_SLOTS = 3\n"),
                     ("MEMORY = 16640\n",f"MEMORY = {16640+memory}\n")):
        text = one(text, "\n"+old, "\n"+new)
    add = ("NUM_SLOTS_TYPE_3 = 1\nSLOT_TYPE_3_PARTITIONABLE = FALSE\n"
           f"SLOT_TYPE_3 = cpus={cpu}, memory={memory}, disk={disk_percent}%, swap=0%\nSLOT3_EXECUTE = {EXECUTE}\n")
    text = one(text,"\nNUM_SLOTS_TYPE_2 = 1\n","\nNUM_SLOTS_TYPE_2 = 1\n"+add)
    original, = [line for line in text.splitlines() if line.startswith("START = ")]
    need(SHORT in original and LONG in original and "eval-nodeb-long-v1" in original, "lost @@DEFAULT_TEAM@@")
    static = {"CIWorkload":"@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1", "@@NAMESPACE_UPPER@@Generation":GEN, "JobUniverse":5,
              "Owner":"submituser","User":"submituser@compute.internal","Cmd":"/usr/bin/false","ProcId":0,
              "RequestGpus":0,"TransferExecutable":False,"ShouldTransferFiles":"YES","JobLeaseDuration":2400}
    pred = [f'(MY.Name =?= "{SLOTS["nodeb"]}")', "(@@NAMESPACE_UPPER@@DevAdmission =?= TRUE)",
            "(time() < @@NAMESPACE_UPPER@@DevUntil)", "((TARGET.NumJobStarts =?= UNDEFINED) || (TARGET.NumJobStarts =?= 0))"]
    pred += [f"(TARGET.{k} =?= {json.dumps(v)})" for k,v in static.items()]
    pred += [f"(TARGET.{k} =?= @@NAMESPACE_UPPER@@Dev{v})" for k,v in MAPPING.items()]
    start = "START = ("+original[8:]+") || ("+" && ".join(pred)+")"
    text = one(text, original, ep_gate().decode("ascii")+"include ifexist : "+GATE+"\n"+start)
    text = one(text,"\nSTARTD_ATTRS = ","\nSTARTD_ATTRS = "+" ".join(ep_values())+" ")
    return text.encode("ascii")


class Parallel:
    """Offline EP methods accept the release's original two-slot programs only."""
    @staticmethod
    def starter_image(raw):
        starter = raw.decode()
        branch = ('                if os.pread(0,128,0) == b"@@DEV_WORKLOAD_PREFIX@@-nodeb-dev-v1\\n":\n'
                  '                    sys.path.insert(0,str(Path(HERE).parent))\n'
                  '                    from lf_wait_v1 import wrap as lf_wrap\n'
                  '                    sys.exit(lf_wrap(sys.modules["__main__"]))\n')
        output = one(starter, '            if Path("/var/lib/condor/a2-control") in root.parents:', '            if Path("'+EXECUTE+'") in root.parents:\n'+branch+'                raise ValueError("wrong developer marker")\n            if Path("/var/lib/condor/a2-control") in root.parents:').encode()
        compile(output, "starter.py", "exec")
        return output

    def submit_gate(self, c, now):
        gate = bind(self.policy.submit_gate, scope=lambda _:scope(c), ad=lambda _:native_ad(c))
        return gate(self.gate,self.policy.CAPACITY,(None,None,c),now)

    def program(self,c,peers=()):
        source = (self.shared/"native.py").read_bytes()
        ad = lambda _:native_ad(c)
        overrides = dict(LONG=c["slot"], PROFILE=profile(c), ad=ad)
        original = bind(self.native.template, **overrides)
        def template(s):
            raw=original(s)
            assert_req=b'(TARGET.Arch =?= "X86_64") && (TARGET.OpSys =?= "LINUX")'
            req,=[line for line in raw.splitlines() if line.startswith(b"requirements = ")]
            if assert_req not in req:
                need(b"TARGET.Arch" not in req and b"TARGET.OpSys" not in req,"unexpected platform predicate")
                raw=raw.replace(req,req+b" && "+assert_req,1)
            return raw
        func = bind(self.native.program, scope=lambda _:scope(c), template=template, **overrides)
        raw = func(source,self.pins["reference/shared/native.py"],None).decode()
        # Keep all legacy entry points inert. Rebind only the new generated extension.
        pos = raw.index("_TRACKED_SLOT = ")
        old, ext = raw[:pos],raw[pos:]
        ext = ext.replace('HOME / "@@NAMESPACE@@-eval-long"', 'HOME / "@@NAMESPACE@@-lf-dev"')
        # A fresh approval or an @@DEFAULT_TEAM@@ arrival may defer a send after a successful dump.
        # Reuse only that exact complete read-only preimage. Never recreate a partly staged Run.
        ext = one(ext,'''            p.mkdir(mode=0o700)
            syncdir(p.parent)
            keep(p / "job.sub", form)
            keep(p / "request.txt", _TRACKED_MARKER)
            native("condor_submit", "-dump", "review.ads", "job.sub", cwd=p)''',
        '''            if os.path.lexists(p):
                directory(p,1000)
                need({x.name for x in p.iterdir()}=={"job.sub","request.txt","review.ads"}
                     and checked_file(p/"job.sub",4096,1000,0o400)==form
                     and checked_file(p/"request.txt",4096,1000,0o400)==_TRACKED_MARKER,
                     "development-stage-preimage")
            else:
                p.mkdir(mode=0o700)
                syncdir(p.parent)
                keep(p / "job.sub",form)
                keep(p / "request.txt",_TRACKED_MARKER)
                native("condor_submit","-dump","review.ads","job.sub",cwd=p)''')
        ext = one(ext,',JobPrio,AllowedExecuteDuration,JobCurrentStartDate,JobLeaseDuration"',
                  ',JobPrio,AllowedExecuteDuration,JobCurrentStartDate,JobLeaseDuration,ShouldTransferFiles,TransferExecutable"')
        ext = one(ext,'        need(eval_peer_empty(req), "long-release-queue-not-clear")',
                  '        lf_room()')
        projected = [projection(p) for p in peers]
        lanes = {"eval-nodeb-long-v1":LONG,"eval-nodeb-declared-v1":SHORT}
        def running(p):
            return (p["jobstatus"]==2 and p["numjobstarts"]==1 and isint(p["jobcurrentstartdate"],1)
                    and p["remotehost"]==lanes[p["ciworkload"]])
        def waiting(p):
            return (p["jobstatus"]==5 and p["holdreasoncode"]==15 and same(p["numjobstarts"],0)
                    and not {"remotehost","jobcurrentstartdate"} & set(p))
        need(len(projected) <= 2 and all(valid(p["globaljobid"],GID) and p["ciworkload"] in lanes
            and (running(p) or waiting(p)) and p["cirunid"]!=c["allocation_id"] for p in projected), "peer evidence")
        need(len({p["ciworkload"] for p in projected})==len(projected),"duplicate @@DEFAULT_TEAM@@ slot")
        need(len({p["globaljobid"] for p in projected})==len(projected), "peer duplicate")
        guard = '''
def lf_room():
    need(eval_peer_empty({"peer_rows": %r}), "development-release-queue-not-clear")
''' % projected
        raw = (old + guard + ext).encode()
        compile(raw, "lf-native.py","exec")
        return raw


    @staticmethod
    def readback(raw):
        s = raw.decode()
        s = one(s,'"reload-a2","inspect-all") or','"reload-a2","inspect-all","reload-dev","inspect-dev") or')
        s = one(s,'if action in ("reload","reload-a2"):','if action in ("reload","reload-a2","reload-dev"):')
        start = '    if (type(ads) is not list or len(ads) != 2 or'
        s = one(s, start, """    expected = {"slot1@@@REMOTE_MACHINE@@", "slot2@@@REMOTE_MACHINE@@"}
    if checking_dev:
        expected.add("slot3@@@REMOTE_MACHINE@@")
    elif type(ads) is list:
        ads = [item for item in ads if item.get("Name") in expected]
    if (type(ads) is not list or len(ads) != len(expected) or""")
        s = one(s, '!= {"slot1@@@REMOTE_MACHINE@@", "slot2@@@REMOTE_MACHINE@@"}', '!= expected')
        s = one(s,"unexpected local native two-slot inventory","unexpected local native inventory")
        load_dev = '''
    def read_gate(path,expected):
        rows = [x.split(" = ",1) for x in supported(Path(path),4096,0).splitlines()]
        values = dict(rows)
        if len(rows)!=len(values) or list(values)!=expected:
            raise ValueError("unreviewed gate fields")
        return values
    checking_dev = action in ("inspect-dev","reload-dev")
    if checking_dev:
        short = read_gate(%r,%r)
        dev = read_gate(%r,%r)
''' % (SHORT_GATE,list(SHORT_KEYS),GATE,list(ep_values()))
        anchor = '    fields_wanted = LONG_FIELDS if action == "reload-a2" else FIELDS'
        s = one(s,anchor,load_dev+anchor)
        s = one(s,'        if fields == values:', '''        all_gates = (gate,short,a2,dev) if checking_dev else ()
        live = [native("/usr/bin/condor_config_val","-address",address,*source).splitlines()
                for source in all_gates]
        if fields == values and all(current==list(source.values())
                                    for current,source in zip(live,all_gates)):''')
        verify = '''
    if checking_dev:
        slot = lookup["slot3"]
        if (slot["Cpus"],slot["Memory"],slot["Gpus"]) != %r or slot["Disk"] < %d:
            raise ValueError("dev capacity")
        report.update(short_gate=short,dev_gate=dev,dev_slot=slot,a2_gate=a2,a2_slot=lookup["slot2"])
'''
        verify=verify%((*NODEB_SLOT,0),NODEB_DISK*1024)
        s = one(s, "    print(json.dumps(report,sort_keys=True))",verify+"    print(json.dumps(report,sort_keys=True))")
        compile(s,"ep-native.py","exec")
        return s.encode()
