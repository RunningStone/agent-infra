"""Use a real connected TCP pair on loopback. No service manager or SSH calls."""
from tests.runtime_fixture import RUNTIME
from pathlib import Path
import os
import socket
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from integration import cutover_services as services


class Restart(unittest.TestCase):
    def test_nodeb_waits_for_connected_port(self):
        with socket.socket() as listener, socket.socket() as peer:
            listener.bind(("127.0.0.1",0))
            listener.listen()
            address = listener.getsockname()
            peer.connect(address)
            connection,_ = listener.accept()
            listener.close()
            with connection, socket.socket() as probe:
                with self.assertRaises(OSError):
                    probe.bind(address)
                def finish():
                    peer.shutdown(socket.SHUT_WR)
                    connection.recv(1)
                    connection.close()
                release = threading.Timer(.4,finish)
                release.start()
                try:
                    self.exercise(address, collected=True)
                finally:
                    release.join()

    def exercise(self, address, collected, failed=False):
        calls = []
        def start():
            with socket.socket() as probe:
                probe.bind(address)
            calls.append("recreate" if collected else "start")
        def unit(*args, **options):
            if "stop" in args:
                calls.append("stop")
            elif "reset-failed" in args:
                calls.append("reset")
            elif "show" in args:
                return "not-found" if collected else "loaded"
            elif "start" in args:
                start()
            else:
                self.fail(args)
            return ""
        end = SimpleNamespace(route={"UNDERLAY":{"nodeb":address[0]},"HOST_PORT":address[1]},
                              service=lambda role:("failed",0) if failed else (("active",42) if not calls else ("inactive",0)),
                              start=lambda role:start())
        def fake(argv, **options):
            if "systemctl --user restart" in argv[-1]:
                start()  # Former immediate restart loses to the established connection.
            elif "input" in options:
                program = options["input"].decode()
                space = {"__name__":"test"}
                exec(program,space)
                space["_journal"].close()
                space.update(ask=unit,End=lambda site:end,BASE=Path(tmp),
                             command=lambda *a,**k:SimpleNamespace(stdout=b""))
                space.update(exited=lambda pid:True,tls_ready=lambda *args:True)
                space["manage_tls"]("nodeb","restart")
            elif "/bin/cat" in argv[-1]:
                return subprocess.CompletedProcess(argv,0,b'{"pid":43,"active":"test"}')
            return subprocess.CompletedProcess(argv,0,b"43")
        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess,"run",side_effect=fake):
            (Path(tmp)/"index.json").touch()
            services.transport("restart","tls","test","nodeb",Path(tmp),"example",Path(tmp)/"index.json")
        self.assertEqual(calls,["stop"] + (["reset"] if failed else []) + ["recreate" if collected else "start"])

    def test_failed_transient_is_reset_on_return(self):
        self.exercise(("127.0.0.1",0),collected=True,failed=True)

    def test_loaded_transient_unit_is_reused(self):
        self.exercise(("127.0.0.1",0),collected=False)

class TransportChecks(unittest.TestCase):
    def scope(self):
        ns={"__name__":"fake"}
        exec(services.tls_program(),ns)
        return ns

    def test_loaded_before_listen_is_not_ready(self):
        ns=self.scope()
        end=SimpleNamespace(service=lambda role:("active",40),loaded=lambda:dict(pid=40,active="b1"),
                            route=dict(UNDERLAY={"nodeb":"192.0.2.1","mac":"192.0.2.2"},HOST_PORT=19641))
        for host,line,bad in (("nodeb","LISTEN 0 16 192.0.2.1:19641 0.0.0.0:* users:((python,pid=40,fd=5))","pid=40,"),
                              ("mac","p40\\nn192.0.2.2:53112->192.0.2.1:19641","192.0.2.2:")):
            line=line.replace("\\n","\n")
            for result in ("",line.replace(bad,"other"),line.replace(":19641",":19643")):
                ns["ask"]=lambda *a,**k:result
                self.assertFalse(ns["tls_ready"](end,host))
            ns["ask"]=lambda *a,**k:line
            with patch.object(ns["time"],"sleep") as sleep:
                self.assertTrue(ns["tls_ready"](end,host))
                sleep.assert_called_with(2)
                with patch.object(end,"service",side_effect=[("active",40),("active",41)]):
                    self.assertFalse(ns["tls_ready"](end,host))

    def test_tls_stop_requires_real_exit(self):
        ns=self.scope()
        events=[]
        end=SimpleNamespace(service=lambda _:("inactive",0) if events else ("active",40))
        ns.update(End=lambda _:end, ask=lambda *a,**k:events.append(a), BASE=Path("/not-live"))
        with patch.object(ns["os"],"kill",side_effect=[None,ProcessLookupError]) as probe, \
             patch.object(ns["time"],"sleep"):
            ns["manage_tls"]("nodeb","off")
            self.assertEqual(probe.call_count,2)
            self.assertEqual(len(events),1)
            self.assertIn("stop",events[0])

    def test_broker_stop_no_running_ep_and_repeated_stop(self):
        import runpy
        code=RUNTIME / "identity/broker_host.py"
        ns=runpy.run_path(str(code))
        events=[]
        old={"MainPID":23,"ExecStart":"argv[]=/usr/bin/python3 -IBS /code serve /profile ;","ActiveState":"active"}
        def unit(*args):
            return dict(MainPID=0,ActiveState="inactive",LoadState="not-found") if events else old
        with patch.dict(ns["stop_broker"].__globals__,run=lambda *a:events.append(a),unit=unit), \
             patch.object(ns["os"],"kill",side_effect=ProcessLookupError):
            for _ in range(2):
                ns["stop_broker"]("example",unit(),["/usr/bin/python3","-IBS","/code","serve","/profile"])
        self.assertEqual(len(events),1)
        self.assertEqual(events[0][-2:],("stop","example.service"))

    def test_tls_waits_before_deciding_to_start(self):
        ns=self.scope()
        for state,expected in ((("deactivating",33),1),(("activating",0),0)):
            events=[]
            observed=iter([state,state,("inactive",0) if expected else ("active",44)])
            end=SimpleNamespace(service=lambda _:next(observed),start=lambda _:events.append("start"),
                                route={"UNDERLAY":{},"HOST_PORT":123})
            ns.update(End=lambda _:end,BASE=Path("/not-live"),ask=lambda *a:"not-found",
                      tls_ready=lambda *a:True,wait_nodeb_listener_address=lambda *a,**kw:None)
            with patch.object(ns["time"],"sleep"):
                ns["manage_tls"]("nodeb","on")
            self.assertEqual(len(events),expected)

    def test_broker_waits_before_deciding_to_start(self):
        import json, os, runpy
        code=RUNTIME / "identity/broker_host.py"
        for state,expected in (("deactivating",1),("activating",0)):
            ns=runpy.run_path(str(code))["main"].__globals__
            with tempfile.TemporaryDirectory() as home:
                root=Path(home).resolve()
                cfg=ns["ENDS"]["nodeb"]
                cfg.update(root=root,uid=os.getuid())
                cid="a"*64
                (root/"profile.json").write_text(json.dumps(dict(generation="resident-example-v1",
                                                                ep_id=cid,lease_end=9999999999)))
                (root/"admission").mkdir()
                (root/"admission/99-gate.conf").write_text(cfg["gate"])
                (root/"code").mkdir()
                (root/cfg["code"]).write_text("pass")
                states=[state,state]
                starts=[]
                def unit(name):
                    now=states.pop(0) if states else ("active" if starts or not expected else "inactive")
                    return dict(ActiveState=now,MainPID={"deactivating":33,"active":44}.get(now,0),
                                LoadState="not-found" if now=="inactive" else "loaded",ExecStart="")
                def run(*argv,**kw):
                    if argv[0]=="/usr/bin/systemd-run":
                        starts.append(argv)
                        (root/"ep-bridge").mkdir()
                        (root/"ep-bridge/request.sock").touch()
                    return cid+" true started"
                ns.update(run=run,unit=unit)
                with patch.object(ns["time"],"sleep"):
                    result=ns["main"](dict(site="nodeb",look=False,ensure=True))
                self.assertTrue(result["active"])
                self.assertEqual(len(starts),expected)

    def test_stopped_without_plist(self):
        with patch.object(services,"label_pid",return_value=None), tempfile.TemporaryDirectory() as home:
            services.agent("stopped","test",f"gui/{os.getuid()}",Path(home))

    def test_recovery_waits_for_detached_stop(self):
        import json, shlex, sys
        from integration.cutover_plan import STEPS
        rows={row["id"]:row for row in json.loads(STEPS.read_text())["steps"]}
        # Model a worker whose SSH client is gone, but whose remote stop is still pending.
        stop="""import fcntl,sys,time
from pathlib import Path
with open("index.json") as file:
    fcntl.flock(file,fcntl.LOCK_EX)
    print("stopping",flush=True)
    time.sleep(float(sys.argv[1]))
    Path("state").write_text("down")
"""
        body="""import json
from pathlib import Path
state=Path("state")
if state.read_text()=="down":
    with open("starts","a") as log:
        log.write("start")
    state.write_text("up")
print(json.dumps(dict(active=True,pid=123,ep_running=True)))
"""
        run=subprocess.run
        for role in ("tls","broker"):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)
                idx=root/"index.json"
                idx.touch()
                (root/"state").write_text("up")
                args=rows["item02-"+role+"-nodeb-return"]["undo"][3:]
                if args[-1].endswith("/index.json"):
                    args[-1]=str(idx)
                def local(argv,**kw):
                    self.assertEqual(argv[0],"/usr/bin/ssh")
                    code=kw["input"].decode() if role=="tls" else shlex.split(argv[-1])[-1]
                    self.assertIn(body,code)
                    return run([sys.executable,"-IBS","-c",code],capture_output=True,cwd=root,check=True)
                read=Path.read_text
                with subprocess.Popen([sys.executable,"-IBS","-c",stop,"5" if role=="tls" else ".25"],
                                      cwd=root,stdout=subprocess.PIPE) as remote:
                    self.assertEqual(remote.stdout.readline(),b"stopping\n")
                    remote.stdout.close()
                    args[5]="example"
                    with patch.object(subprocess,"run",side_effect=local), \
                         patch.object(services,"tls_program",return_value=body.encode()), \
                         patch.object(Path,"read_text",lambda path, **kw: body if path.name == "broker_host.py" else read(path, **kw)):
                        services.main(args)
                    self.assertEqual(remote.wait(timeout=7),0)
                self.assertEqual((root/"state").read_text(),"up")
                self.assertEqual((root/"starts").read_text(),"start")

    def test_read_refuses_a_loaded_pid_without_a_listener(self):
        def fake(argv,**options):
            if "input" in options:
                raise subprocess.CalledProcessError(1,argv)
            return subprocess.CompletedProcess(argv,0,b'{"pid":43,"active":"test"}' if "/bin/cat" in argv[-1] else b"43")
        with patch.object(subprocess,"run",side_effect=fake), self.assertRaises(subprocess.CalledProcessError):
            services.transport("read","tls","test","nodeb",Path("/tmp"),"example",Path("/tmp/index.json"))
