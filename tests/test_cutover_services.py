"""Offline launchd stop checks. The fake stays registered for one poll after bootout."""
import importlib.util
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from integration import cutover_services as services, item07_install as monitor

source = Path(__file__).resolve().parents[1]/"runtime/storage/launch.py"
spec = importlib.util.spec_from_file_location("preview_launch", source)
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)


class ServiceStop(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        agents = self.home/"Library/LaunchAgents"
        agents.mkdir(parents=True)
        (agents/"test.plist").write_bytes(plistlib.dumps({"Label":"test"}))
        self.jobs = {"gui/501/test":agents/"test.plist", preview.SERVICE:preview.PLIST}
        self.jobs.update(("gui/501/"+name,agents/name) for name in monitor.JOBS)
        self.polls = {}
        self.code = 36
        for mock in (patch.object(subprocess,"run",side_effect=self.run_command),
                     patch.object(os,"getuid",return_value=501),
                     patch.object(services,"exited",side_effect=[False, True]),
                     patch.object(monitor,"job",side_effect=lambda name:("gui/501/"+name,agents/name)),
                     patch.object(time,"sleep")):
            mock.start()
            self.addCleanup(mock.stop)

    def run_command(self, argv, **options):
        binary, verb, target = argv
        self.assertEqual(binary,"/bin/launchctl")
        code, out, err = 0, "", ""
        if verb == "bootout":
            self.assertNotIn(target,self.polls)
            self.polls[target] = 0
            code = self.code
        elif target != "gui/501":
            self.assertEqual(verb,"print")
            out = f"path = {self.jobs[target]}\npid = 42\n"
            if target in self.polls:
                self.polls[target] += 1
                if self.polls[target] > 1:
                    code, err = 113, "Could not find service"
        if not options.get("text"):
            out, err = out.encode(), err.encode()
        result = subprocess.CompletedProcess(argv,code,out,err)
        if options.get("check"):
            result.check_returncode()
        return result

    def test_slow_bootout(self):
        for name, stop in (("test",lambda:services.agent("off","test","gui/501",self.home)),
                           ("metrics",lambda:monitor.agents(False)),
                           (preview.LABEL,lambda:preview.action("undo"))):
            with self.subTest(name=name):
                stop()
                self.assertGreaterEqual(self.polls["gui/501/"+name],2)
        self.assertGreaterEqual(self.polls["gui/501/notice"],2)
        self.assertEqual(services.exited.call_count,2)

    def test_other_errors_propagate(self):
        self.code = 37
        with self.assertRaisesRegex(RuntimeError,"37"):
            services.agent("off","test","gui/501",self.home)
        with self.assertRaises(subprocess.CalledProcessError):
            monitor.agents(False)
        with self.assertRaises(subprocess.CalledProcessError):
            preview.action("undo")
        self.assertFalse(any(self.polls.values()))
