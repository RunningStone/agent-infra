"""Exercise the actual stop/undo handler with local locks and a fake launchd."""
from tests.runtime_fixture import RUNTIME
from pathlib import Path
import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0]=[str(RUNTIME / "dev-slot"/d) for d in ("control","site-eval")]
import lf_deploy as deploy
import lf_home_files as home
from lf_control_v1 import initial
from lf_protocol import Refused, Wait


class DriverReturn(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.root.chmod(0o700)
        for mock in (patch.object(home,"ROOT",self.root),patch.object(deploy,"operator"),
                     patch.object(deploy,"pid",side_effect=[42,None]),
                     patch.object(os,"kill",side_effect=ProcessLookupError),
                     patch.object(deploy,"agent",return_value=subprocess.CompletedProcess([],0))):
            mock.start()
            self.addCleanup(mock.stop)
        (self.root/"admission.lock").touch(mode=0o600)
        for name, value in (("control",initial()),("gates",dict(intake=None,hold_pending=None,hold_active={}))):
            lane = self.root/name
            lane.mkdir(mode=0o700)
            (lane/"site.lock").touch(mode=0o600)
            with home.state(name).transaction(initialize=value):
                pass

    def test_driver_poll_contention(self):
        # One poll per second. Force a collision at each of the three lock boundaries.
        program = """
import fcntl, sys, time
for path in sys.argv[1:]:
    with open(path, "r+b") as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        print("held")
        time.sleep(.5)
    time.sleep(.5)
"""
        paths = ("admission.lock","control/site.lock","gates/site.lock")
        with subprocess.Popen([sys.executable,"-IBSu","-c",program,*(self.root/p for p in paths)],
                              stdout=subprocess.PIPE,text=True) as child:
            for path in paths:
                with self.subTest(path=path):
                    self.assertTrue(select.select([child.stdout],[],[],5)[0])
                    self.assertEqual(child.stdout.readline().strip(),"held")
                    deploy.pid.side_effect = [42,42,None]
                    deploy.agent.return_value = subprocess.CompletedProcess([],36)
                    deploy.agent.reset_mock()
                    deploy.stop()
                    deploy.agent.assert_called_once_with("bootout",deploy.gui()+"/"+deploy.DRIVER)
            self.assertEqual(child.wait(timeout=5),0)

    def test_waits_for_label_and_process(self):
        for rc in (0,36):
            with self.subTest(rc=rc), patch.object(time,"sleep"):
                deploy.pid.side_effect = [42,42,None,None]
                deploy.agent.return_value = subprocess.CompletedProcess([],rc)
                deploy.agent.reset_mock()
                os.kill.side_effect = [None,ProcessLookupError()]
                os.kill.reset_mock()
                deploy.stop()
                self.assertEqual(os.kill.call_count,2)
                os.kill.assert_called_with(42,0)
                deploy.agent.assert_called_once()

    def test_bootout_error_not_retried(self):
        deploy.agent.return_value = subprocess.CompletedProcess([],37)
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.stop()
        deploy.agent.assert_called_once()

    def test_driver_still_present(self):
        deploy.pid.side_effect = None
        deploy.pid.return_value = 42
        with patch.object(time,"monotonic",side_effect=[0,0,0,0,21,21]),patch.object(time,"sleep"), \
             self.assertRaisesRegex(Refused,"driver still"):
            deploy.stop()
        deploy.agent.assert_called_once()

    def test_busy_timeout_does_not_unload(self):
        with patch.object(deploy,"exclusive",side_effect=BlockingIOError), \
             patch.object(time,"monotonic",side_effect=[0,0,31,31]),patch.object(time,"sleep"), \
             self.assertRaisesRegex(Wait,"30"):
            deploy.stop()
        deploy.agent.assert_not_called()

    def test_active_seat_never_unloaded(self):
        with home.state("control").transaction() as control:
            control["seat"] = dict(lane="SEAT")
        with self.assertRaises(Refused):
            deploy.stop()
        deploy.agent.assert_not_called()
