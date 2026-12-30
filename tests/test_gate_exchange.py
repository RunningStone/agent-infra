"""Regression tests for the shared Darwin gate exchange, without a container."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from integration import gate_exchange


class GateExchangeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        gate = self.root / "gate"
        gate.mkdir()
        self.path = gate / "gate.conf"
        self.path.write_bytes(b"old policy\n")

    @unittest.skipUnless(sys.platform == "darwin", "real renameatx_np requires Darwin")
    def test_exchange_keeps_the_old_inode_outside_the_mounted_directory(self):
        old_inode = self.path.stat().st_ino
        gate_exchange.exchange(self.path, b"new policy\n")

        (spare,) = self.root.glob(gate_exchange.LEFT + "*")
        self.assertEqual(spare.stat().st_ino, old_inode)
        self.assertEqual(spare.read_bytes(), b"old policy\n")
        self.assertEqual(self.path.read_bytes(), b"new policy\n")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o444)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_identical_bytes_on_old_inode_do_not_count_as_settled(self):
        previous = self.root / (gate_exchange.LEFT + "previous")
        previous.write_bytes(self.path.read_bytes())
        old_mtime = self.path.stat().st_mtime_ns - 2_000_000_000
        os.utime(previous, ns=(old_mtime, old_mtime))
        self.assertNotEqual(previous.stat().st_mtime_ns, self.path.stat().st_mtime_ns)

        def seen(path):
            mtime = str(path.stat().st_mtime_ns).encode()
            return mtime + b"\n" + path.read_bytes()

        client = Mock()
        client.p = {"submit_id": "fixture"}
        # One new read before another stale read must also reset the counter.
        samples = iter((previous, self.path, previous, self.path, self.path))

        def probe(_command):
            self.assertTrue(previous.exists())
            return seen(next(samples))

        client.command.side_effect = probe
        with patch.object(gate_exchange.time, "sleep"):
            gate_exchange.settled(client, self.path)

        self.assertEqual(client.command.call_count, 5)
        self.assertFalse(previous.exists())

    def test_unknown_guest_state_keeps_old_inode_on_timeout(self):
        previous = self.root / (gate_exchange.LEFT + "previous")
        previous.write_bytes(b"previous policy\n")
        client = Mock()
        client.p = {"submit_id": "fixture"}
        client.command.side_effect = OSError("fixture guest is unavailable")

        with self.assertRaisesRegex(ValueError, "does not show the new gate"):
            gate_exchange.settled(client, self.path, seconds=0)

        self.assertEqual(previous.read_bytes(), b"previous policy\n")


if __name__ == "__main__":
    unittest.main()
