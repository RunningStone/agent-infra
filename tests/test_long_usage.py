"""长作业退出前读一次用量：读得到就带回来，读不到是空，怎样都不影响退出和归还。"""
from tests.runtime_fixture import RUNTIME
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RESIDENT = RUNTIME / "resident"
CHILD = r'''
import json, os, sys, time
from pathlib import Path
from types import SimpleNamespace
sys.path[:0] = sys.argv[1:3]
import long_owner, long_site
top = Path(sys.argv[3]).resolve()
base, group, out = (top / name for name in ("base", "group", "out"))
for folder in (base, group, out):
    folder.mkdir(mode=0o700)
(out / "data").write_bytes(b"x" * 8192)
t = SimpleNamespace(run="example-run-0001", job="submit@submit#7.0#1", binding_hash="0" * 64, disk_mib=1)
owner, answers = {"invocation_id": "a" * 32}, {}
def spent(name, peak=0):
    long_owner.spent(t, base, "a" * 32, str(group), out, time.monotonic() - 5, peak, "complete")
    answers[name] = long_site.used(t, base, owner)
    if (base / "usage.json").exists():
        os.unlink(base / "usage.json")
answers["absent"] = long_site.used(t, base, owner)
spent("nothing")
(group / "cpu.stat").write_text("usage_usec 7000000\nuser_usec 1\n")
(group / "memory.peak").write_text("4096\n")
spent("all")
(out / "big").write_bytes(b"x" * 2 ** 21)
spent("over")
(base / "usage.json").write_text("{")
spent("broken")
long_owner.spent(t, top / "gone", "a" * 32, str(group), out, 0, 0, "complete")
long_owner.spent(t, base, "b" * 32, str(group), out, 0, 0, "complete")
answers["another"] = long_site.used(t, base, owner)
print(json.dumps(answers))
'''


class LongUsageTest(unittest.TestCase):
    def test_read_once_and_never_in_the_way(self):
        with tempfile.TemporaryDirectory() as top:
            done = subprocess.run([sys.executable, "-B", "-c", CHILD, str(RESIDENT / "remote/eval-long/code"), str(RESIDENT / "shared"), top],
                                  capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        seen = json.loads(done.stdout)
        self.assertEqual([seen["absent"], seen["broken"], seen["another"]], [None] * 3)
        self.assertEqual([seen["nothing"][name] for name in ("cpu_seconds", "memory_peak_bytes")], [None, None])
        self.assertEqual((seen["all"]["cpu_seconds"], seen["all"]["memory_peak_bytes"], seen["all"]["disk_peak_bytes"]), (7.0, 4096, 8192))
        self.assertGreaterEqual(seen["all"]["wall_seconds"], 5)
        self.assertIsNone(seen["over"]["disk_peak_bytes"], "超过上限就量不准，写空")


if __name__ == "__main__":
    unittest.main()
