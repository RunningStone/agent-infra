"""席位等待与归还测试模块共用一套架子。按包名在同一个进程里连着跑，正反两种先后都要过；各自单独跑也要过。"""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = tuple("tests.test_" + name for name in ("dev_seat_waits", "give_back"))


@unittest.skipUnless((ROOT / "runtime").exists(), "runtime/ is not in this branch yet")
class Together(unittest.TestCase):
    def test_in_one_process_both_ways_and_each_alone(self):
        ways = (NAMES, NAMES[::-1], *((name,) for name in NAMES))
        running = [subprocess.Popen([sys.executable, "-B", "-m", "unittest", *names], cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) for names in ways]
        for names, one in zip(ways, running):
            with self.subTest(names):
                try:
                    said = one.communicate(timeout=600)[1]
                except subprocess.TimeoutExpired:
                    one.kill()
                    one.communicate()
                    raise
                self.assertEqual(one.returncode, 0, said[-3000:])


if __name__ == "__main__":
    unittest.main()
