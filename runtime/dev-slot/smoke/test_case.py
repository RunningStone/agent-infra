"""一过一不过的真测试，用来比退出码、输出和产物。"""
import sys
import unittest


class Case(unittest.TestCase):
    def test_good(self):
        with open("made.xml", "w") as f:
            f.write("<testsuite tests='2' failures='1'/>\n")

    def test_bad(self):
        print("到标准输出")
        print("到标准错误", file=sys.stderr)
        self.assertEqual(1, 2)


if __name__ == "__main__":
    unittest.main()
