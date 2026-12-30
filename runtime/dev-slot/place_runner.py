#!/usr/bin/python3 -IBS
"""安装时在 Mac 上跑：把专用 Runner 的程序送到 @@REMOTE_NODE@@，两头都核摘要。

    place_runner.py source                             只核 Mac 上的这一份
    place_runner.py put | check | drop | gone 目标 家目录  送过去、核对。退回时保留程序和同目录文件

程序太大，不进仓库。位置和摘要写在 switch/devslot.json。
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

RUNNER = json.loads((Path(__file__).resolve().parent / "switch/devslot.json").read_text())["runner"]


def far(host, home, word, **given):
    folder = home + "/@@DEVSLOT_HOME_DIR@@/devslot/"
    words = ["/usr/bin/python3", "-IBS", folder + "switch/devslot.py", "runner", word]
    return subprocess.run(["/usr/bin/ssh", "-oBatchMode=yes", "-oConnectTimeout=6", "-oForwardAgent=no", "--", host, *words],
                          timeout=150, **given).returncode


def main(word, host=None, home=None):
    if word in ("drop", "gone"):
        return 0  # Old invocations also retain the Runner.
    if word == "check":
        return far(host, home, word, stdin=subprocess.DEVNULL)
    raw = Path(RUNNER["from"]).expanduser().read_bytes()
    if "sha256:" + hashlib.sha256(raw).hexdigest() != RUNNER["digest"]:
        print("Mac 上这份 Runner 程序的摘要和固定的不符，没有送")
        return 2
    if word == "source":
        print("摘要相符")
        return 0
    return far(host, home, word, input=raw)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
