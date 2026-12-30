#!/usr/bin/python3 -IS
"""takt 作业里唯一会运行的程序：替一条试跑占住 takt 的名额，等它结束。

参数只有代理的内部套接字和试跑编号，不含 agent 的命令。takt 要停它时，它先告诉代理，
等试跑真的停下再退出，这样 takt 不会在内存还没还回来时就以为已经还了。
"""
import json
import os
import signal
import socket
import sys


def main(path, trial):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(path)

    def stop(_number, _frame):
        try:
            sock.sendall(b'{"op":"term"}\n')
        except OSError:
            os._exit(1)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    sock.sendall(json.dumps({"op": "lease", "trial": trial, "job": os.environ.get("TAKT_JOB_ID", "")}).encode() + b"\n")
    sock.settimeout(None)
    data = b""
    while b"\n" not in data:
        part = sock.recv(4096)
        if not part:
            return 1
        data += part
    return int(json.loads(data.partition(b"\n")[0]).get("code", 1))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
