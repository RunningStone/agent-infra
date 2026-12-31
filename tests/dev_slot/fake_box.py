"""在测试站点的子进程里运行真实 Holder，模拟虚拟核与进程空间。"""
import os
import signal
import sys
from unittest import mock

sys.path.insert(0, sys.argv[1])
import lf_box_holder as box


def bind(pid, cores):
    assert pid == 0
    bound.clear()
    bound.update(cores)


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    bound = set()
    # 合成票的核号不属于宿主机。只替换内核操作，保留配置读回、管道、fork 和退出状态。
    with mock.patch.object(os, "sched_setaffinity", bind, create=True), \
            mock.patch.object(os, "sched_getaffinity", lambda pid: set(bound), create=True), \
            mock.patch.object(box, "own_pids", lambda fds: None):
        box.Holder(sys.argv[2], "/nowhere").loop()
