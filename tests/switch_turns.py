"""退回正好落在放行的最后一刻。写总开关的是真的 integration.phase.write，放行方拿的也是真的那把锁；只有时刻是测试定的。"""
import threading
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from integration import phase


@contextmanager
def turning(module, switch, let_go, inside):
    """module 是放行方用的 phase_switch。inside 为假：它前面几眼都看过了，正要拿锁，这时写「正在退回」。inside 为真：它拿着锁，另一个线程来写。
    交出一个列表，记写成的那一刻作业算不算已经放行。放行方没有走那把锁，列表就是空的。"""
    real, seen = module.still, []

    def write():
        phase.write(phase.RETURNING, [])
        seen.append(bool(let_go()))
    writer = threading.Thread(target=write)

    @contextmanager
    def still(*words):
        if not inside:
            write()
        with real(*words):
            if inside:
                writer.start()
                writer.join(.3)                                 # 拿得到锁的话，这点时间早写完了
            yield
    with mock.patch.object(phase, "STATE", Path(switch)), mock.patch.object(module, "still", still):
        yield seen
        if inside and writer.ident:
            writer.join(20)
