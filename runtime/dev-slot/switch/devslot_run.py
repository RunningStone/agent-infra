#!/usr/bin/python3 -IS
"""在步骤沙箱里运行。钩子把它加在测试命令前面：devslot_run.py python -m pytest …

它不把命令交给任何人。它向沙箱外的代理要一个开跑许可，拿到后在原地起子进程，由代理
把这个子进程挪进单条试跑的 cgroup，然后子进程执行原命令。所以命令看到的文件、网络和
环境变量就是步骤沙箱本来的样子。代理或 takt 不可用时，直接在原沙箱里跑，并写明。
"""
import errno
import json
import os
import select
import signal
import socket
import sys
import time

RETRY = 75                      # 没有测试结论，不是测试失败
QUIET = 10                      # 排队超过这么多秒才出声，正常情况下输出和直接跑一样


def say(text):
    try:
        sys.stderr.write("devslot: " + text + "\n")
        sys.stderr.flush()
    except OSError:
        pass


def first_environment():
    """命令该拿到的环境。Python 启动时会改 LC_CTYPE，所以取进程刚起来时的那一份。"""
    try:
        with open("/proc/self/environ", "rb") as f:
            raw = f.read()
    except OSError:
        return dict(os.environb)
    pairs = (row.partition(b"=") for row in raw.split(b"\0") if b"=" in row)
    return {key: value for key, _, value in pairs if key}


def execute(argv, env):
    """换成原命令。只在失败时返回，返回 shell 惯用的退出码。"""
    for number in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_SETMASK, [])
    try:
        os.execvpe(argv[0], argv, env)
    except OSError as error:
        missing = error.errno in (errno.ENOENT, errno.ENOTDIR)
        say(f"{argv[0]}: " + ("没有这个命令" if missing else os.strerror(error.errno)))
        return 127 if missing else 126


def direct(argv, env, why):
    say(f"{why}。本条没有经过 takt，改在原来的沙箱里直接运行")
    return execute(argv, env)


class Line:
    """一行一个 JSON 的连接。"""

    def __init__(self, path, wait):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(wait)
        self.sock.connect(path)
        self.rest = b""

    def send(self, **fields):
        self.sock.sendall(json.dumps(fields).encode() + b"\n")

    def read(self, wait):
        """读一行。断开时返回 None，超时抛 TimeoutError。"""
        end = time.monotonic() + wait
        while b"\n" not in self.rest:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self.sock.settimeout(left)
            part = self.sock.recv(4096)
            if not part:
                return None
            self.rest += part
        line, _, self.rest = self.rest.partition(b"\n")
        return json.loads(line)


def spawn(path, token, argv, env):
    """起子进程。返回 (进程号, 是否已进试跑的 cgroup)。没进去时子进程什么都没执行。"""
    seen, tell = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 125
        try:
            os.close(seen)
            line = Line(path, 10)
            line.send(op="join", token=token)
            if (line.read(20) or {}).get("ev") == "ok":
                line.sock.close()
                os.write(tell, b"J")
                os.close(tell)
                code = execute(argv, env)
        except BaseException:
            pass
        finally:
            os._exit(code)
    os.close(tell)
    joined = os.read(seen, 1) == b"J"
    os.close(seen)
    if not joined:
        os.waitpid(pid, 0)
    return pid, joined


def needed(env):
    """命令前面写了 DEVSLOT_NEED_MIB=数字，就把这个数一起报上去，超过单条上限的代理当场拒绝。"""
    text = env.get(b"DEVSLOT_NEED_MIB", b"").decode("ascii", "replace").strip()
    return {} if not text else dict(need_mib=int(text) if text.isdecimal() and len(text) < 10 else text[:20])


class Run:
    def __init__(self, path, argv, env):
        self.path, self.argv, self.env = path, argv, env
        self.child = None
        self.interrupt_at = None
        self.queued_at = time.monotonic()
        self.told = False

    def on_signal(self, number, _frame):
        if self.child is None:
            signal.signal(number, signal.SIG_DFL)   # 还没开跑：照常退出，代理看到断开就撤掉排队
            os.kill(os.getpid(), number)
        elif number == signal.SIGINT:
            self.interrupt_at = time.monotonic() + 1    # 整组收到时子进程自己会处理，别再发一次
        else:
            os.kill(self.child, number)

    def wait_child(self, line):
        """等子进程结束。返回 (退出码, 代理抢先说的话)；代理断开时后者是空表。"""
        handle, early = os.pidfd_open(self.child), None
        try:
            while True:
                poll = select.poll()
                poll.register(handle, select.POLLIN)
                if early is None:
                    poll.register(line.sock, select.POLLIN)
                ready = dict(poll.poll(500))
                if self.interrupt_at and time.monotonic() > self.interrupt_at:
                    self.interrupt_at = None
                    os.kill(self.child, signal.SIGINT)
                if handle in ready:
                    _, status = os.waitpid(self.child, 0)
                    self.child = None
                    code = os.waitstatus_to_exitcode(status)
                    return (128 - code if code < 0 else code), early
                if early is None and line.sock.fileno() in ready:
                    early = self.hear(line, 5)
                    if not early:                   # 代理没了，结果没人能确认，不再往下跑
                        os.kill(self.child, signal.SIGKILL)
        finally:
            os.close(handle)

    def go(self):
        try:
            line = Line(self.path, 3)
            line.send(op="run", v=1, label=os.path.basename(self.argv[0])[:40], **needed(self.env))
            word = line.read(30)
        except (OSError, ValueError, TimeoutError):
            return direct(self.argv, self.env, "连不上试跑代理")
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT):
            signal.signal(number, self.on_signal)
        while True:
            event = (word or {}).get("ev")
            if event == "nested":           # 已经在一条试跑里，不再开第二条
                line.sock.close()
                return execute(self.argv, self.env)
            if event in (None, "down"):
                return direct(self.argv, self.env, (word or {}).get("why") or "试跑代理中途断开")
            if event == "refused":
                say(f"{word.get('why')}。本条没有运行，没有测试结论，不是测试失败")
                return RETRY
            if event == "go":
                if self.told:
                    say(f"排队 {time.monotonic() - self.queued_at:.0f} 秒，开始运行")
                self.child, joined = spawn(self.path, word["token"], self.argv, self.env)
                if not joined:                  # 原命令一次也没执行，换个办法再来是安全的
                    self.child = None
                    try:
                        line.send(op="unstarted", token=word["token"])
                    except OSError:
                        pass
                    word = self.hear(line, 30)
                    if word.get("outcome") == "requeue":
                        self.queued_at, self.told = time.monotonic(), True
                        say(f"{word['why']}，还没有开始，继续排队")
                        word = self.next_word(line)
                    continue
                code, answer = self.wait_child(line)
                if answer is None:
                    answer = self.report(line, code, word["token"])
                if answer.get("ev") != "done":
                    say("试跑代理中途断开，本条已停，没有测试结论，不是测试失败。它不会自动重跑，需要结论就重新执行这一条")
                    return RETRY
                outcome, why = answer.get("outcome"), answer.get("why") or ""
                if outcome == "ok":
                    if why:
                        say(why)
                    return code
                say(why)                        # 执行过又被停的，绝不自动重跑
                return int(answer.get("code") or RETRY)
            word = self.next_word(line)

    @staticmethod
    def hear(line, wait):
        try:
            return line.read(wait) or {}
        except (OSError, ValueError, TimeoutError):
            return {}

    def report(self, line, code, token):
        """报告退出码，等代理说结局。代理可能刚好先开口，所以发不出去也要读。"""
        try:
            line.send(op="exit", code=code, token=token)
        except OSError:
            pass
        return self.hear(line, 30)

    def next_word(self, line):
        while True:
            try:
                return line.read(QUIET if not self.told else 3600)
            except TimeoutError:
                if not self.told:
                    self.told = True
                    say("开发位里暂时没有余量，正在排队，不用重发")
            except (OSError, ValueError):
                return None


def main(argv):
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        say("用法：devslot_run.py 命令 参数…")
        return 2
    env = first_environment()
    path = env.get(b"DEVSLOT_SOCKET", b"").decode(errors="surrogateescape")
    if not path:
        return direct(argv, env, "这里不是开发 slot")
    return Run(path, argv, env).go()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
