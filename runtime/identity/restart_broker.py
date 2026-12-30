#!/usr/bin/python3 -IBS
"""restart_broker.py mac|nodeb [--look|--stop]    重启一端的 broker，让它换上磁盘上的新程序

--look 只读：报出 broker 的进程号、程序摘要、执行容器号，现在能不能重启。
执行容器号从那一端 broker 自己的 profile.json 读，再和实际在跑的容器核对，对不上就什么都不动。期限、配置和用过的凭证都不改。
Mac 这一端的 broker 在 Colima 虚拟机里，它的程序从续期程序目录的 short-brokers/mac/broker.py 送进去，旧的一份留在旁边的目录里。
退回用同一条命令：文件退回以后再跑一次。成功退出 0，没动过现役退出 1，停下以后没能起来退出 3。"""
import base64
import json
import os
import plistlib
import pwd
import shlex
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLIMA = ["@@COLIMA_BIN@@", "--profile", "default", "ssh", "--"]
ENV = {"PATH": "@@LOCAL_BIN_DIR@@:/usr/local/bin:/usr/bin:/bin", "HOME": pwd.getpwuid(os.getuid()).pw_dir, "LANG": "C"}


def release():
    """The folder of the live renewal program, from its own agent's file."""
    found = [path for path in (Path(ENV["HOME"])/"Library/LaunchAgents").glob("*.@@NAMESPACE@@.production-identity-window.plist") if path.name[0] != "."]
    if len(found) != 1:
        raise ValueError("续期程序的启动项应该正好一份")
    return Path(plistlib.loads(found[0].read_bytes())["ProgramArguments"][2]).parents[1]


def ssh():
    """The way to NODEB that the live programs use themselves."""
    space = {"__name__": "contract", "__file__": str(base())}
    exec(compile(base().read_text(), str(base()), "exec"), space)
    return space["SSH"]


def base():
    text = (release()/"continuity/window-rotation.py").read_text()
    where = text[text.index("sys.path.extend("):].split("'")[1]
    return Path(where)/"contract.py"


def ask(site, look=True, *, stop=False, login=None, ensure=False, prefix=""):
    """What the program below reports from that end."""
    request = {"site": site, "look": look, "stop": stop, "ensure": ensure}
    if site == "mac" and not look and not stop:
        request["program"] = base64.b64encode((release()/"short-brokers/mac/broker.py").read_bytes()).decode()
    argv = ["/usr/bin/python3", "-IBS", "-c", prefix+(HERE/"broker_host.py").read_text()]
    if site=="mac":
        cmd=[*COLIMA,*argv]
    else:
        if login is not None:
            if not login or login.startswith("-") or any(c.isspace() for c in login):
                raise ValueError("NODEB SSH")
            route=["/usr/bin/ssh","-oBatchMode=yes","-oConnectTimeout=6","-oControlPath=none","-oForwardAgent=no","--",login]
        else:
            route=ssh()
        cmd=[*route,shlex.join(argv)]
    done = subprocess.run(cmd, input=json.dumps(request).encode(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV, timeout=195 if prefix else 60)
    if done.returncode or not done.stdout:
        lines = done.stderr.decode(errors="replace").strip().splitlines()
        error = ValueError("%s：%s" % (site, lines[-1][:300] if lines else "没有回话，退出码 %d" % done.returncode))
        error.stopped = done.returncode == 3
        raise error
    return json.loads(done.stdout)


def main(args):
    if not args or args[0] not in ("mac", "nodeb") or args[1:] not in ([], ["--look"], ["--stop"]):
        print(__doc__, file=sys.stderr)
        return 1
    try:
        print(json.dumps(ask(args[0], args[1:] == ["--look"], stop=args[1:] == ["--stop"]), sort_keys=True))
        return 0
    except subprocess.TimeoutExpired:
        print(args[0]+"：60 秒没有回话，不知道做到哪一步。用 --look 看", file=sys.stderr)
        return 3
    except (OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        return 3 if getattr(error, "stopped", False) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
