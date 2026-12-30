#!/usr/bin/env python3
"""隔离验收的唯一入口。只执行下面清单里的命令，而且先核对目标就是登记过的那台测试机，有一条不符就不动手。

要先设好 BOX（测试目录）、DOCKER（测试虚拟机的地址）和 AGENT_INFRA_HOME，见 docs/ACCEPTANCE.md。
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
from integration.engine import DEFAULT_URL, Engine  # noqa: E402
from integration.preflight import profile_of  # noqa: E402
from integration.release import Home  # noqa: E402
from integration.render import MODULES, Refuse, build, load_settings  # noqa: E402
from tests.acceptance import readings  # noqa: E402

RECEIVER = "akmatori-private-alert-ingress"     # 只在测试虚拟机的内部网络里有的名字
PROJECT = "agent-infra"
LONG_JOBS = ("printf 'executable=/bin/sleep\\narguments=90\\ntransfer_executable=false\\nshould_transfer_files=YES\\n"
             "when_to_transfer_output=ON_EXIT\\nrequest_cpus=1\\nrequest_memory=64MB\\nrequest_disk=32MB\\nlog=long.log\\nqueue 2\\n'"
             " > long.sub && condor_submit -terse long.sub")
AMTOOL = ("amtool", "--alertmanager.url=http://127.0.0.1:9093", "silence")
# 名称: docker 的参数。%s 换成项目名
FIXED = {
    "job": ["exec", "-i", "-u", "submituser", "%s-submit-1", "sh"],
    "long-jobs": ["exec", "-u", "submituser", "-w", "/home/submituser", "%s-submit-1", "sh", "-c", LONG_JOBS],
    "queue": ["exec", "%s-submit-1", "condor_q", "-allusers", "-af:j", "JobStatus", "NumJobStarts"],
    "history": ["exec", "%s-submit-1", "condor_history", "-limit", "50", "-af:j", "NumJobStarts", "ExitCode"],
    "hold-jobs": ["exec", "%s-submit-1", "condor_hold", "-all"],
    "release-jobs": ["exec", "%s-submit-1", "condor_release", "-all"],
    "kill-submit": ["kill", "%s-submit-1"],
    "drop-prometheus": ["rm", "-f", "%s-prometheus-1"],
    "alert-token": ["exec", "-i", "%s-alertmanager-1", "sh", "-c", 'umask 077; tr -d "\\r\\n" > /alertmanager/akmatori.bearer'],
    "silence": ["exec", "%s-alertmanager-1", *AMTOOL, "add", "--author=acceptance", "--comment=acceptance",
                "--duration=30d", "alertname=NeverFires"],
    "silences": ["exec", "%s-alertmanager-1", *AMTOOL, "query"],
    "extra-network": ["network", "connect", "%s_web", "%s-alertmanager-1"],
    "drop-network": ["network", "disconnect", "%s_web", "%s-alertmanager-1"],
    "forget-owner": ["volume", "rm", "%s.deployment"],
}
# 这个脚本自己回答的，都只读。后两条可以带参数：一个时刻，或者一条告警的编号和开始时刻
OWN = re.compile(r"snapshot|secrets|targets|rules|samples(?: \d{10})?|alerts(?: [0-9a-f]{16} \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)?")
COMMANDS = ("init", "check", "up", "status", "stop", "upgrade", "rollback", "compare")
WORD = re.compile("|".join(("--yes|--adopt|--read-containers|--accept|exec|cp|[0-9a-f]{8}", *MODULES)))
SECRETS = {"submit": "/etc/condor/passwords-orig.d/POOL", "grafana": "/run/key/password", "postgres": "/dbkey/password",
           "akmatori-api": "/secret/password", "proxy": "/auth/password"}
ALERT_TOKEN = {"alertmanager": "/alertmanager/akmatori.bearer"}     # 接上告警以后才有，是人自己定的
# 在测试虚拟机里看每个进程真正的环境变量和参数。docker inspect 只有写在定义里的，看不到程序自己从文件读进去的
PROCESSES = ('cd /proc; for p in [0-9]*; do for f in environ cmdline; do printf "\\n@@ %s %s %s\\n" "$f" "$p" "$(cat $p/cgroup)"; '
             'cat $p/$f; done; done 2>/dev/null; printf "\\n@@ end\\n"')


def ask(*command, text=True):
    """读一样东西。读不到就拒绝。"""
    done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=text, timeout=60)
    if done.returncode:
        raise Refuse(f"{' '.join(command[:1] + command[3:5])} 没读到")
    return done.stdout if text else done.stdout + done.stderr


def engine_id(url):
    found = ask("docker", "--host", url, "info", "--format", "{{.ID}}").strip()
    if not found:
        raise Refuse("读不到 Docker 的编号")
    return found


def inside(path, box):
    return os.path.realpath(path).startswith(os.path.realpath(box) + os.sep)


def surroundings(url, box):
    """测试目录和虚拟机本身哪里不对。"""
    found = []

    def unreadable(error):
        raise error

    if os.path.islink(box):
        found.append("测试目录本身是软链")
    for folder, folders, files in os.walk(box, onerror=unreadable):
        found += [f"测试目录里有软链 {name}" for name in folders + files if os.path.islink(os.path.join(folder, name))]
    config = Path.home() / ".colima" / (profile_of(url) or "default") / "colima.yaml"
    shared = re.findall(r"^ *- location: *\"?([^\"\n]+?)\"? *$", config.read_text(encoding="utf-8"), re.M)
    if url == DEFAULT_URL or not shared or {os.path.realpath(path) for path in shared} != {os.path.realpath(box)}:
        found.append("DOCKER 要写成测试虚拟机自己的 Colima 地址，它只能看到测试目录")
    return found


def register(url, box):
    """开始时做一次：记下测试机的编号，以后只认它。"""
    found = surroundings(url, box)
    here = engine_id(url)
    if here == engine_id(DEFAULT_URL):
        found.append("这就是线上那台 Docker")
    if any(str(path.relative_to(box)) not in ("first", "scratch", "logs") or not path.is_dir() for path in Path(box).rglob("*")):
        found.append("测试目录要是新的：只能有 first、scratch、logs 三个空目录")
    if ask("docker", "--host", url, "ps", "-aq").strip():
        found.append("测试机上已经有容器，要用一台全新的")
    if not found:
        with open(os.path.join(box, "engine.id"), "x", encoding="utf-8") as stream:
            stream.write(here)
    return found


def strange(engine, compose, files, box):
    """一份将要执行的 Compose 哪里会碰到测试目录以外，或者把告警送出去。"""
    found = []
    for name, row in compose["services"].items():
        for mount in row.get("volumes") or []:
            if mount["type"] not in ("bind", "volume") or mount["type"] == "bind" and not inside(mount["source"], box):
                found.append(f"{name} 会挂测试目录以外的地方")
        if row.get("privileged") or row.get("network_mode", "none") != "none" or \
                any(port.get("host_ip") != "127.0.0.1" for port in row.get("ports") or []):
            found.append(f"{name} 的权限、网络或端口超出了测试需要的")
        if name != "akmatori-api" and RECEIVER in str(row.get("networks")):
            found.append(f"{name} 冒用了告警接收端的名字")
    for kind in ("networks", "volumes"):
        found += [f"{key} 不是这个测试项目自己的" for key, row in (compose.get(kind) or {}).items()
                  if row.get("external") or not row["name"].startswith(engine.project + "_")]
    for path, content in files.items():
        if path.endswith("/alertmanager.yml"):
            for receiver in engine.read_yaml(content.decode())[0]["receivers"]:
                targets = receiver.get("webhook_configs") or []
                if set(receiver) - {"name", "webhook_configs"} or any(
                        urllib.parse.urlsplit(target["url"]).hostname != RECEIVER for target in targets):
                    found.append("告警会送到测试接收端以外的地方")
    return found


def problems(url, box, home, values):
    """哪里不像登记过的测试机。读不到的都会报错，由 main 拒绝。"""
    found = surroundings(url, box)
    here = engine_id(url)
    if here != Path(box, "engine.id").read_text(encoding="utf-8") or here == engine_id(DEFAULT_URL):
        found.append("不是登记过的那台测试机，或者和线上是同一台")
    if not inside(home, box):
        found.append("AGENT_INFRA_HOME 不在测试目录里")
    if os.path.lexists(os.path.join(home, "local.compose.yaml")):
        found.append("验收只用仓库自己的模板，部署目录里不能有 local.compose.yaml")
    if values["SITE"] != "single-host" or not values["PROJECT"].startswith(PROJECT):
        found.append(f"现场要用 single-host，项目名要以 {PROJECT} 开头")
    if found:
        return found
    engine, stored = Engine(url, values["PROJECT"]), Home(home)
    model = build(stored.path, engine, values, MODULES, {})
    found += strange(engine, model.compose, model.files, box)
    for folder in sorted(stored.path.glob("releases/*")):       # 退回时执行的是存下来的这些
        release = stored.load(folder.name)
        found += strange(engine, release.compose, {path: Path(path).read_bytes() for path in release.manifest["files"]}, box)
    return found


def command(url, box, project, words):
    """要执行的命令，逐个参数传递，不经过 shell。清单以外的一律拒绝，地址和部署目录只能由这里填。"""
    kind, rest = words[0], words[1:]
    if kind in FIXED and not rest:
        return ["docker", "--host", url, *(word.replace("%s", project) if "%s" in word else word for word in FIXED[kind])]
    if kind == "read-containers" and len(rest) == 1 and re.fullmatch(r"[\w./:-]+@sha256:[0-9a-f]{64}", rest[0]):
        return ["/bin/sh", str(ROOT / "tests/acceptance/read-containers.sh"), url, rest[0], os.path.join(box, "scratch")]
    if kind == "agent-infra" and rest and rest[0] in COMMANDS and all(map(WORD.fullmatch, rest[1:])):
        return [str(ROOT / "cli" / "agent-infra"), rest[0], "--docker-host", url, *rest[1:]]
    raise Refuse("清单里没有这条命令")


def containers(url):
    ids = ask("docker", "--host", url, "ps", "-aq", "--no-trunc").split()
    return json.loads(ask("docker", "--host", url, "inspect", *ids)) if ids else []


def snapshot(url):
    """每个容器的编号、镜像、启动时间、重启次数和数据卷，再列出全部网络、数据卷和镜像。前后各存一份来比。"""
    for item in sorted(containers(url), key=lambda item: item["Name"]):
        print(item["Name"], item["Id"][:12], item["Image"][7:19], item["State"]["StartedAt"], item["RestartCount"], item["State"]["Status"],
              *sorted(f"{mount['Name']}:{mount['Destination']}" for mount in item["Mounts"] if mount["Type"] == "volume"))
    for kind, what in (("network", "{{.Name}}"), ("volume", "{{.Name}}"), ("image", "{{.Repository}}@{{.Digest}}")):
        for line in sorted(ask("docker", "--host", url, kind, "ls", "--format", what).split()):
            print(kind, line)
    return 0


def main_processes(items):
    """{容器: 主进程是哪一个}。没在运行的、进程号不对的是空的。"""
    return {item["Name"].lstrip("/"): (item["Id"], str(item["State"]["Pid"]), item["State"]["StartedAt"])
            if item["State"]["Running"] and item["State"]["Pid"] > 0 else None for item in items}


def secrets(url, box, project, kept):
    """kept 里每个密钥的摘要，以及它们的原文出现在哪里。原文只在内存里，不打印。返回 0 没出现，1 出现了，3 有没核到的。"""
    values = {name: ask("docker", "--host", url, "exec", f"{project}-{name}-1", "cat", path).strip().encode()
              for name, path in kept.items()}
    if not all(values.values()):
        raise Refuse("有密钥是空的")
    for name, value in values.items():
        print(name, "sha256:" + hashlib.sha256(value).hexdigest())
    items = containers(url)
    before, names, read = main_processes(items), {item["Id"]: item["Name"].lstrip("/") for item in items}, set()
    places = [place for item in items for place in (
        (f"{names[item['Id']]} 的日志", ask("docker", "--host", url, "logs", item["Id"], text=False)),
        (f"{names[item['Id']]} 的 docker inspect", json.dumps(item).encode()))]
    said = ask("colima", "ssh", "--profile", profile_of(url), "--", "sudo", "sh", "-c", PROCESSES, text=False)
    if not said.rstrip().endswith(b"@@ end"):
        raise Refuse("进程没有读完")
    for part in said.split(b"\n@@ ")[1:-1]:
        head, _, body = part.partition(b"\n")
        owner, (what, number) = re.search(rb"[0-9a-f]{64}", head), head.decode().split()[:2]
        owner = owner and owner.group().decode()
        places.append((f"{names.get(owner, '别的容器') if owner else '虚拟机'} 的进程 {what}", body))
        if body:
            read.add((owner, number, what))
    after = main_processes(containers(url))
    # 存着密钥的这几个写死在上面，少一个都不算核过。别的容器只要在跑，也要读到
    wanted, unread = {f"{project}-{service}-1" for service in kept}, []
    wanted |= {name for found in (before, after) for name, one in found.items() if one}
    for name in sorted(wanted):
        one = before.get(name)
        if not one:
            unread.append(f"未核：{name} " + ("没在运行" if name in before else "没有这个容器"))
        elif after.get(name) != one:
            unread.append(f"未核：{name} 读的时候换了主进程")
        else:
            unread += [f"未核：{name} 的主进程 {what} 没有读到" for what in ("environ", "cmdline") if (*one[:2], what) not in read]
    places += [(str(path.relative_to(box)), path.read_bytes()) for path in Path(box).rglob("*") if path.is_file()]
    hits = sorted({f"{place} 里有 {name} 的密钥" for place, content in places for name, value in values.items() if value in content})
    print("\n".join([*unread, *hits]) or "别处都没有出现")
    return 3 if unread else 1 if hits else 0


def answer(url, box, values, words):
    """这个脚本自己回答的几条，都只读。"""
    engine, (kind, *rest) = Engine(url, values["PROJECT"]), words
    kept = dict(SECRETS, **(ALERT_TOKEN if values.get("AKMATORI_ALERT_SOURCE") else {}))
    return {"snapshot": lambda: snapshot(url), "secrets": lambda: secrets(url, box, engine.project, kept),
            "targets": lambda: readings.targets(engine), "rules": lambda: readings.rules(engine),
            "samples": lambda: readings.samples(engine, *rest),
            "alerts": lambda: readings.alerts(engine, values.get("AKMATORI_ALERT_SOURCE"), *rest)}[kind]()


def main(words):
    try:
        box, url, home = (os.environ[name] for name in ("BOX", "DOCKER", "AGENT_INFRA_HOME"))
        if words == ["register"]:
            found, wanted = register(url, box), None
        else:
            values = load_settings(Path(home))
            own = OWN.fullmatch(" ".join(words))
            wanted = None if own else command(url, box, values["PROJECT"], words or [""])
            found = problems(url, box, home, values)
            if own and not found:
                return answer(url, box, values, own.group().split(" "))
    except KeyError as name:
        found = [f"没有设，或者没读到 {name.args[0]}"]
    except (Refuse, OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError) as reason:
        found = [f"没核对完：{reason}"]
    if found:
        print("没有执行：\n" + "\n".join("  - " + line for line in found), file=sys.stderr)
        return 2
    if not wanted:
        print("登记好了，以后只认这台测试机")
        return 0
    if words == ["job"]:
        os.dup2(os.open(ROOT / "tests/acceptance/small-job.sh", os.O_RDONLY), 0)
    os.execvpe(wanted[0], wanted, dict(os.environ, ISOLATION_CHECKED="yes"))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
