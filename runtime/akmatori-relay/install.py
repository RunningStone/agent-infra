#!/usr/bin/env python3
"""安装、核对并可退回 Colima 虚拟机里的 akmatori-relay。"""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from integration.engine import DEFAULT_URL
from integration.render import Refuse
from integration import sites

SITE = sites.current
PROJECT = SITE.values["COMPOSE_PROJECT"]
NAME = SITE.values["RELAY_NAME"]
if not re.fullmatch(r"[a-z][a-z0-9-]*", NAME):
    raise Refuse("转发服务名无效")
AGENT_CONTAINER = f"{PROJECT}-akmatori-agent-1"
POSTGRES_CONTAINER = f"{PROJECT}-postgres-1"
RELAY_NETWORK = SITE.values["RELAY_NETWORK"]
SERVICE_NAME = NAME + ".service"
RELAY_REL = f".local/lib/{NAME}/relay.py"
SERVICE_REL = ".config/systemd/user/" + SERVICE_NAME
LISTEN_PORT = 18317
UPSTREAM_PORT = 8317
WAIT_SECONDS = 10.0
AGENT_WAIT_SECONDS = 5.0
POLL_INTERVAL = 0.2
BASELINE_RELAY_SHA256 = "sha256:" + SITE.values["RELAY_BASELINE_SHA256"]
DEFAULT_STATE = SITE.root / NAME

REMOTE_READ = """
import hashlib, json, os, stat
from pathlib import Path
home = Path.home()
result = {}
for key, rel in json.loads(input_data):
    path = home / rel
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or path.resolve() != path:
        raise SystemExit(f"不是普通文件：{path}")
    raw = path.read_bytes()
    result[key] = {
        "path": str(path),
        "mode": "%04o" % stat.S_IMODE(info.st_mode),
        "sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "b64": __import__("base64").b64encode(raw).decode("ascii"),
    }
print(json.dumps(result))
"""

REMOTE_WRITE = """
import base64, hashlib, json, os
from pathlib import Path
home = Path.home()
out = {}
for item in json.loads(input_data):
    target = home / item["rel"]
    raw = base64.b64decode(item["b64"].encode("ascii"))
    target.parent.mkdir(parents=True, exist_ok=True)
    spare = target.with_name("." + target.name + ".new")
    spare.unlink(missing_ok=True)
    with os.fdopen(os.open(spare, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
        f.write(raw)
        os.fchmod(f.fileno(), int(item["mode"], 8))
        f.flush()
        os.fsync(f.fileno())
    os.replace(spare, target)
    dir_fd = os.open(target.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    out[item["rel"]] = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
print(json.dumps(out))
"""

REMOTE_RESTART_AND_CHECK = """
import http.client, json, os, subprocess, sys, time
args = json.loads(input_data)
runtime = f"/run/user/{os.getuid()}"
env = {**os.environ, "XDG_RUNTIME_DIR": runtime, "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus"}
systemctl = os.environ.get("AKMATORI_RELAY_SYSTEMCTL", "/usr/bin/systemctl")
def ctl(*words):
    return subprocess.run([systemctl, "--user", *words], stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=30, env=env)
def fail(message):
    print(message, file=sys.stderr, flush=True)
    raise SystemExit(1)
if args["restart"]:
    for cmd in (("daemon-reload",), ("restart", args["service"])):
        r = ctl(*cmd)
        if r.returncode:
            detail = (r.stderr or r.stdout).strip()
            fail(f"systemctl {' '.join(cmd)} 失败（退出码 {r.returncode}）：{detail}")
deadline = time.monotonic() + float(args.get("wait_seconds", 0.0))
interval = float(args.get("poll_interval", 0.2))
last_error = None
while True:
    active = ctl("is-active", args["service"])
    reload_prop = ctl("show", args["service"], "--property=NeedDaemonReload")
    active_ok = active.returncode == 0 and active.stdout.strip() == "active"
    reload_ok = reload_prop.returncode == 0 and reload_prop.stdout.strip() == "NeedDaemonReload=no"
    if active_ok and reload_ok:
        conn = http.client.HTTPConnection(args["listen_ip"], args["port"], timeout=2)
        try:
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", "replace")
            break
        except (OSError, http.client.HTTPException) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        finally:
            conn.close()
    else:
        if not active_ok:
            last_error = f"is-active={active.stdout.strip()!r} (rc={active.returncode}, stderr={active.stderr.strip()!r})"
        else:
            last_error = f"NeedDaemonReload={reload_prop.stdout.strip()!r} (rc={reload_prop.returncode})"
    if not args["restart"] or time.monotonic() >= deadline:
        if not active_ok:
            fail(f"服务未激活：{last_error}")
        if not reload_ok:
            fail(f"systemd 单元未重载：{last_error}")
        fail(f"等待 {args['listen_ip']}:{args['port']}/healthz 监听超时（{args.get('wait_seconds', 0)} 秒）：{last_error}")
    time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
print(json.dumps({"active": active.stdout.strip(), "reload": reload_prop.stdout.strip(),
                  "non_agent_status": resp.status, "non_agent_body": body}))
"""

REMOTE_RESOLVE = """
import socket
print(socket.gethostbyname("host.lima.internal"))
"""


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def private_open(path, flags):
    return os.open(path, flags, 0o600)


def write_private(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fresh = path.with_name(path.name + ".new")
    fresh.unlink(missing_ok=True)
    with open(fresh, "xb", opener=private_open) as stream:
        stream.write(text if isinstance(text, bytes) else text.encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(fresh, mode)
    os.replace(fresh, path)


@contextlib.contextmanager
def state_lock(state_dir):
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state_dir, 0o700)
    with open(state_dir / "lock", "w", encoding="utf-8", opener=private_open) as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refuse("另一个 akmatori-relay 安装进程正在运行，等它做完再试")
        yield stream.fileno()


def ipv4(text, label):
    try:
        addr = ipaddress.IPv4Address(text.strip())
    except ValueError as error:
        raise Refuse(f"{label} 不是有效的 IPv4 地址：{text!r}") from error
    return str(addr)


class Runner:
    def __init__(self, docker_host=DEFAULT_URL, hold=()):
        self.docker_host = docker_host
        self.hold = hold

    def _run(self, command, data=None, timeout=30, env=None):
        clean = {"PATH": SITE.tool_path}
        for key in ("HOME", "DOCKER_CONFIG"):
            if key in os.environ:
                clean[key] = os.environ[key]
        clean.update(env or {})
        try:
            done = subprocess.run(
                command, input=data, capture_output=True, text=True, timeout=timeout,
                env=clean, pass_fds=self.hold,
            )
        except FileNotFoundError as error:
            raise Refuse(f"找不到命令：{command[0]}") from error
        except subprocess.TimeoutExpired as error:
            raise Refuse(f"{command[0]} 超时（{timeout} 秒）") from error
        if done.returncode:
            parts = [f"{command[0]} 失败（退出码 {done.returncode}）"]
            stderr = (done.stderr or "").strip()
            stdout = (done.stdout or "").strip()
            if stderr:
                parts.append(f"stderr: {stderr}")
            if stdout:
                parts.append(f"stdout: {stdout}")
            raise Refuse("\n".join(parts))
        return done.stdout

    def docker(self, *args, timeout=30):
        return self._run(["docker", "--host", self.docker_host, *map(str, args)], timeout=timeout)

    def colima_python(self, code, payload=None, timeout=30):
        prelude = "import json, sys\ninput_data = sys.stdin.read()\n"
        data = json.dumps(payload) if payload is not None else ""
        return self._run(["colima", "ssh", "--", "/usr/bin/python3", "-IBS", "-c", prelude + code], data=data, timeout=timeout)


def discover_addresses(runner):
    net_rows = json.loads(runner.docker("network", "inspect", RELAY_NETWORK))
    if len(net_rows) != 1:
        raise Refuse(f"找不到唯一网络 {RELAY_NETWORK}")
    ipam = (net_rows[0].get("IPAM") or {}).get("Config") or []
    if len(ipam) != 1 or not ipam[0].get("Gateway"):
        raise Refuse(f"网络 {RELAY_NETWORK} 缺少唯一 IPAM 网关")
    listen_ip = ipv4(ipam[0]["Gateway"], f"{RELAY_NETWORK} 网关")

    containers = json.loads(runner.docker("inspect", AGENT_CONTAINER))
    if len(containers) != 1:
        raise Refuse(f"找不到唯一容器 {AGENT_CONTAINER}")
    net_info = ((containers[0].get("NetworkSettings") or {}).get("Networks") or {}).get(RELAY_NETWORK)
    if not net_info:
        raise Refuse(f"{AGENT_CONTAINER} 未接入网络 {RELAY_NETWORK}")
    raw_agent = net_info.get("IPAddress") or (net_info.get("IPAMConfig") or {}).get("IPv4Address") or ""
    agent_ip = ipv4(raw_agent.split("/", 1)[0], f"{AGENT_CONTAINER} 地址")

    net_containers = net_rows[0].get("Containers") or {}
    cid = containers[0].get("Id")
    if cid and cid in net_containers:
        listed = (net_containers[cid].get("IPv4Address") or "").split("/", 1)[0]
        if listed and ipv4(listed, f"{RELAY_NETWORK} 成员地址") != agent_ip:
            raise Refuse(f"网络 {RELAY_NETWORK} 登记的 agent 地址与容器 inspect 不一致")

    upstream_ip = ipv4(runner.colima_python(REMOTE_RESOLVE).strip(), "host.lima.internal")
    return {"listen": listen_ip, "agent": agent_ip, "upstream": upstream_ip}


def parse_baseline_addresses(relay_text):
    m_listen = re.search(r'^\s*LISTEN_ADDRESS\s*=\s*\(\s*"([^"]+)"\s*,\s*(\d+)\s*\)', relay_text, re.M)
    m_agent = re.search(r'^\s*AGENT_ADDRESS\s*=\s*"([^"]+)"', relay_text, re.M)
    m_upstream = re.search(r'^\s*VIBEPROXY_ADDRESS\s*=\s*\(\s*"([^"]+)"\s*,\s*(\d+)\s*\)', relay_text, re.M)
    if not (m_listen and m_agent and m_upstream):
        raise Refuse("线上旧版 relay.py 无法解析三个地址，已停止")
    if int(m_listen.group(2)) != LISTEN_PORT or int(m_upstream.group(2)) != UPSTREAM_PORT:
        raise Refuse("线上旧版 relay.py 端口与预期不符，已停止")
    return {
        "listen": ipv4(m_listen.group(1), "旧 relay LISTEN_ADDRESS"),
        "agent": ipv4(m_agent.group(1), "旧 relay AGENT_ADDRESS"),
        "upstream": ipv4(m_upstream.group(1), "旧 relay VIBEPROXY_ADDRESS"),
    }


def parse_service_addresses(service_text):
    m = re.search(
        r"^ExecStart=.*?\s--listen\s+(\S+)\s+--agent\s+(\S+)\s+--upstream\s+(\S+)\s*$",
        service_text, re.M,
    )
    if not m:
        raise Refuse("服务文件缺少 --listen/--agent/--upstream 参数")
    return {
        "listen": ipv4(m.group(1), "服务文件 --listen"),
        "agent": ipv4(m.group(2), "服务文件 --agent"),
        "upstream": ipv4(m.group(3), "服务文件 --upstream"),
    }


def verify_addresses_match(expected, actual, source_name):
    for key in ("listen", "agent", "upstream"):
        if expected[key] != actual[key]:
            raise Refuse(f"{source_name} 中的 {key} 地址与现场探测结果不一致，已停止且未做任何修改")


def check_no_running_investigations(runner):
    sql = "SELECT count(*) FROM public.agent_runs WHERE status = 'running'"
    out = runner.docker(
        "exec", "--env", "PGOPTIONS=-c default_transaction_read_only=on",
        POSTGRES_CONTAINER, "psql", "-XAt", "-v", "ON_ERROR_STOP=1",
        "-U", "akmatori", "-d", "akmatori", "-c", sql,
        timeout=15,
    ).strip()
    if out != "0":
        raise Refuse(f"仍有正在运行的调查（count={out}），先等结束再操作")


def render_target(addresses):
    relay_bytes = SITE.text("akmatori-relay/relay.py").encode()
    service_template = SITE.text("akmatori-relay/akmatori-relay.service")
    service_bytes = service_template.format(
        listen_ip=addresses["listen"],
        agent_ip=addresses["agent"],
        upstream_ip=addresses["upstream"],
    ).encode("utf-8")
    return {
        "relay": {"rel": RELAY_REL, "bytes": relay_bytes, "sha256": digest(relay_bytes), "mode": "0644"},
        "service": {"rel": SERVICE_REL, "bytes": service_bytes, "sha256": digest(service_bytes), "mode": "0644"},
    }


def read_live(runner):
    raw = runner.colima_python(REMOTE_READ, [("relay", RELAY_REL), ("service", SERVICE_REL)])
    data = json.loads(raw)
    for key in ("relay", "service"):
        data[key]["bytes"] = base64.b64decode(data[key]["b64"].encode("ascii"))
    return data


def probe_agent_healthz(runner, listen_ip):
    script = (
        f"fetch('http://{listen_ip}:{LISTEN_PORT}/healthz')"
        ".then(async r => { const t = await r.text(); console.log(JSON.stringify({ok: true, status: r.status, body: t})); })"
        ".catch(e => { console.log(JSON.stringify({ok: false, error: e.message || String(e)})); })"
    )
    agent_raw = runner.docker("exec", AGENT_CONTAINER, "node", "-e", script, timeout=15)
    try:
        return json.loads(agent_raw.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as error:
        raise Refuse(f"agent 访问 /healthz 返回无法解析：{agent_raw!r}") from error


def verify_running_relay(runner, addresses, restart=False, wait_seconds=WAIT_SECONDS,
                         agent_wait_seconds=AGENT_WAIT_SECONDS, poll_interval=POLL_INTERVAL):
    payload = {
        "service": SERVICE_NAME,
        "listen_ip": addresses["listen"],
        "port": LISTEN_PORT,
        "restart": restart,
        "wait_seconds": wait_seconds if restart else 0.0,
        "poll_interval": poll_interval,
    }
    raw = runner.colima_python(
        REMOTE_RESTART_AND_CHECK,
        payload,
        timeout=int(max(45, wait_seconds + 35)),
    )
    info = json.loads(raw)
    if info.get("non_agent_status") != 403:
        raise Refuse(f"非 agent 地址访问 /healthz 应回 403，实际回 {info.get('non_agent_status')}")
    deadline = time.monotonic() + (agent_wait_seconds if restart else 0.0)
    while True:
        agent_reply = probe_agent_healthz(runner, addresses["listen"])
        if agent_reply.get("ok"):
            if agent_reply.get("status") != 200 or "relay ready" not in agent_reply.get("body", ""):
                raise Refuse(f"agent 访问 /healthz 异常：{agent_reply}")
            break
        if not restart or time.monotonic() >= deadline:
            raise Refuse(f"agent 连接 /healthz 失败：{agent_reply.get('error') or agent_reply}")
        time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))


def write_remote_and_verify(runner, items):
    payload = [
        {"rel": item["rel"], "b64": base64.b64encode(item["bytes"]).decode("ascii"), "mode": item["mode"]}
        for item in items
    ]
    written = json.loads(runner.colima_python(REMOTE_WRITE, payload, timeout=30))
    for item in items:
        if written.get(item["rel"]) != item["sha256"]:
            raise Refuse(f"写入 {item['rel']} 后读回摘要不一致")


def load_backup(state_dir):
    path = state_dir / "backup.json"
    if not path.is_file():
        raise Refuse(f"找不到备份文件，无法退回：{path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != f"agent-infra.{NAME}/1":
        raise Refuse("备份文件格式不对")
    for key in ("relay", "service"):
        row = data[key]
        raw = base64.b64decode(row["b64"].encode("ascii"))
        if digest(raw) != row["sha256"]:
            raise Refuse(f"备份文件中的 {key} 摘要损坏")
        row["bytes"] = raw
    return data


def prepare(runner, state_dir):
    addresses = discover_addresses(runner)
    live = read_live(runner)
    if live["relay"]["sha256"] != BASELINE_RELAY_SHA256:
        raise Refuse(f"线上 relay.py 摘要不符：现为 {live['relay']['sha256']}，预期 {BASELINE_RELAY_SHA256}")
    parsed = parse_baseline_addresses(live["relay"]["bytes"].decode("utf-8"))
    verify_addresses_match(addresses, parsed, "线上 relay.py")
    check_no_running_investigations(runner)
    target = render_target(addresses)
    plan = {
        "schema": f"agent-infra.{NAME}-prepare/1",
        "baseline_relay_sha256": BASELINE_RELAY_SHA256,
        "target_relay_sha256": target["relay"]["sha256"],
        "target_service_sha256": target["service"]["sha256"],
    }
    write_private(state_dir / "prepared.json", json.dumps(plan, ensure_ascii=False, indent=2) + "\n")
    print(f"预备通过：装前摘要与三个地址均核对一致，无运行中调查，新 relay 摘要 {target['relay']['sha256']}")
    return 0


def check(runner, before=False):
    addresses = discover_addresses(runner)
    live = read_live(runner)
    if before:
        if live["relay"]["sha256"] != BASELINE_RELAY_SHA256:
            raise Refuse(f"装前 relay.py 摘要不符：现为 {live['relay']['sha256']}，预期 {BASELINE_RELAY_SHA256}")
        parsed = parse_baseline_addresses(live["relay"]["bytes"].decode("utf-8"))
        verify_addresses_match(addresses, parsed, "线上 relay.py")
        check_no_running_investigations(runner)
        verify_running_relay(runner, addresses, restart=False)
        print("装前核对通过：旧文件摘要、三个地址、无运行中调查与当前转发状态均正常")
        return 0
    target = render_target(addresses)
    if live["relay"]["sha256"] != target["relay"]["sha256"]:
        raise Refuse(f"relay.py 未达到目标摘要：{live['relay']['sha256']} != {target['relay']['sha256']}")
    if live["service"]["sha256"] != target["service"]["sha256"]:
        raise Refuse(f"akmatori-relay.service 未达到目标摘要：{live['service']['sha256']} != {target['service']['sha256']}")
    parsed = parse_service_addresses(live["service"]["bytes"].decode("utf-8"))
    verify_addresses_match(addresses, parsed, "已安装服务文件")
    verify_running_relay(runner, addresses, restart=False)
    print(f"核对通过：relay.py 与服务文件摘要一致，三个地址匹配，{SERVICE_NAME} 运行正常")
    return 0


def restore_from_backup(runner, backup, addresses, wait_seconds=WAIT_SECONDS,
                        agent_wait_seconds=AGENT_WAIT_SECONDS, poll_interval=POLL_INTERVAL):
    write_remote_and_verify(runner, [backup["relay"], backup["service"]])
    verify_running_relay(
        runner, addresses, restart=True,
        wait_seconds=wait_seconds, agent_wait_seconds=agent_wait_seconds, poll_interval=poll_interval,
    )
    restored = read_live(runner)
    if restored["relay"]["sha256"] != backup["relay"]["sha256"] or restored["service"]["sha256"] != backup["service"]["sha256"]:
        raise Refuse("退回后读回摘要与备份不一致")


def apply(runner, state_dir, wait_seconds=WAIT_SECONDS, agent_wait_seconds=AGENT_WAIT_SECONDS,
          poll_interval=POLL_INTERVAL):
    addresses = discover_addresses(runner)
    live = read_live(runner)
    target = render_target(addresses)
    backup_path = state_dir / "backup.json"

    if live["relay"]["sha256"] == target["relay"]["sha256"] and live["service"]["sha256"] == target["service"]["sha256"]:
        verify_running_relay(runner, addresses, restart=False)
        print(f"已是目标版本（{target['relay']['sha256']}）且核对通过，无需重启")
        return 0

    if not (backup_path.is_file() and live["relay"]["sha256"] == target["relay"]["sha256"]):
        if live["relay"]["sha256"] != BASELINE_RELAY_SHA256:
            raise Refuse(f"装前 relay.py 摘要不符：现为 {live['relay']['sha256']}，预期 {BASELINE_RELAY_SHA256}")
        parsed = parse_baseline_addresses(live["relay"]["bytes"].decode("utf-8"))
        verify_addresses_match(addresses, parsed, "线上 relay.py")
    check_no_running_investigations(runner)

    if not backup_path.is_file():
        backup_doc = {
            "schema": f"agent-infra.{NAME}/1",
            "relay": {
                "rel": RELAY_REL,
                "mode": live["relay"]["mode"],
                "sha256": live["relay"]["sha256"],
                "b64": base64.b64encode(live["relay"]["bytes"]).decode("ascii"),
            },
            "service": {
                "rel": SERVICE_REL,
                "mode": live["service"]["mode"],
                "sha256": live["service"]["sha256"],
                "b64": base64.b64encode(live["service"]["bytes"]).decode("ascii"),
            },
        }
        write_private(backup_path, json.dumps(backup_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        load_backup(state_dir)
        print(f"已备份旧版 relay 与服务文件：{backup_path}")
    else:
        existing = load_backup(state_dir)
        if existing["relay"]["sha256"] != BASELINE_RELAY_SHA256:
            raise Refuse(f"已有备份中的 relay.py 摘要不是装前版本：{existing['relay']['sha256']}")
        print(f"复用已有备份：{backup_path}")

    backup = load_backup(state_dir)
    try:
        write_remote_and_verify(runner, [target["relay"], target["service"]])
        verify_running_relay(
            runner, addresses, restart=True,
            wait_seconds=wait_seconds, agent_wait_seconds=agent_wait_seconds, poll_interval=poll_interval,
        )
        after = read_live(runner)
        if after["relay"]["sha256"] != target["relay"]["sha256"] or after["service"]["sha256"] != target["service"]["sha256"]:
            raise Refuse("安装后读回摘要与目标不一致")
    except Exception as error:
        print(f"安装或核对失败：{error}", file=sys.stderr)
        print("正在按备份退回...", file=sys.stderr)
        try:
            restore_from_backup(
                runner, backup, addresses,
                wait_seconds=wait_seconds, agent_wait_seconds=agent_wait_seconds, poll_interval=poll_interval,
            )
            print("已退回装前版本并重启转发服务（文件摘要与运行状态均已核对）", file=sys.stderr)
        except Exception as rollback_error:
            try:
                after_back = read_live(runner)
                files_restored = (
                    after_back["relay"]["sha256"] == backup["relay"]["sha256"]
                    and after_back["service"]["sha256"] == backup["service"]["sha256"]
                )
            except Exception:
                files_restored = False
            if files_restored:
                print(
                    f"文件已退回装前版本（摘要一致），但转发服务重启后核对未通过：{rollback_error}",
                    file=sys.stderr,
                )
            else:
                print(f"自动退回失败（未恢复到装前文件）：{rollback_error}", file=sys.stderr)
        return 1

    print(f"安装完成：{SERVICE_NAME} 已重启并核对通过（relay {target['relay']['sha256']}）")
    return 0


def back(runner, state_dir, wait_seconds=WAIT_SECONDS, agent_wait_seconds=AGENT_WAIT_SECONDS,
         poll_interval=POLL_INTERVAL):
    backup = load_backup(state_dir)
    addresses = discover_addresses(runner)
    target = render_target(addresses)
    live = read_live(runner)
    if live["relay"]["sha256"] not in (backup["relay"]["sha256"], target["relay"]["sha256"]):
        raise Refuse(f"线上 relay.py 不是装前备份也不是本次安装版本：{live['relay']['sha256']}")
    if live["relay"]["sha256"] == backup["relay"]["sha256"] and live["service"]["sha256"] == backup["service"]["sha256"]:
        verify_running_relay(runner, addresses, restart=False)
        print(f"当前已是装前备份版本（{backup['relay']['sha256']}），无需重启")
        return 0
    check_no_running_investigations(runner)
    restore_from_backup(
        runner, backup, addresses,
        wait_seconds=wait_seconds, agent_wait_seconds=agent_wait_seconds, poll_interval=poll_interval,
    )
    print(f"退回完成：已退回 {backup['relay']['sha256']} 并重启 {SERVICE_NAME}")
    return 0


def main(argv=None):
    sites.select()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verb", choices=("prepare", "apply", "check", "back"))
    parser.add_argument("--docker-host", default=DEFAULT_URL)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--before", action="store_true", help="装前只读核对（仅用于 check）")
    options = parser.parse_args(argv)
    if options.before and options.verb != "check":
        parser.error("--before 只能用于 check")
    os.umask(0o077)
    try:
        if options.verb == "check":
            return check(Runner(options.docker_host), before=options.before)
        with state_lock(options.state) as held:
            runner = Runner(options.docker_host, (held,))
            if options.verb == "prepare":
                return prepare(runner, options.state)
            if options.verb == "apply":
                return apply(runner, options.state)
            return back(runner, options.state)
    except Refuse as error:
        print(f"拒绝：{error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
