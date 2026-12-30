"""Repository-only cutover actions, scoped to one user launch agent."""
import argparse
import datetime as dt
import json
import os
import plistlib
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from integration.storage import verify_execution

LABEL = "local.agent-infra.storage-preview"
DOMAIN = f"gui/{os.getuid()}"
SERVICE = DOMAIN + "/" + LABEL
PLIST = Path.home() / "Library/LaunchAgents" / (LABEL + ".plist")


def _default_base():
    if os.environ.get("AGENT_INFRA_STORAGE_DIR"):
        return Path(os.environ["AGENT_INFRA_STORAGE_DIR"])
    if PLIST.is_file() and not PLIST.is_symlink():
        try:
            wd = plistlib.loads(PLIST.read_bytes()).get("WorkingDirectory")
            if wd:
                return Path(wd)
        except Exception:
            pass
    return Path.home() / ".agent-infra/resident/storage"


BASE = _default_base()
ARGS = ["/usr/bin/python3", "-B", "-m", "integration.storage_schedule", "tick"]
NODES = tuple(x.strip() for x in os.environ.get("AGENT_INFRA_STORAGE_NODES", "Mac,Remote").split(",") if x.strip())


def _expected_nodes():
    site_file = BASE / "site.json"
    if site_file.is_file() and not site_file.is_symlink():
        try:
            cfg = json.loads(site_file.read_bytes())
            if cfg.get("node") and cfg.get("peer_node"):
                return (cfg["node"], cfg["peer_node"])
        except Exception:
            pass
    return NODES


def launchctl(*args, check=True):
    return subprocess.run(["/bin/launchctl", *args], check=check, capture_output=True,
                          timeout=10, text=True)


def loaded():
    """launchd's own words about the job, empty when it is not loaded."""
    result = launchctl("print", SERVICE, check=False)
    if result.returncode == 0:
        if str(PLIST) not in result.stdout:
            raise ValueError("同名服务来自其他路径，保留")
        return result.stdout
    if "Could not find service" not in result.stderr and result.returncode != 113:
        raise ValueError("无法核实用户域服务状态")
    return ""


def validate():
    if PLIST.is_symlink() or PLIST.stat().st_uid != os.getuid() or PLIST.stat().st_mode & 0o077:
        raise ValueError("启动文件权限不符")
    settings = plistlib.loads(PLIST.read_bytes())
    if (settings.get("Label") != LABEL or settings.get("WorkingDirectory") != str(BASE)
            or settings.get("ProgramArguments") != ARGS or settings.get("StartInterval") != 300):
        raise ValueError("启动文件与预览命令不符")
    result = subprocess.run(ARGS[:-1] + ["check"], cwd=BASE, check=True, capture_output=True, timeout=25)
    nodes = json.loads(result.stdout)
    for node in _expected_nodes():
        verify_execution(nodes[node], node)
        if nodes[node]["ok"] is not True:
            raise ValueError("节点检查未核")


def own_round(after, seconds):
    """The last round launchd ran itself. A check from a terminal has the terminal's rights: it can read
    folders macOS keeps from a background job, so it passes where the job fails."""
    end = time.monotonic() + seconds
    while True:
        service = loaded()
        if not service:
            raise ValueError("预览启动项未加载")
        try:
            rows = json.loads((BASE / "reports/health.json").read_bytes())
        except FileNotFoundError:
            rows = {}
        expected = _expected_nodes()
        if set(rows) == set(expected) and all(
                dt.datetime.fromisoformat(row["checked_utc"]).timestamp() >= after for row in rows.values()):
            failed = [f"{node} {row.get('error')}" for node, row in rows.items() if row["ok"] is not True]
            if failed:
                raise ValueError("启动项自己跑没过：" + "，".join(failed))
            if re.search(r"^\s*last exit code = 0$", service, re.MULTILINE):
                return rows
        if time.monotonic() >= end:
            raise ValueError("没有等到启动项自己跑出的新结果")
        time.sleep(.5)


def action(verb):
    if os.getuid() == 0:
        raise ValueError("非目标用户域")
    launchctl("print", DOMAIN)
    active = loaded()
    if verb == "before":
        if active:
            raise ValueError("首次安装前已存在同名服务，保留并核对")
    elif verb in ("apply", "verify"):
        validate()
        now = time.time()
        if verb == "apply":
            launchctl(*(("kickstart", SERVICE) if active else ("bootstrap", DOMAIN, str(PLIST))))
            rows = own_round(now, 390)
        else:
            rows = own_round(now - 900, 10)                     # three rounds, as the health check allows
        for node, row in rows.items():
            for gap in row.get("uncovered", []):
                print(f"{node} 没有覆盖 {gap['root']}：{gap['reason']}")
    elif verb in ("undo", "restored"):
        if verb == "undo" and active:
            result = launchctl("bootout", SERVICE, check=False)
            if result.returncode != 36:
                result.check_returncode()
            end = time.monotonic() + 20
            while loaded():
                if time.monotonic() >= end:
                    raise ValueError("预览启动项仍在")
                time.sleep(.5)
        elif active:
            raise ValueError("预览启动项仍在")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("verb", choices=["before", "apply", "verify", "undo", "restored"])
    try:
        action(parser.parse_args().verb)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"预览启动项未核。{exc if type(exc) is ValueError else type(exc).__name__}")
