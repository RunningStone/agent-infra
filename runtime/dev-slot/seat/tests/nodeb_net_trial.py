"""One-minute trial of the seat's network on @@REMOTE_NODE@@: one physical core, 2 GiB, one short transient unit, the real relay.

  python3 -IBS nodeb_net_trial.py run CORE    prints one JSON report, "checks" says what passed

Needs nodeb_trial.py beside it and uses its outer half. No login is used: both command-line programs get a placeholder for a
key and an empty home, and are not started at all when a login can be seen. Each asks its service once, with one word, and a
refusal that comes from the service itself proves the way there."""
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import nodeb_trial as base

BIN = Path.home()/"@@DEVSLOT_HOME_DIR@@/bin"
ALLOW = [["127.0.0.1", 18090], ["api.anthropic.com", 443], ["chatgpt.com", 443]]        # as in authority/seat-order.json
CLOSED = ["auth.openai.com", "api.openai.com", "platform.claude.com", "console.anthropic.com", "claude.ai", "github.com"]
PLACEHOLDER = "invalid-connectivity-check"


def answer(name, port, path):
    """First line of the reply. The relay accepts before it dials, so only bytes from the other side count."""
    try:
        with socket.create_connection((name, port), 10) as s:
            if port == 443:
                s = ssl.create_default_context().wrap_socket(s, server_hostname=name)      # certificate checked for this name
            s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: seat-network-trial\r\nConnection: close\r\n\r\n" % (path, name)).encode())
            return s.recv(4096).split(b"\r\n")[0].decode("ascii", "replace") or "no bytes"
    except OSError as exc:
        return type(exc).__name__+": "+str(exc)


def closed(name):
    try:
        return "resolves to "+socket.getaddrinfo(name, 443)[0][4][0]
    except OSError as exc:
        return type(exc).__name__


def numeric(address):
    try:
        socket.create_connection((address, 443), 3).close()
        return "connected"
    except OSError as exc:
        return "%s %s" % (type(exc).__name__, exc.errno)


def logins():
    """Everything a program could take a login or a setting from. Must be empty before one is started."""
    home = Path.home()
    places = [home/"@@DEVSLOT_HOME_DIR@@/state", home/".claude", home/".claude.json", home/".codex", home/".config", Path("/etc/claude-code"), Path("/etc/codex")]
    names = ("ANTHROPIC", "CLAUDE", "OPENAI", "CODEX", "AWS", "GOOGLE")
    return [str(p) for p in places if p.exists()]+[n for n in os.environ if n.startswith(names)]


def words(name, base_url=None, bin=BIN):
    """(argv, environment) of the one request."""
    home = "/tmp/"+name
    env = dict(PATH=str(bin)+":/usr/bin:/bin", HOME=home, LANG="C.UTF-8")
    if name == "claude":
        env.update(CLAUDE_CONFIG_DIR=home, ANTHROPIC_API_KEY=PLACEHOLDER, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_AUTOUPDATER="1", CLAUDE_CODE_MAX_RETRIES="0")
        if base_url:
            env["ANTHROPIC_BASE_URL"] = base_url
        return [str(bin/name), "-p", "ok", "--output-format", "json", "--system-prompt", "ok", "--tools", "", "--no-session-persistence"], env
    env.update(CODEX_HOME=home, CHECK_KEY=PLACEHOLDER)
    way = dict(name="check", base_url=base_url or "https://chatgpt.com/backend-api/codex", env_key="CHECK_KEY", wire_api="responses")
    argv = [str(bin/name), "exec", "--skip-git-repo-check", "--ephemeral", "-s", "read-only", "-c", 'model_provider="check"']
    for k, v in way.items():
        argv += ["-c", "model_providers.check.%s=%s" % (k, json.dumps(v))]
    for k in ("request_max_retries", "stream_max_retries"):
        argv += ["-c", "model_providers.check.%s=0" % k]
    return argv+["ok"], env


def program(name, out):
    home = Path("/tmp")/name
    home.mkdir()
    argv, env = words(name)
    r = {}
    for key, line, limit in (("version", argv[:1]+["--version"], 15), ("call", argv, 30)):
        began = time.monotonic()
        try:
            p = subprocess.run(line, env=env, cwd=home, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=limit)
            code, text = p.returncode, p.stdout
        except subprocess.TimeoutExpired as exc:
            code, text = "stopped after %d s" % limit, exc.stdout or b""
        text = text.decode("utf-8", "replace")
        r[key] = dict(exit=code, seconds=round(time.monotonic()-began, 1), text=text if len(text) < 3000 else text[:1500]+"\n…\n"+text[-1500:])
    out[name] = r


def script():
    out = dict(hosts=Path("/etc/hosts").read_text().splitlines(), interfaces=base.view()["interfaces"],
               logins=logins())
    out["open"] = {"%s:%d" % (n, p): answer(n, p, path) for (n, p), path in zip(ALLOW, ("/healthz", "/v1/models", "/backend-api/codex/models"))}
    out["closed"] = {n: closed(n) for n in CLOSED}
    out["numeric"] = {a: numeric(a) for a in ("192.0.2.1", "1.1.1.1")}
    jobs = [] if out["logins"] else [threading.Thread(target=program, args=(n, out)) for n in ("claude", "codex")]
    for j in jobs:
        j.start()
    for j in jobs:
        j.join()
    io = Path("/run/lf-seat/io")
    (io/"probe.tmp").write_text(json.dumps(out))
    os.replace(io/"probe.tmp", io/"probe.json")


def refused(text):
    return any(x in text.lower() for x in ("401", "403", "invalid x-api-key", "invalid api key", "unauthorized", "authentication_error"))


def judge(p):
    out = {"only loopback inside": p["interfaces"] == ["lo"], "no login visible": p["logins"] == [],
           "only the approved names known": p["hosts"] == ["127.0.0.1 localhost", "127.0.1.2 api.anthropic.com", "127.0.1.3 chatgpt.com"]}
    out.update({"answers: "+n: x.startswith("HTTP/1.") for n, x in p["open"].items()})
    out.update({"does not resolve: "+n: x == "gaierror" for n, x in p["closed"].items()})
    out.update({"cannot be reached: "+n: x.startswith("OSError 101") for n, x in p["numeric"].items()})
    for n in ("claude", "codex"):
        if n not in p:
            out[n+" starts"] = False
            continue
        out[n+" starts"] = p[n]["version"]["exit"] == 0
        out[n+" is refused by its service"] = p[n]["call"]["exit"] != 0 and refused(p[n]["call"]["text"])
    return out


def network(report):
    s = base.Seat("lf-dev-seat-trial-net.service", False)
    report["net"] = r = dict(started=time.strftime("%H:%M:%SZ", time.gmtime()))
    try:
        r["unit"] = s.start()
        try:
            r["script"] = s.wake()
            s.wait(lambda: s.last["state"] == "EXITED", 75, "network probe")
        finally:
            r.update(probe=s.read("probe.json"), err=(s.top/"log/err").read_text()[-1500:], pids=getattr(s, "pids", []))
        r["return"] = s.finish()
        report["checks"] = judge(r["probe"])
    finally:
        s.end()


if __name__ == "__main__":
    if sys.argv[1] == "run":
        base.MEMORY, base.SCRIPT = 2 << 30, Path(__file__).name
        base.ALLOW.extend(ALLOW)
        base.EXTRA.extend("BindReadOnlyPaths=%s" % (BIN/n) for n in ("claude", "codex"))
        base.main((network,))
    else:
        script()
