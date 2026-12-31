"""交接隔离试验接真的 开发平台时用：建账号、登记两台机器、造等着的活、领活、开关门、加撤 Mac 那一行，和在旁边看着平台。用替身时用不到。"""
import json
import os
import secrets
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = "http://127.0.0.1:18090"
SLOTS = "/api/runners/development-slots/"
WHERE = Path.home() / "platform.json"           # 试验里现领的钥匙和两台机器的登记。有这个文件，就是接了真平台
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def ask(method, path, body=None, key="", through=DIRECT):
    """(状态码, 内容)。连不上是 0。"""
    request = urllib.request.Request(BASE + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Origin": BASE, **({"Authorization": "Bearer " + key} if key else {})})
    try:
        with through.open(request, timeout=10) as reply:
            return reply.status, json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as problem:
        return problem.code, problem.read().decode(errors="replace")[:300]
    except OSError as problem:
        return 0, str(problem)


def must(*words, **more):
    status, told = ask(*words, **more)
    assert status in (200, 201), (words[:2], status, told)
    return told


def ready():
    return ask("GET", "/api/health?ready=1") == (200, {"status": "ready"})


def own():
    return json.loads(WHERE.read_text())


def enroll():
    """空平台上第一个注册的是管理员，第二个不是，各领一把个人钥匙。两台机器都登记在管理员名下，和线上一样。"""
    begun, mine = time.monotonic(), {}
    while not ready():
        assert time.monotonic() - begun < 300, "平台 300 秒没有起好"
        time.sleep(.5)
    print("平台起好了，建完容器以后又等了 %.0f 秒" % (time.monotonic() - begun))
    for login, kind in (("trial", "key"), ("somebody", "stranger")):
        signed_in = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())
        made = secrets.token_hex(16)
        told = must("POST", "/api/auth/register", {"login": login, "password": made}, through=signed_in)
        assert told["admin"] == (kind == "key"), told["admin"]
        mine[kind] = must("POST", "/api/auth/tokens", {"name": "trial", "expiresInDays": 1}, through=signed_in)["token"]
    for who, name, system in (("mac", "Mac", "darwin"), ("node-b", os.environ["TRIAL_REMOTE_RUNNER"], "linux")):
        code = must("POST", "/api/runners/bind-codes", {}, key=mine["key"])["code"]
        told = must("POST", "/api/runners/register", {"name": name, "os": system, "arch": "arm64", "version": "trial"}, key=code)
        mine[who] = {"runnerId": told["runnerId"], "sessionToken": told["sessionToken"]}
    mine["owner"] = machine(mine, "mac")["ownerUserId"]
    WHERE.write_text(json.dumps(mine))
    return mine


def machine(mine, who):
    """平台上登记的这一台。"""
    return next(one for one in must("GET", "/api/runners?mine=1", key=mine["key"]) if one["id"] == mine[who]["runnerId"])


def slot(name, kind="key"):
    """(状态码, 内容)：用管理员的钥匙，或者 stranger 的，读一个开发位。"""
    return ask("GET", SLOTS + name, key=own()[kind])


def add(who):
    """给 who 那台机器一个普通活，返回编号。是直接建的一个任务，不是从一张工单走出来的一次 Run。"""
    mine = own()
    return must("POST", "/api/runners/tasks", {"provider": "claude", "prompt": "隔离试验用", "runnerId": mine[who]["runnerId"]}, key=mine["key"])["id"]


def tasks(who, *states):
    mine = own()
    return [one["id"] for one in must("GET", "/api/runners/tasks", key=mine["key"]) if one.get("runnerId") == mine[who]["runnerId"] and one["status"] in states]


def drop(who):
    """还排着的都撤掉。"""
    for one in tasks(who, "queued"):
        must("POST", "/api/runners/tasks/%s/cancel" % one, {}, key=own()["key"])


def claim(who):
    """照 Runner 的样子真的领一次，不等。返回领到的编号，没有就是空的。"""
    status, told = ask("POST", "/runners/tasks/claim", {"availableRuntimes": ["claude"], "capacity": 1, "noWait": True}, key=own()[who]["sessionToken"])
    assert status in (200, 204), (status, told)
    return told["task"]["id"] if status == 200 else ""


def finish(who, one):
    """领到的那个：开始，交回。"""
    for what, body in (("start", {}), ("complete", {"status": "success", "exitCode": 0, "result": "ok"})):
        must("POST", "/runners/tasks/%s/%s" % (one, what), body, key=own()[who]["sessionToken"])
    assert one in tasks(who, "success"), one


def door(expected, mode, hold=None):
    """关门、开门，发的和开发位程序发的一样。关门要说关几秒。"""
    told = must("PUT", SLOTS + "mac", {"expected": expected, "mode": mode, **({"holdSeconds": hold} if hold else {})}, key=own()["key"])
    assert told["mode"] == mode, told


def change_row(docker, path):
    """照 站点运维 备好的文件加、撤 Mac 那一行，一个字不改。返回 (动了几行, 原样的输出)。"""
    mine = own()
    chosen = "SET @mac_slot_runner_id = '%s', @mac_slot_owner_id = %d;\n" % (mine["mac"]["runnerId"], mine["owner"])
    told = database(docker, chosen + Path(path).read_text())
    schema, rows = told.splitlines()[0].split("\t")
    assert schema == os.environ["TRIAL_DATABASE"], told
    return int(rows), told


def database(docker, text):
    return subprocess.run([*docker, "exec", "-i", "hand-over-trial-mysql", "sh", "-c", 'MYSQL_PWD="$MYSQL_PASSWORD" exec mysql -N -u"$MYSQL_USER" "$MYSQL_DATABASE"'],
                          input=text, capture_output=True, text=True, check=True).stdout.strip()


LEASES = """SELECT (SELECT COUNT(*) FROM runner_tasks WHERE lease_until > UTC_TIMESTAMP(3))
 + (SELECT COUNT(*) FROM runs WHERE lease_until > UTC_TIMESTAMP(3) OR workspace_edit_until > UTC_TIMESTAMP(3))
 + (SELECT COUNT(*) FROM run_workspace_checkpoints WHERE restore_status = 'restoring' OR lease_until > UTC_TIMESTAMP(3));"""


def row_open(docker):
    """撤行以前要看的：先照常开一次门，再核库里真写着开、没有到期时刻，没有排着和在跑的，租约也都放了。

    到点自己开的门，库里还写着关。Run 走完以后平台还要存一次工作区，存完才放租约，这几秒里撤行会删到 0 行。"""
    door("resident", "resident")
    assert database(docker, "SELECT mode, closed_until FROM runner_development_slots WHERE id = 'mac';") == "resident\tNULL"
    told = slot("mac")[1]
    assert not any(told[name] for name in told if name.endswith("Tasks")), told
    begun = time.monotonic()
    while database(docker, LEASES) != "0":
        assert time.monotonic() - begun < 120, "120 秒了还有租约没放"
        time.sleep(1)
    print("没有没放的租约，等了 %.0f 秒" % (time.monotonic() - begun), flush=True)


def follow(note):
    """常驻，每半秒看一次，变了就记下时刻：平台通不通，Mac 的门怎样，续关也算变。Mac 那台没有真的 Runner，每 20 秒替它报到一次。"""
    up, gate, due = None, None, 0
    while True:
        now = ready()
        if now != up:
            up = now
            note("platform.log", "up" if up else "down")
        if up and time.monotonic() >= due:
            due = time.monotonic() + 20
            ask("POST", "/runners/heartbeat", {"status": "idle", "runningTasks": 0}, key=own()["mac"]["sessionToken"])
        status, told = slot("mac")
        now = (told["mode"], told["closedUntil"]) if status == 200 else ("none", None) if status == 404 else gate
        if now != gate:
            note("gate.log", now[0])
            gate = now
        time.sleep(.5)
