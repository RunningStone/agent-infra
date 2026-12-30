"""离线测试 runtime/recovery/akmatori_budget_settle.py：用临时假账本和假 docker 输出，不碰线上。"""
import contextlib
import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "akmatori_budget_settle", ROOT / "runtime/recovery/akmatori_budget_settle.py"
)
settle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(settle)

COMPONENTS = {
    "postgres": [300, 384],
    "akmatori-api": [250, 384],
    "mcp-gateway": [150, 256],
    "akmatori-agent": [300, 512],
    "frontend": [100, 96],
    "proxy": [100, 128],
}
ANCHOR = 1798502400 - 12 * 3600 + 30 * 60
PERIOD = 86400
PREV_OBS = ANCHOR + PERIOD + 274

FAKE_RENEWAL_CODE = '''
import hashlib, json, os, tempfile
from pathlib import Path

POLICY = {
    "service": "akmatori", "host": "mac-colima", "pool": "colima",
    "generation": "example-resident-v1", "period_seconds": 86400,
    "included_in_resident": [3200, 4640],
    "components": {
        "postgres": [300, 384], "akmatori-api": [250, 384],
        "mcp-gateway": [150, 256], "akmatori-agent": [300, 512],
        "frontend": [100, 96], "proxy": [100, 128],
    },
    "extra_swap_mib": 0, "logging": ["local", "5m", "3"],
    "volumes": ["agent-infra-dual-example_pg-data", "agent-infra-dual-example_ak-data"],
    "volume_quota_bytes": None,
}
VERSION = "fake-policy-sha"

class Hold(ValueError):
    pass

def require(ok, msg):
    if not ok:
        raise Hold(msg)

def unique(pairs):
    d = dict(pairs)
    require(len(d) == len(pairs), "duplicate JSON field")
    return d

def encode(data):
    return json.dumps(data, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()

def checksum(book):
    return hashlib.sha256(encode({k: v for k, v in book.items() if k != "checksum"})).hexdigest()

def contract():
    return POLICY

def validate_account(node, policy):
    require(node.get("schema") == "agent-infra-node-allocation/v1", "wrong schema")
    for cap, parent, other, rem in zip(node["capacity"], node["resident"], node["other_and_protected"], node["remaining"]):
        require(cap - parent - other == rem, "balance mismatch")
    return 1798502400 - 12 * 3600 + 30 * 60

def validate_book(book, policy, anchor):
    rows, alerts = book["receipts"], book["alerts"]
    if rows or alerts or "checksum" in book:
        require(book.get("checksum") == checksum(book), "changed journal or approval")
    last = rows[-1]
    latest = last["reading"]
    for alert in reversed(alerts):
        if "recovery" in alert:
            fixed = alert["recovery"]["reading"]
            if fixed["observed_at"] >= latest["observed_at"]:
                latest = fixed
            break
    expected_next = {"key": ["akmatori", "mac-colima", "colima", last["end"]], "start": last["end"],
                     "end": last["end"] + 86400, "prepared_at": latest["observed_at"], "delta": [0, 0]}
    require(book["next"] == expected_next, "unconfirmed period chain")
    return latest

def commit(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            temp.write(raw)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)

def refresh(directory, now, reading, *, recovery=None, lock_fd=None, approved_restart=None, commitment=None):
    path = Path(directory) / "node-allocation.json"
    node = json.loads(path.read_bytes(), object_pairs_hook=unique)
    policy = contract()
    anchor = validate_account(node, policy)
    book = node["akmatori"]
    previous = validate_book(book, policy, anchor)
    rows, alerts = book["receipts"], book["alerts"]
    last = rows[-1]
    step = policy["period_seconds"]
    start = anchor + (now - anchor) // step * step
    due = list(range(anchor + len(rows) * step, start + 1, step))
    issue = alerts[-1] if alerts and "recovery" not in alerts[-1] else None
    try:
        if not (issue and recovery):
            for name, item in reading["components"].items():
                old = previous["components"][name]
                if item["instance"] != old["instance"]:
                    raise Hold("counter discontinuity: " + name)
        if issue:
            require(len(due) == len(issue["due"]) and isinstance(recovery, dict)
                    and set(recovery) == {"by", "ref", "differences", "through", "detected_at"}
                    and recovery["through"] == start and recovery["detected_at"] == issue["detected_at"]
                    and now >= issue["detected_at"], "custodian reconciliation required")
            issue["recovery"] = dict(recovery, reading=reading, recorded_at=now, previous_preparation=book["next"])
            if not due:
                book["next"] = {"key": ["akmatori", "mac-colima", "colima", last["end"]], "start": last["end"],
                                "end": last["end"] + step, "prepared_at": reading["observed_at"], "delta": [0, 0]}
    except Hold as exc:
        if not issue:
            issue = {"reason": str(exc), "detected_at": now, "due": [], "due_detected_at": []}
            alerts.append(issue)
        if len(due) > len(issue["due"]):
            issue["due_detected_at"].extend([now] * (len(due) - len(issue["due"])))
            issue["due"] = due
        book["checksum"] = checksum(book)
        commit(path, encode(node))
        return {"ok": False, "alert": issue}

    for stamp in due:
        row = {"key": ["akmatori", "mac-colima", "colima", stamp], "start": stamp, "end": stamp + step,
               "kind": "recovered", "policy": VERSION, "observed_at": now, "reading": reading}
        rows.append(row)
        last = row
        book["next"] = {"key": ["akmatori", "mac-colima", "colima", row["end"]], "start": row["end"],
                        "end": row["end"] + step, "prepared_at": reading["observed_at"], "delta": [0, 0]}
    book["checksum"] = checksum(book)
    commit(path, encode(node))
    return {"ok": True, "current": last, "next": book["next"], "remaining": node["remaining"]}
'''

FAKE_MAC_BUDGET_CODE = '''
import json

DOCKER_FIXTURE = {}

def snapshot(policy):
    lines = DOCKER_FIXTURE["inspect_lines"]
    meters = {}
    for line in lines:
        name, cid, pid, started, health, nano, memory, swap, log, max_size, max_file = line.split()
        role = name.removeprefix("agent-infra-dual-example-").removesuffix("-1")
        meters[role] = {
            "instance": f"{cid}@{started}",
            "healthy": health == "healthy",
            "limit": [int(nano) // 1_000_000, int(memory) // 1_048_576],
            "extra_swap_mib": 0 if int(swap) == int(memory) else 1,
            "logging": [log, max_size, max_file],
            "cpu_usec": DOCKER_FIXTURE.get("cpu_usec", 50000000),
            "memory_bytes": 10000000,
            "log_bytes": 4096,
        }
    cap = DOCKER_FIXTURE["capacity"]
    obs = DOCKER_FIXTURE["observed_at"]
    reading = {
        "generation": "example-resident-v1",
        "observed_at": obs,
        "review_ref": "fake",
        "volume_bytes": {"agent-infra-dual-example_ak-data": 1024, "agent-infra-dual-example_pg-data": 2048},
        "disk_available_bytes": 50_000_000_000,
        "components": meters,
    }
    return cap, reading, 10000, True
'''


class BudgetSettleTest(unittest.TestCase):
    GO = "msg_" + "ab" * 6

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.budget_dir = self.root / "releases/akmatori-budget-v1"
        self.core = self.budget_dir / "SRC/core"
        self.node_dir = self.root / "state/nodes/mac-colima"
        self.core.mkdir(parents=True)
        self.node_dir.mkdir(parents=True)

        self.renewal_file = self.core / "akmatori_budget_renewal.py"
        self.mac_file = self.core / "mac_node_budget.py"
        self.renewal_file.write_text(FAKE_RENEWAL_CODE, encoding="utf-8")
        self.mac_file.write_text(FAKE_MAC_BUDGET_CODE, encoding="utf-8")

        self.r_sha = "sha256:" + hashlib.sha256(self.renewal_file.read_bytes()).hexdigest()
        self.m_sha = "sha256:" + hashlib.sha256(self.mac_file.read_bytes()).hexdigest()

        self.old_instances = {
            name: (f"{index:064x}", "2026-12-27T13:53:10.100000000Z")
            for index, name in enumerate(COMPONENTS, 1)
        }
        self.write_ledger(PREV_OBS, self.old_instances)
        self.set_docker(PREV_OBS + 3600, self.old_instances)

    def write_ledger(self, obs_at, instances, alerts=None):
        components = {
            name: {
                "instance": f"{cid}@{ts}",
                "healthy": True,
                "limit": list(limit),
                "extra_swap_mib": 0,
                "logging": ["local", "5m", "3"],
                "cpu_usec": 40000000,
                "memory_bytes": 10000000,
                "log_bytes": 4096,
            }
            for name, limit in COMPONENTS.items()
            for cid, ts in [instances[name]]
        }
        reading = {
            "generation": "example-resident-v1",
            "observed_at": obs_at,
            "review_ref": "fake",
            "volume_bytes": {"agent-infra-dual-example_ak-data": 1024, "agent-infra-dual-example_pg-data": 2048},
            "disk_available_bytes": 50_000_000_000,
            "components": components,
        }
        receipts = [
            {"key": ["akmatori", "mac-colima", "colima", ANCHOR], "start": ANCHOR, "end": ANCHOR + PERIOD,
             "kind": "initial", "policy": "fake-policy-sha", "observed_at": ANCHOR, "reading": reading},
            {"key": ["akmatori", "mac-colima", "colima", ANCHOR + PERIOD], "start": ANCHOR + PERIOD, "end": ANCHOR + 2 * PERIOD,
             "kind": "renewed", "policy": "fake-policy-sha", "observed_at": obs_at, "reading": reading},
        ]
        book = {
            "receipts": receipts,
            "alerts": list(alerts or []),
            "next": {"key": ["akmatori", "mac-colima", "colima", ANCHOR + 2 * PERIOD], "start": ANCHOR + 2 * PERIOD,
                     "end": ANCHOR + 3 * PERIOD, "prepared_at": obs_at, "delta": [0, 0]},
        }
        encoded = json.dumps({k: v for k, v in book.items()}, sort_keys=True, separators=(",", ":")).encode()
        book["checksum"] = hashlib.sha256(encoded).hexdigest()
        doc = {
            "schema": "agent-infra-node-allocation/v1",
            "capacity": [8000, 15958],
            "resident": [3200, 4640],
            "other_and_protected": [3800, 9904],
            "remaining": [1000, 1414],
            "akmatori": book,
        }
        path = self.node_dir / "node-allocation.json"
        path.write_text(json.dumps(doc, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        path.chmod(0o600)

    def set_docker(self, obs_at, instances, capacity=(8000, 15958), unhealthy=(), limit_override=None, log_override=None):
        lines = []
        for name, limit in COMPONENTS.items():
            cid, ts = instances[name]
            cpu_m, mem_mib = (limit_override or {}).get(name, limit)
            log_cfg = (log_override or {}).get(name, ["local", "5m", "3"])
            health = "unhealthy" if name in unhealthy else "healthy"
            lines.append(
                f"agent-infra-dual-example-{name}-1 {cid} 123 {ts} {health} "
                f"{cpu_m * 1_000_000} {mem_mib * 1_048_576} {mem_mib * 1_048_576} {' '.join(log_cfg)}"
            )
        self.fixture = {"inspect_lines": lines, "capacity": list(capacity), "observed_at": obs_at, "cpu_usec": 60000000}

    def run_cmd(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        real_load = settle.load_budget_modules

        def load_patched(bdir):
            r, m = real_load(bdir)
            m.DOCKER_FIXTURE.clear()
            m.DOCKER_FIXTURE.update(self.fixture)
            return r, m

        with mock.patch.object(settle, "MAC_BUDGET_SHA256", self.m_sha), \
                mock.patch.object(settle, "RENEWAL_SHA256", self.r_sha), \
                mock.patch.object(settle, "load_budget_modules", side_effect=load_patched), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = settle.main([*argv, "--budget-dir", str(self.budget_dir), "--node-dir", str(self.node_dir)])
        return code, out.getvalue(), err.getvalue()

    def test_only_proxy_changed_same_day_and_repeat(self):
        new_instances = dict(self.old_instances)
        new_instances["proxy"] = ("f" * 64, "2026-12-29T19:05:46.675899248Z")
        self.set_docker(PREV_OBS + 30000, new_instances)

        code, out, err = self.run_cmd("look")
        self.assertEqual(code, 0, err)
        self.assertIn("未核销 alert：无", out)
        self.assertIn("结论：可核销（变化组件：proxy）", out)

        code, out, err = self.run_cmd("settle", "--go", self.GO, "--reason", "重建 proxy")
        self.assertEqual(code, 0, err)
        self.assertIn("已核销", out)
        backups = list((self.node_dir / "recovery-backups").glob("node-allocation.before-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].stat().st_mode & 0o777, 0o600)

        doc = json.loads((self.node_dir / "node-allocation.json").read_text())
        self.assertIn("recovery", doc["akmatori"]["alerts"][-1])
        self.assertEqual(doc["akmatori"]["alerts"][-1]["recovery"]["reading"]["components"]["proxy"]["instance"],
                         f"{'f' * 64}@2026-12-29T19:05:46.675899248Z")

        # 重复跑第二次：说「没有要核销的」，退出 0，不新增备份
        code, out, err = self.run_cmd("settle", "--go", self.GO, "--reason", "再跑一次")
        self.assertEqual(code, 0, err)
        self.assertIn("没有要核销的", out)
        self.assertEqual(len(list((self.node_dir / "recovery-backups").glob("node-allocation.before-*"))), 1)

    def test_all_six_changed_after_due_with_existing_alert(self):
        new_instances = {
            name: (f"{10 + index:064x}", "2026-12-30T13:00:00.123456798Z")
            for index, name in enumerate(COMPONENTS, 1)
        }
        # 先在账上记一条已有的未核销 alert（如 12:39 续账记下的）
        due_start = ANCHOR + 2 * PERIOD
        self.set_docker(due_start + 3000, new_instances)
        with mock.patch.object(settle, "MAC_BUDGET_SHA256", self.m_sha), \
                mock.patch.object(settle, "RENEWAL_SHA256", self.r_sha):
            r, m = settle.load_budget_modules(self.budget_dir)
            m.DOCKER_FIXTURE.update(self.fixture)
            _, reading, _, _ = m.snapshot(r.contract())
            res = r.refresh(self.node_dir, due_start + 3000, reading)
            self.assertFalse(res["ok"])

        code, out, err = self.run_cmd("look")
        self.assertEqual(code, 0, err)
        self.assertIn("未核销 alert：有", out)

        code, out, err = self.run_cmd("settle", "--go", self.GO, "--reason", "Mac 重启后六个组件恢复")
        self.assertEqual(code, 0, err)
        self.assertIn("已核销", out)
        doc = json.loads((self.node_dir / "node-allocation.json").read_text())
        self.assertEqual(len(doc["akmatori"]["receipts"]), 3)
        self.assertEqual(doc["akmatori"]["receipts"][-1]["kind"], "recovered")

    def test_refuses_on_limit_change_unhealthy_tampered_or_bad_timestamp(self):
        new_instances = dict(self.old_instances)
        new_instances["proxy"] = ("f" * 64, "2026-12-29T19:05:46Z")
        account = self.node_dir / "node-allocation.json"
        orig = account.read_bytes()

        # 1. 限额被改
        self.set_docker(PREV_OBS + 30000, new_instances, limit_override={"proxy": [100, 256]})
        code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "x")
        self.assertEqual((code, account.read_bytes()), (1, orig))
        self.assertIn("限额不一致", err)

        # 2. 有组件不健康
        self.set_docker(PREV_OBS + 30000, new_instances, unhealthy={"frontend"})
        code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "x")
        self.assertEqual((code, account.read_bytes()), (1, orig))
        self.assertIn("不健康", err)

        # 3. 容量变化
        self.set_docker(PREV_OBS + 30000, new_instances, capacity=(4000, 8192))
        code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "x")
        self.assertEqual((code, account.read_bytes()), (1, orig))
        self.assertIn("节点容量变了", err)

        # 4. 启动时刻早于账上最后读数
        bad_ts = dict(self.old_instances)
        bad_ts["proxy"] = ("f" * 64, "2026-12-29T12:00:00Z")
        self.set_docker(PREV_OBS + 30000, bad_ts)
        code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "x")
        self.assertEqual((code, account.read_bytes()), (1, orig))
        self.assertIn("未晚于账上最后读数", err)

        # 5. 账被改过（校验和不符）
        self.set_docker(PREV_OBS + 30000, new_instances)
        tampered = json.loads(orig)
        tampered["akmatori"]["checksum"] = "0" * 64
        account.write_text(json.dumps(tampered), encoding="utf-8")
        account.chmod(0o600)
        code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "x")
        self.assertEqual(code, 1)
        self.assertIn("账本校验失败", err)
        self.assertFalse((self.node_dir / "recovery-backups").exists())

        # 6. 日志上限不一致
        self.write_ledger(PREV_OBS, self.old_instances)
        self.set_docker(PREV_OBS + 30000, new_instances, log_override={"proxy": ["json-file", "5m", "3"]})
        code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "x")
        self.assertEqual((code, account.read_bytes()), (1, orig))
        self.assertIn("日志上限不一致", err)

    def test_step2_failure_restores_original_ledger(self):
        new_instances = dict(self.old_instances)
        new_instances["proxy"] = ("f" * 64, "2026-12-29T19:05:46Z")
        self.set_docker(PREV_OBS + 30000, new_instances)
        account = self.node_dir / "node-allocation.json"
        orig = account.read_bytes()

        real_load = settle.load_budget_modules

        def failing_step2(bdir):
            r, m = real_load(bdir)
            m.DOCKER_FIXTURE.update(self.fixture)
            orig_refresh = r.refresh

            def wrapped_refresh(directory, now, reading, *, recovery=None, **kw):
                if recovery is not None:
                    return {"ok": False, "alert": {"reason": "simulated step2 failure"}}
                return orig_refresh(directory, now, reading, recovery=recovery, **kw)

            r.refresh = wrapped_refresh
            return r, m

        with mock.patch.object(settle, "MAC_BUDGET_SHA256", self.m_sha), \
                mock.patch.object(settle, "RENEWAL_SHA256", self.r_sha), \
                mock.patch.object(settle, "load_budget_modules", side_effect=failing_step2), \
                contextlib.redirect_stderr(io.StringIO()):
            code = settle.main(["settle", "--go", self.GO, "--reason", "x",
                                "--budget-dir", str(self.budget_dir), "--node-dir", str(self.node_dir)])
        self.assertEqual(code, 1)
        self.assertEqual(account.read_bytes(), orig)

    def test_instance_or_cap_drift_alert_settles_when_healthy_and_refuses_when_unhealthy(self):
        new_instances = {
            name: (f"{20 + index:064x}", "2026-12-30T13:00:00.123456798Z")
            for index, name in enumerate(COMPONENTS, 1)
        }
        due_start = ANCHOR + 2 * PERIOD
        drift_alert = {
            "reason": "instance or cap drift: postgres",
            "detected_at": due_start + 60,
            "due": [due_start],
            "due_detected_at": [due_start + 60],
        }
        self.write_ledger(PREV_OBS, self.old_instances, alerts=[drift_alert])
        account = self.node_dir / "node-allocation.json"
        orig = account.read_bytes()

        # 同样的 alert，但现在还有一个组件不健康：拒绝且账不动
        self.set_docker(due_start + 3000, new_instances, unhealthy={"akmatori-agent"})
        code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "Mac 重启")
        self.assertEqual((code, account.read_bytes()), (1, orig))
        self.assertIn("akmatori-agent：不健康", err)
        self.assertFalse((self.node_dir / "recovery-backups").exists())

        # 六个都健康且实例都变：look 印出原原因并可核销，settle 成功
        self.set_docker(due_start + 3000, new_instances)
        code, out, err = self.run_cmd("look")
        self.assertEqual(code, 0, err)
        self.assertIn("reason=instance or cap drift: postgres", out)
        self.assertIn("结论：可核销", out)

        code, out, err = self.run_cmd("settle", "--go", self.GO, "--reason", "Mac 重启后恢复")
        self.assertEqual(code, 0, err)
        self.assertIn("已核销", out)
        doc = json.loads(account.read_text())
        self.assertIn("recovery", doc["akmatori"]["alerts"][-1])
        self.assertEqual(doc["akmatori"]["receipts"][-1]["kind"], "recovered")

    def test_other_alert_reasons_still_refused(self):
        new_instances = dict(self.old_instances)
        new_instances["proxy"] = ("f" * 64, "2026-12-29T19:05:46Z")
        self.set_docker(PREV_OBS + 30000, new_instances)
        account = self.node_dir / "node-allocation.json"
        for reason in ("incomplete reading", "clock regression", "meter missing or overrun: proxy", "missing prepared windows"):
            with self.subTest(reason=reason):
                self.write_ledger(PREV_OBS, self.old_instances, alerts=[{
                    "reason": reason, "detected_at": PREV_OBS + 60, "due": [], "due_detected_at": [],
                }])
                orig = account.read_bytes()
                code, _, err = self.run_cmd("settle", "--go", self.GO, "--reason", "x")
                self.assertEqual((code, account.read_bytes()), (1, orig))
                self.assertIn(reason, err)

    def test_digest_mismatch_is_refused(self):
        with self.assertRaisesRegex(settle.Refuse, "摘要不符"):
            settle.load_budget_modules(self.budget_dir)


if __name__ == "__main__":
    unittest.main()
