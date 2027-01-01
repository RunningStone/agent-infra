"""Offline ticket registry, renewal and wire protocol checks."""
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
import io
import sys
import os
from pathlib import Path
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from integration import score_tickets as tool
from integration import score_ticket_acl as acl
from integration import score_ticket_renewal as renewal, score_ticket_site as site
from integration.hotfix_far import Away

GO = "msg_" + "a" * 12
SCORE = site.SCORE
BATCH = "b123456"
PREVIOUS = "b100000"
KNOWN = SCORE + "/kit/known/case-"
SELFTEST = "selftest.json"


class PowerLoss(BaseException):
    pass


def write(path, raw, mode=0o400):
    for parent in reversed(path.parents):
        if not parent.exists():
            parent.mkdir(mode=0o700)
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(raw)
    path.chmod(mode)


def paper(path, value, mode=0o400):
    write(path, site.encode(value), mode)


def watch_stub(self, _, fence):
    paper_bytes = fence["id"].encode()
    write(self.armed, paper_bytes)


class RerunConfigAndACL(unittest.TestCase):
    def test_standalone_reader_uses_the_same_protocol(self):
        wire = tool.wire_source()
        program = wire + "\nprint(json.dumps([BOTH, MODULE, GEN, TEAM, NAMESPACE, MACHINE]))"
        result = subprocess.run([sys.executable, "-IBS", "-c", program], capture_output=True, check=True)
        self.assertEqual(site.decode(result.stdout), [list(site.BOTH), site.MODULE, site.GEN, site.TEAM, site.NAMESPACE, site.MACHINE])

    def test_rerun_pin_uses_current_default_and_private_override(self):
        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)/"private"
            write(private, b"SCORE_RERUNS_SHA=\n", 0o600)
            self.assertEqual(tool.resident.private_values(private)["SCORE_RERUNS_SHA"], tool.resident.DEFAULT_SCORE_RERUNS)
            new = "7"*64
            write(private, ("SCORE_RERUNS_SHA="+new+"\n").encode(), 0o600)
            values = tool.resident.private_values(private)
            self.assertEqual(values["SCORE_RERUNS_SHA"], new)
            template, manifest = Path(temp)/"worker.py", Path(temp)/"manifest.json"
            template.write_text("tickets = '@@SCORE_TICKETS_SHA@@'\nreruns = '@@SCORE_RERUNS_SHA@@'\n")
            paper(manifest, {"pins": {"PIN_SCORE_GUARD": template.name}})
            with patch.multiple(tool, LIBRARY=Path(temp), MANIFEST=manifest, TEMPLATE=template):
                self.assertIn(new.encode(), tool.rendered(values, "1"*64))

    def test_acl_check_requires_empty_recursive_read(self):
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp).resolve())
            for result in (SimpleNamespace(returncode=0, stdout=b"", stderr=b""),
                           SimpleNamespace(returncode=0, stdout=b"user:test:r--", stderr=b""),
                           SimpleNamespace(returncode=1, stdout=b"", stderr=b"unreadable")):
                with patch("subprocess.run", return_value=result) as call:
                    if result.stdout or result.stderr:
                        with self.assertRaisesRegex(ValueError, "ACL 核对失败"):
                            acl.check_sources([path])
                    else:
                        self.assertEqual(acl.check_sources([path]), 1)
                    self.assertEqual(call.call_args.args[0], ["/usr/bin/getfacl", "-R", "-s", "-p", "--", path])


class RenewalChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chown(self.tmp.name, -1, os.getgid())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.now = int(time.time())
        self.batch = self.root/BATCH
        self.since, self.end = self.now-1200, self.now+7200
        self.active = dict(generation=site.GEN, batch=BATCH, go=GO, change_ref="fixture",
                           activated_at=self.since, common_not_after=self.end, renew_at=self.end-1200,
                           transport_stop=self.end-60, hot=True)
        self.cut = dict(generation=site.GEN, batch=BATCH, go=GO, at=self.since-10)
        artifacts = {}
        for name in sorted(renewal.ARTIFACTS):
            raw = site.encode(dict(test=name))
            write(self.batch/name, raw, 0o600)
            artifacts[name] = site.sha(raw)
        stage = dict(generation=site.GEN, batch=BATCH, authority=GO, change_ref="fixture", active=False,
                     previous_batch=PREVIOUS, common_not_after=self.end, reviewed_at=self.since-20, artifacts=artifacts)
        paper(self.batch/"stage-ready.json", stage, 0o600)
        self.cut["stage_sha256"] = site.sha(site.encode(stage))
        self.cuts(self.cut["stage_sha256"])

    def transport(self, host, at):
        pair = self.root/"pair.json"
        raw = b"pair proof\n"
        write(pair, raw)
        epoch = dict(batch=BATCH, profile=str(self.root/"profile.json"), pair=str(pair),
                     pair_sha256=site.sha(raw), issued_at=self.since-60, expires_at=self.end,
                     transport_not_after=self.end-60)
        pointer = dict(generation=site.GEN, site=host, active=BATCH, epochs=[epoch])
        pointer_raw = (site.json.dumps(pointer, sort_keys=True)+"\n").encode()
        load = dict(generation=site.GEN, site=host, pid=120, pointer_sha256=site.sha(pointer_raw), active=BATCH,
                    accepted=[BATCH], at=at)
        return pointer, pointer_raw, load

    def cuts(self, pin):
        token = {**self.cut, "stage_sha256": pin}
        paper(self.batch/"a2-hot-attempt.json", token, 0o600)
        sites = {}
        for host in site.BOTH:
            pointer, _, loaded = self.transport(host, self.since-2)
            sites[host] = dict(generation=site.GEN, site=host, pointer=pointer, loaded=loaded,
                               gateway_pid=123, observed_at=self.since-1, locator_end=self.end+60)
        paper(self.batch/"a2-hot-cut-complete.json", {**token, "sites": sites, "short_prior_open": True}, 0o600)

    def test_loaded_epoch_requires_pid_and_accepted(self):
        pointer, raw, loaded = self.transport("nodeb", self.now)
        self.assertEqual(site.loaded_epoch(pointer, loaded, site.sha(raw), "nodeb", self.now)["batch"], BATCH)
        for field in ("pid", "accepted"):
            with self.subTest(missing=field):
                with self.assertRaisesRegex(ValueError, "加载回执结构"):
                    site.loaded_epoch(pointer, {key: value for key, value in loaded.items() if key != field},
                                      site.sha(raw), "nodeb", self.now)

    def test_loaded_epoch_requires_active_in_accepted(self):
        pointer, raw, loaded = self.transport("nodeb", self.now)
        with self.assertRaisesRegex(ValueError, "accepted"):
            site.loaded_epoch(pointer, {**loaded, "accepted": [PREVIOUS]}, site.sha(raw), "nodeb", self.now)

    def test_loaded_epoch_requires_epochs_and_a_live_active(self):
        pointer, raw, loaded = self.transport("nodeb", self.now)
        del pointer["epochs"]
        with self.assertRaisesRegex(ValueError, "epochs"):
            site.loaded_epoch(pointer, loaded, site.sha(raw), "nodeb", self.now)
        pointer, raw, loaded = self.transport("nodeb", self.end-61)
        with self.assertRaisesRegex(ValueError, "有效期"):
            site.loaded_epoch(pointer, loaded, site.sha(raw), "nodeb", self.end-59)

    def test_identical_wrong_stage_digests_are_refused(self):
        renewal.cut_proof(self.batch, self.active, PREVIOUS)
        self.cuts("0"*64)
        with self.assertRaisesRegex(ValueError, "真正使用的 stage-ready"):
            renewal.cut_proof(self.batch, self.active, PREVIOUS)

    def test_one_day_chain_guard_band_and_deferred_renewal(self):
        anchor = dict(self.active)
        raw = site.encode(anchor)
        write(self.batch/"activation.json", raw, 0o600)
        home = self.root/"controller"
        paper(home/("window-"+GO)/"resident-controller-started.json",
              dict(anchor_batch=BATCH, at=self.since, renew_at=anchor["renew_at"]), 0o600)
        entry = dict(root=str(self.root), order=dict(anchor_batch=BATCH, go=GO, generation=site.GEN,
                     mode="resident-continuity-a2-hot", anchor_activation_sha256=site.sha(raw)),
                     chain=[dict(batch=BATCH, end=self.end, first=self.now+1500, due=self.now+1500, next="b123457")])
        leases = dict(mac=self.end-600, nodeb=self.end-600)
        plan = SimpleNamespace(batches=self.root)
        self.assertEqual(renewal.chain_state(plan, home, entry, anchor, leases, self.now)["batch"], BATCH)
        with self.assertRaisesRegex(ValueError, "离续期太近"):
            renewal.chain_state(plan, home, entry, anchor, leases, self.now+1300)
        with self.assertRaisesRegex(ValueError, "离续期太近"):
            renewal.chain_state(plan, home, entry, anchor, leases, self.since+200)
        for name in ("cut-deferred.json", "stage-failed.json"):
            paper(self.batch/name, {"at": self.now}, 0o600)
            with self.assertRaisesRegex(ValueError, "推迟、失败"):
                renewal.chain_state(plan, home, entry, anchor, leases, self.now)
            (self.batch/name).unlink()


if __name__ == "__main__":
    unittest.main()
