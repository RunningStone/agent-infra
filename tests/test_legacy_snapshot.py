"""Offline unit checks for the read-only projection. No SSH, launchd or Docker access."""
import contextlib
import io
import json
import sys
import unittest
from unittest.mock import patch

from integration import legacy_snapshot as snap


class SnapshotTests(unittest.TestCase):
    def test_stable_line_and_no_secrets_on_error(self):
        stdout = io.StringIO()
        with patch.object(sys, "argv", ["legacy", "--private", "fixture"]), \
                patch.object(snap, "private_values", return_value={}), \
                patch.object(snap, "snapshot", return_value={"z": 2, "a": 1}), \
                contextlib.redirect_stdout(stdout):
            snap.main()
            snap.main()
        self.assertEqual(stdout.getvalue(), '{"a":1,"z":2}\n' * 2)
        error = io.StringIO()
        with patch.object(sys, "argv", ["legacy", "--private", "fixture"]), \
                patch.object(snap, "private_values", side_effect=ValueError("private detail")), \
                contextlib.redirect_stderr(error), self.assertRaises(SystemExit) as result:
            snap.main()
        self.assertNotEqual(result.exception.code, 0)
        self.assertNotIn("private detail", error.getvalue())

    def test_container_fields_are_projected(self):
        fields = ["id", "start", True, "sha256:example", 1, 2, 3, 4, "", "", 5, 6, 7, None]
        line = "\t".join(map(json.dumps, fields))
        with patch.object(snap, "run", return_value=line + "\n" + line) as run:
            projection = snap.containers()
            self.assertEqual(projection["database"]["CpuQuota"], 3)
            self.assertEqual(projection["platform"]["Memory"], 5)
            args = run.call_args.args
            self.assertEqual(args[1:3], ("--context", "colima"))
            self.assertNotIn("Env", args[args.index("--format") + 1])
        with patch.object(snap, "run", return_value=line), self.assertRaises(ValueError):
            snap.containers()

    def test_restarted_runner_during_read_is_rejected(self):
        def outputs():
            return iter(["local.agent-infra.mac-runner", "true", "launcher", "program",
                         "23 0 local.agent-infra.mac-runner", "program", "start",
                         '"local.agent-infra.mac-runner" => enabled', "42 0 local.agent-infra.mac-runner"])
        with patch.object(snap, "run", side_effect=outputs()), patch.object(snap, "fingerprint"), \
                self.assertRaises(ValueError):
            snap.mac_runner("/example")
