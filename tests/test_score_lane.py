"""Check native field selection for both archived and current supervisor interfaces."""
import importlib
import sys
import unittest
from unittest.mock import patch

from tests.runtime_fixture import CONSTANTS, RUNTIME


class InstalledScoreLane(unittest.TestCase):
    def setUp(self):
        sources = [RUNTIME / "resident" / folder for folder in ("supervisor", "shared")]
        modules = patch.dict(sys.modules)
        modules.start()
        self.addCleanup(modules.stop)
        for folder in sources:
            for source in folder.glob("*.py"):
                sys.modules.pop(source.stem, None)
        with patch.object(sys, "path", [*map(str, sources), *sys.path]):
            self.lane = importlib.import_module("peer_lane")
            self.supervisor = importlib.import_module("supervisor")

    def test_archived_supervisor_expands_native_fields_and_preserves_unknown_slots(self):
        lane, active = self.lane, self.supervisor
        with patch.object(active, "JOB_FIELDS", "ClusterId"), patch.object(active.Supervisor, "__init__", return_value=None):
            sup = lane.supervisor()
        with patch.object(active.Supervisor, "rows", return_value=[]) as query:
            sup.queue("one")
            tool, args, columns = query.call_args.args
            self.assertEqual((tool, args), ("condor_q", ["-allusers", "-nobatch", "one"]))
            expected = {"ClusterId", *lane.DECLARED_FIELDS.values(), CONSTANTS["NAMESPACE_UPPER"] + "ShortGrant", "JobLeaseDuration"}
            self.assertEqual(set(columns.split()), expected)
            self.assertEqual(len(columns.split()), len(expected))
            slots = [{"name": name} for name in (lane.SLOT, lane.LONG, lane.dev.SLOTS["nodeb"])]
            query.return_value = slots
            self.assertEqual(sup.rows("condor_status", [], active.SLOT_FIELDS), slots[:2])
            self.assertEqual(sup.rows("condor_q", [], active.SLOT_FIELDS), slots)
            for invalid in (slots[::2], slots + slots[:1], [*slots[:2], {"name": "unknown"}]):
                query.return_value = invalid
                self.assertEqual(sup.rows("condor_status", [], active.SLOT_FIELDS), invalid)

    def test_complete_supervisor_keeps_native_implementation(self):
        with patch.object(self.supervisor.Supervisor, "__init__", return_value=None):
            self.assertIs(type(self.lane.supervisor()), self.supervisor.Supervisor)
