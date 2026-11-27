"""Regression checks for apply recovery and rollback drift protection."""

import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


ENGINE = Path(__file__).resolve().parents[1] / "roles/linuxshield/files/baseline.py"
SPEC = importlib.util.spec_from_file_location("baseline", ENGINE)
baseline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        storage = patch.object(baseline, "STATE", self.state)
        storage.start()
        self.addCleanup(storage.stop)
        ownership = patch.object(baseline.os, "fchown")
        ownership.start()
        self.addCleanup(ownership.stop)
        self.host = object.__new__(baseline.Baseline)
        self.host.identity = {"machine_id": "lab"}
        self.host.preflight = Mock()
        self.host.audit = Mock(return_value=[{"status": "pass"}])
        self.host.apply = Mock()
        self.host.restore = Mock()
        self.before = {"enforcement": "Permissive"}
        self.after = {"enforcement": "Enforcing"}

    def test_recovers_failed_apply(self):
        self.host.snapshot = Mock(side_effect=[self.before, self.before])
        self.host.apply.side_effect = RuntimeError("Invalid staged SSH configuration")
        report = {}
        with self.assertRaisesRegex(RuntimeError, "Invalid staged"):
            self.host.run_apply(report)
        self.host.restore.assert_called_once_with(self.before)
        self.assertEqual(report["recovery"], "restored")

    def test_successful_rollback_can_be_repeated(self):
        self.host.snapshot = Mock(side_effect=[self.before, self.after])
        report = {}
        self.host.run_apply(report)
        self.assertTrue(report["changed"])
        self.host.snapshot = Mock(side_effect=[self.after, self.before, self.before])
        first, second = {}, {}
        self.host.run_rollback(first, report["run_id"])
        self.host.run_rollback(second, report["run_id"])
        self.host.restore.assert_called_once_with(self.before)
        self.assertTrue(first["changed"])
        self.assertTrue(second["restored"])
        self.assertNotIn("changed", second)

    def test_rollback_rejects_intervening_edits(self):
        self.host.snapshot = Mock(side_effect=[self.before, self.after])
        report = {}
        self.host.run_apply(report)
        self.host.snapshot = Mock(return_value={"enforcement": "Disabled"})
        with self.assertRaisesRegex(ValueError, "differs from the applied snapshot"):
            self.host.run_rollback({}, report["run_id"])
        self.host.restore.assert_not_called()

    def test_unchanged_apply_reports_no_managed_change(self):
        self.host.snapshot = Mock(return_value=self.after)
        report = {}
        self.host.run_apply(report)
        self.assertFalse(report["changed"])


if __name__ == "__main__":
    unittest.main()
