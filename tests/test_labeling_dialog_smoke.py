"""Smoke test: the labeling dialog builds one checkbox per remote endpoint of a snapshot (offscreen)."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class LabelingDialogSmokeTests(unittest.TestCase):
    def test_dialog_builds_one_checkbox_per_endpoint(self):
        from PySide6.QtWidgets import QApplication

        from integrityguard.labeling_dialog import LabelingDialog

        app = QApplication.instance() or QApplication([])
        event = {"snapshot": {"remote_endpoints": [{"id": "198.51.100.7"}, {"id": "203.0.113.9"}, {"no_id": True}]}}
        with tempfile.TemporaryDirectory() as temp:
            dialog = LabelingDialog(event, Path(temp) / "ledger.sqlite")
            self.addCleanup(dialog.deleteLater)
            self.assertEqual(sorted(dialog._checks), ["198.51.100.7", "203.0.113.9"])
            self.assertFalse(any(check.isChecked() for check in dialog._checks.values()))
        self.assertIsNotNone(app)


if __name__ == "__main__":
    unittest.main()
