"""Non-destructive evidence archive: copy old rows into a separate file and sign a checkpoint.

Live rows are never deleted here: triggers forbid it, and deletion needs an explicit user decision.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from integrityguard import evidence_archive as ea
from integrityguard import network_runtime_evidence as nre
from tests.test_runtime_anchor import _add_round


class EvidenceArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.db = root / "runtime.sqlite"
        self.archive_dir = root / "archive"
        key_patch = mock.patch.object(nre, "_anchor_key_path", return_value=root / "anchor.key")
        key_patch.start()
        self.addCleanup(key_patch.stop)
        for minute in range(1, 6):  # observed 10:01 .. 10:05, one flow and one sample per round
            _add_round(self.db, minute)

    def test_plan_counts_rows_older_than_cutoff_without_writing(self):
        plan = ea.plan_archive(self.db, "2026-11-18T10:03:00Z")
        self.assertEqual(plan["captured_flows"]["rows"], 2)
        self.assertEqual(plan["flow_inference_samples"]["rows"], 2)
        self.assertFalse(self.archive_dir.exists())

    def test_archive_copies_prefix_and_writes_signed_checkpoint(self):
        result = ea.archive_before(self.db, self.archive_dir, "2026-11-18T10:03:00Z")
        checkpoint = Path(result["checkpoint"])
        self.assertTrue(checkpoint.is_file())
        self.assertTrue(ea.verify_checkpoint(checkpoint))
        with closing(sqlite3.connect(result["archive"])) as db:
            archived = [row[0] for row in db.execute(
                "SELECT record_hash FROM captured_flows ORDER BY seq")]
        with closing(sqlite3.connect(self.db)) as live:
            expected = [row[0] for row in live.execute(
                "SELECT record_hash FROM captured_flows WHERE seq <= ? ORDER BY seq",
                (result["tables"]["captured_flows"]["upto_seq"],))]
        self.assertEqual(archived, expected)
        self.assertEqual(len(archived), 2)

    def test_live_database_is_not_modified(self):
        with closing(sqlite3.connect(self.db)) as live:
            before = live.execute("SELECT COUNT(*) FROM captured_flows").fetchone()[0]
        ea.archive_before(self.db, self.archive_dir, "2026-11-18T10:03:00Z")
        with closing(sqlite3.connect(self.db)) as live:
            after = live.execute("SELECT COUNT(*) FROM captured_flows").fetchone()[0]
        self.assertEqual(before, after)

    def test_tampered_archive_fails_checkpoint_verification(self):
        result = ea.archive_before(self.db, self.archive_dir, "2026-11-18T10:03:00Z")
        with closing(sqlite3.connect(result["archive"])) as db:
            db.execute("UPDATE captured_flows SET flow_json = '{\"forged\":true}' WHERE seq = 1")
            db.commit()
        self.assertFalse(ea.verify_checkpoint(Path(result["checkpoint"])))

    def test_checkpoint_resigned_with_plain_hash_is_rejected(self):
        result = ea.archive_before(self.db, self.archive_dir, "2026-11-18T10:03:00Z")
        checkpoint = Path(result["checkpoint"])
        data = json.loads(checkpoint.read_text(encoding="utf-8"))
        data["tables"]["captured_flows"]["rows"] = 99
        body = {k: v for k, v in data.items() if k != "checkpoint_mac"}
        data["checkpoint_mac"] = nre._digest(body)
        checkpoint.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        self.assertFalse(ea.verify_checkpoint(checkpoint))


if __name__ == "__main__":
    unittest.main()
