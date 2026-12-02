"""Incremental runtime_summary with a hash-protected anchor.

Rows up to the anchor are trusted by the incremental path, so these tests pin down:
- the incremental result equals a full re-verification of the same data;
- a periodic full re-verification detects tampering with an already-anchored row;
- a modified anchor file is rejected and the result falls back to full verification.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from integrityguard import network_runtime_evidence as nre
from integrityguard.network_runtime_evidence import (
    record_captured_flows,
    record_flow_inference,
    record_packet_capture_segment,
    runtime_summary,
)

CANDIDATE = "a" * 64
MANIFEST = "b" * 64


def _segment(path: Path, minute: int) -> str:
    capture = {
        "status": "parsed_best_effort",
        "counts": {"packets": 12, "parsed": 12, "non_ip_frames": 0, "unsupported_or_truncated": 0},
        "capture_interval_seconds": 30,
        "capture_sha256": f"{minute:064x}",
        "complete_flow_count": 1,
    }
    return record_packet_capture_segment(path, observed_at_utc=f"2026-11-18T10:{minute:02d}:00Z", capture=capture)


def _flows() -> list[dict]:
    return [{
        "protocol": "tcp", "originator_ip": "192.0.2.10", "originator_port": 51000,
        "responder_ip": "192.0.2.20", "responder_port": 443,
        "first_seen": 1.0, "last_seen": 2.0, "duration_seconds": 1.0,
        "total_packets": 4, "total_bytes": 512, "direction_a_bytes": 256,
        "direction_b_bytes": 256, "complete": True, "features": [0.0] * 8,
    }]


def _add_round(path: Path, minute: int) -> None:
    segment = _segment(path, minute)
    record_captured_flows(path, segment_hash=segment, observed_at_utc=f"2026-11-18T10:{minute:02d}:00Z",
                          flows=_flows())
    record_flow_inference(path, observed_at_utc=f"2026-11-18T10:{minute:02d}:01Z", inference_ms=2.0 + minute,
                          flows_scored=1, capture_status="parsed_best_effort", packets_seen=12,
                          candidate_sha256=CANDIDATE, feature_version=3,
                          dataset_manifest_sha256=MANIFEST, threshold=0.5, capture_segment_hash=segment)


class RuntimeAnchorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "runtime.sqlite"
        key_patch = mock.patch.object(nre, "_anchor_key_path", return_value=Path(temp.name) / "anchor.key")
        key_patch.start()
        self.addCleanup(key_patch.stop)
        _add_round(self.path, 1)
        _add_round(self.path, 2)

    def test_incremental_result_equals_full_reverification(self):
        runtime_summary(self.path)  # full run, writes the anchor
        _add_round(self.path, 3)    # new rows after the anchor
        incremental = runtime_summary(self.path)
        nre._anchor_path(self.path).unlink()
        full = runtime_summary(self.path)
        self.assertEqual(json.dumps(incremental, sort_keys=True), json.dumps(full, sort_keys=True))
        self.assertEqual(full["sample_count"], 3)
        self.assertTrue(full["captured_flow_integrity_valid"])

    def test_periodic_full_check_detects_tampering_with_an_anchored_row(self):
        runtime_summary(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("DROP TRIGGER packet_segments_no_update")
            db.execute("UPDATE packet_capture_segments SET payload_json = '{\"tampered\":true}' WHERE seq = 1")
            db.commit()
        # Incremental verification trusts the anchored prefix; that limitation is what the periodic full run covers.
        state = json.loads(json.dumps(nre._load_anchor(self.path)["state"]))
        nre._save_anchor(self.path, state, "2000-01-01T00:00:00+00:00", 0)  # make the anchor due for a full run
        result = runtime_summary(self.path)
        self.assertFalse(result["capture_integrity_valid"])

    def test_modified_anchor_is_rejected_and_result_comes_from_full_verification(self):
        runtime_summary(self.path)
        anchor_file = nre._anchor_path(self.path)
        data = json.loads(anchor_file.read_text(encoding="utf-8"))
        data["state"]["inference"]["values"] = [0.0]  # forge a cached measurement
        anchor_file.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        self.assertIsNone(nre._load_anchor(self.path))
        result = runtime_summary(self.path)
        self.assertEqual(result["sample_count"], 2)
        self.assertTrue(result["integrity_valid"])

    def test_incremental_error_falls_back_to_full_verification(self):
        runtime_summary(self.path)
        _add_round(self.path, 3)
        real_scan_all = nre._scan_all
        calls = []

        def fail_first_scan(db_path, state):
            calls.append(1)
            if len(calls) == 1:  # the incremental pass hits a transient error (e.g. database locked)
                raise sqlite3.OperationalError("database is locked")
            return real_scan_all(db_path, state)

        with mock.patch.object(nre, "_scan_all", side_effect=fail_first_scan):
            result = runtime_summary(self.path)
        self.assertEqual(len(calls), 2)  # incremental failed, then full verification ran
        self.assertEqual(result["sample_count"], 3)
        self.assertTrue(result["integrity_valid"])

    def test_anchor_resigned_with_plain_hash_is_rejected(self):
        runtime_summary(self.path)
        anchor_file = nre._anchor_path(self.path)
        data = json.loads(anchor_file.read_text(encoding="utf-8"))
        data["state"]["inference"]["values"] = [0.0]
        body = {k: v for k, v in data.items() if k != "anchor_sha256"}
        data["anchor_sha256"] = nre._digest(body)  # an attacker who can write the data folder recomputes a plain hash
        anchor_file.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        self.assertIsNone(nre._load_anchor(self.path))


if __name__ == "__main__":
    unittest.main()
