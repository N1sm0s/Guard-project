"""Metrics dashboard renderer: reads the runtime evidence DB and writes one static HTML page."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from integrityguard.metrics_dashboard import build_dashboard_html, load_latency_series
from integrityguard.network_runtime_evidence import record_flow_inference, record_packet_capture_segment

CANDIDATE = "a" * 64
MANIFEST = "b" * 64


def _add_sample(path: Path, minute: int, inference_ms: float) -> None:
    capture = {"status": "parsed_best_effort",
               "counts": {"packets": 12, "parsed": 12, "non_ip_frames": 0, "unsupported_or_truncated": 0},
               "capture_interval_seconds": 30, "capture_sha256": f"{minute:064x}", "complete_flow_count": 1}
    segment = record_packet_capture_segment(path, observed_at_utc=f"2026-11-18T10:{minute:02d}:00Z", capture=capture)
    record_flow_inference(path, observed_at_utc=f"2026-11-18T10:{minute:02d}:01Z", inference_ms=inference_ms,
                          flows_scored=1, capture_status="parsed_best_effort", packets_seen=12,
                          candidate_sha256=CANDIDATE, feature_version=3,
                          dataset_manifest_sha256=MANIFEST, threshold=0.5, capture_segment_hash=segment)


class LatencySeriesTests(unittest.TestCase):
    def test_returns_samples_in_time_order(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "runtime.sqlite"
            _add_sample(path, 2, 4.0)
            _add_sample(path, 1, 3.0)
            series = load_latency_series(path)
        self.assertEqual([ms for _, ms in series], [3.0, 4.0])

    def test_missing_database_gives_empty_series(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(load_latency_series(Path(temp) / "absent.sqlite"), [])


class DashboardHtmlTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "runtime.sqlite"
        for minute, ms in ((1, 3.0), (2, 4.0), (3, 5.0)):
            _add_sample(self.path, minute, ms)

    def test_shows_sample_count_integrity_and_scope_note(self):
        html = build_dashboard_html(self.path)
        self.assertIn("<!doctype html>", html.lower())
        self.assertIn("Выборок инференса", html)
        self.assertIn(">3<", html)
        self.assertIn("Целостность цепочки:", html)
        self.assertIn('class="ok">проверена', html)
        self.assertIn("не нагрузочный тест", html)

    def test_escapes_html_in_values(self):
        html = build_dashboard_html(self.path, title="<script>alert(1)</script>")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_missing_database_renders_empty_state(self):
        with tempfile.TemporaryDirectory() as temp:
            html = build_dashboard_html(Path(temp) / "absent.sqlite")
        self.assertIn("Нет данных", html)


if __name__ == "__main__":
    unittest.main()


class GateStatusPanelTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "runtime.sqlite"
        _add_sample(self.db, 1, 3.0)

    def _write_gate(self, stages):
        import json
        path = self.root / "gate.json"
        path.write_text(json.dumps({"version": 2, "stages": stages}, ensure_ascii=False), encoding="utf-8")
        return path

    def test_panel_lists_thresholds_and_stage_statuses(self):
        gate = self._write_gate([
            {"id": 1, "title": "Происхождение данных", "status": "passed"},
            {"id": 5, "title": "Независимый тест", "status": "failed"},
            {"id": 6, "title": "Тест на целевой сети", "status": "open"},
        ])
        html = build_dashboard_html(self.db, gate_path=gate)
        self.assertIn("Допуск (release gate v2)", html)
        self.assertIn("recall ≥ 60%", html)
        self.assertIn("FPR ≤ 1%", html)
        self.assertIn("Независимый тест", html)
        self.assertIn("не пройдено", html)
        self.assertIn("Блокировка выключена", html)

    def test_missing_gate_file_says_status_not_set(self):
        html = build_dashboard_html(self.db, gate_path=self.root / "absent.json")
        self.assertIn("Статус допуска не задан", html)
