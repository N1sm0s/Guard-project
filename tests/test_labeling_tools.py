"""Labeling helpers: facts (marked as indicators), remaining work, reviewer agreement. Read-only; temp ledger."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrityguard.labeling_tools import agreement_report, remaining_work, snapshot_facts  # noqa: E402
from integrityguard.network_label_reviews import NetworkLabelReviews  # noqa: E402

RATIONALE = "Probes on many ports from one source; checked against the capture export."
EVENT = {"event_id": "e1", "captured_at_utc": "2026-11-27T10:00:00+00:00", "snapshot_sha256": "d" * 64,
         "snapshot": {"remote_endpoints": [
             {"id": "f1", "remote_ip": "203.0.113.9", "remote_scope": "public", "connection_count": 40,
              "distinct_remote_ports": 30, "remote_ports_sample": [22, 23, 80], "protocols": ["TCP"],
              "states": {"SYN_SENT": 35, "ESTABLISHED": 5}},
             {"id": "f2", "remote_ip": "198.51.100.4", "remote_scope": "public", "connection_count": 3,
              "distinct_remote_ports": 1, "remote_ports_sample": [443], "protocols": ["TCP"],
              "states": {"ESTABLISHED": 3}}]}}
ITEM = {"event_id": "e1", "snapshot_sha256": "d" * 64, "endpoints": ["f1", "f2"]}


def _evidence(tmp_path):
    p = tmp_path / "ev.txt"
    p.write_bytes(b"Operator evidence: capture export with 30 SYN probes on distinct ports")
    return p


class _Log:
    def all_events(self):
        return [EVENT]


def test_facts_mark_indicators_as_not_verdicts():
    facts = snapshot_facts(EVENT)
    assert facts["event_id"] == "e1"
    assert len(facts["endpoints"]) == 2
    texts = [i["note"] for i in facts["indicators"]]
    assert texts and all("признак" in t for t in texts)
    assert not any("вредонос" in t.lower() for t in texts)


def test_remaining_work_lists_unlabeled_and_partial(tmp_path):
    reviews = NetworkLabelReviews(tmp_path / "r.sqlite")
    reviews.propose("e1", "f1", "d" * 64, True, _evidence(tmp_path), RATIONALE)
    left = remaining_work([ITEM], reviews, [EVENT])
    assert [(i["event_id"], s) for i, s in left] == [("e1", "partial")]


def test_agreement_report_flags_conflict_and_agreement(tmp_path, monkeypatch):
    import integrityguard.network_label_reviews as nlr
    reviews = NetworkLabelReviews(tmp_path / "r.sqlite")
    ev = _evidence(tmp_path)
    monkeypatch.setattr(nlr, "reviewer_identity", lambda: "first-reviewer")
    reviews.propose("e1", "f1", "d" * 64, True, ev, RATIONALE)
    reviews.propose("e1", "f2", "d" * 64, False, ev, RATIONALE)
    assert agreement_report([ITEM], reviews)[0]["status"] == "single"
    monkeypatch.setattr(nlr, "reviewer_identity", lambda: "second-reviewer")
    reviews.propose("e1", "f1", "d" * 64, False, ev, RATIONALE)
    assert agreement_report([ITEM], reviews)[0]["status"] == "disputed"


def test_queue_rows_show_status_and_agreement_for_every_item(tmp_path):
    from integrityguard.labeling_tools import queue_rows
    reviews = NetworkLabelReviews(tmp_path / "r.sqlite")
    rows = queue_rows([ITEM], {"e1": EVENT}, reviews)
    assert len(rows) == 1
    row = rows[0]
    assert row["event_id"] == "e1"
    assert row["endpoints"] == 2
    assert row["status"] == "unlabeled"
    assert row["agreement"] == "none"
