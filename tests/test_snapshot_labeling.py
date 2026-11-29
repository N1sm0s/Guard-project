"""Label one snapshot per remote endpoint with an evidence file, through the existing ledger. Temp files only."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrityguard.network_label_reviews import NetworkLabelReviews  # noqa: E402
from integrityguard.snapshot_labeling import label_snapshot  # noqa: E402

SHA = "a" * 64
EVENT = {"event_id": "evt-1", "snapshot_sha256": SHA,
         "snapshot": {"remote_endpoints": [{"id": "f1"}, {"id": "f2"}]}}
EVIDENCE = b"Operator evidence: capture export showing 22 SYN probes on distinct ports from one source"
RATIONALE = "Probes on many ports from one source; checked against the capture export."


class _Log:
    def __init__(self, event):
        self._events = [event]

    def all_events(self):
        return list(self._events)


def _files(tmp_path):
    evidence = tmp_path / "evidence.txt"
    evidence.write_bytes(EVIDENCE)
    return evidence, NetworkLabelReviews(tmp_path / "reviews.sqlite")


def test_labels_every_endpoint_and_snapshot_becomes_block(tmp_path):
    evidence, reviews = _files(tmp_path)
    result = label_snapshot(reviews, EVENT, {"f1": True, "f2": False}, evidence, RATIONALE)
    assert set(result) == {"f1", "f2"}
    labeled = reviews.adjudicated_snapshot_labels(_Log(EVENT))
    assert [item["label"] for item in labeled] == ["BLOCK"]


def test_all_endpoints_benign_becomes_allow(tmp_path):
    evidence, reviews = _files(tmp_path)
    label_snapshot(reviews, EVENT, {"f1": False, "f2": False}, evidence, RATIONALE)
    labeled = reviews.adjudicated_snapshot_labels(_Log(EVENT))
    assert [item["label"] for item in labeled] == ["ALLOW"]


def test_missing_endpoint_label_is_refused(tmp_path):
    evidence, reviews = _files(tmp_path)
    with pytest.raises(ValueError, match="every endpoint"):
        label_snapshot(reviews, EVENT, {"f1": True}, evidence, RATIONALE)


def test_snapshot_without_endpoints_is_refused(tmp_path):
    evidence, reviews = _files(tmp_path)
    empty = {**EVENT, "snapshot": {"remote_endpoints": []}}
    with pytest.raises(ValueError, match="no remote endpoints"):
        label_snapshot(reviews, empty, {}, evidence, RATIONALE)
