"""Status of each worklist snapshot in the label ledger. Temp ledger and evidence only; no labels are written here."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrityguard.network_label_reviews import NetworkLabelReviews  # noqa: E402
from integrityguard.snapshot_labeling import label_snapshot  # noqa: E402
from integrityguard.labeling_worklist import worklist_status  # noqa: E402

RATIONALE = "Probes on many ports from one source; checked against the capture export."
EVENT = {"event_id": "e1", "snapshot_sha256": "c" * 64,
         "snapshot": {"remote_endpoints": [{"id": "f1"}, {"id": "f2"}]}}
ITEM = {"event_id": "e1", "snapshot_sha256": "c" * 64, "endpoints": ["f1", "f2"]}


def _evidence(tmp_path):
    p = tmp_path / "ev.txt"
    p.write_bytes(b"Operator evidence: capture export with 22 SYN probes on distinct ports")
    return p


def test_unlabeled_snapshot_is_awaiting(tmp_path):
    reviews = NetworkLabelReviews(tmp_path / "r.sqlite")
    assert worklist_status([ITEM], reviews, [EVENT]) == {"e1": "unlabeled"}


def test_fully_labeled_snapshot_is_accepted(tmp_path):
    reviews = NetworkLabelReviews(tmp_path / "r.sqlite")
    label_snapshot(reviews, EVENT, {"f1": True, "f2": False}, _evidence(tmp_path), RATIONALE)
    assert worklist_status([ITEM], reviews, [EVENT]) == {"e1": "accepted"}


def test_partly_labeled_snapshot_is_partial(tmp_path):
    reviews = NetworkLabelReviews(tmp_path / "r.sqlite")
    reviews.propose("e1", "f1", "c" * 64, True, _evidence(tmp_path), RATIONALE)
    assert worklist_status([ITEM], reviews, [EVENT]) == {"e1": "partial"}
