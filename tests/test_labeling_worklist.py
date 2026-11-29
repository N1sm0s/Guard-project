"""Labeling worklist: which snapshots to label, without any label. Pure logic on fake events."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrityguard.labeling_worklist import build_worklist  # noqa: E402


def _event(i):
    return {"event_id": f"e{i}", "captured_at_utc": f"2026-11-2{i % 9}T10:00:00+00:00",
            "snapshot_sha256": f"{i:064x}",
            "snapshot": {"remote_endpoints": [{"id": f"e{i}-f1"}, {"id": f"e{i}-f2"}]}}


def test_worklist_has_no_labels_and_mixes_queue_and_sample():
    events = [_event(i) for i in range(40)]
    queue = {f"e{i}" for i in range(0, 20)}
    items = build_worklist(queue, events, n_queue=5, n_other=5, seed=1)
    assert len(items) == 10
    assert all("label" not in item and "assessment" not in item for item in items)
    assert sum(item["source"] == "queue" for item in items) == 5
    assert all(item["event_id"] in queue for item in items if item["source"] == "queue")
    assert all(item["event_id"] not in queue for item in items if item["source"] == "sample")


def test_snapshots_without_endpoints_are_skipped():
    events = [_event(1), {**_event(2), "snapshot": {"remote_endpoints": []}}]
    items = build_worklist(set(), events, n_queue=0, n_other=5, seed=1)
    assert [item["event_id"] for item in items] == ["e1"]


def test_same_seed_gives_same_list_and_no_duplicates():
    events = [_event(i) for i in range(50)]
    a = build_worklist({"e3"}, events, n_queue=3, n_other=10, seed=7)
    b = build_worklist({"e3"}, events, n_queue=3, n_other=10, seed=7)
    assert a == b
    ids = [item["event_id"] for item in a]
    assert len(ids) == len(set(ids))
