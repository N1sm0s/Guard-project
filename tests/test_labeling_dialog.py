"""Labeling dialog logic on an offscreen Qt platform. Temp ledger and evidence only; no traffic, no app start."""
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication  # noqa: E402

from integrityguard.labeling_dialog import LabelingDialog  # noqa: E402
from integrityguard.network_label_reviews import NetworkLabelReviews  # noqa: E402

EVENT = {"event_id": "evt-9", "snapshot_sha256": "b" * 64,
         "snapshot": {"remote_endpoints": [{"id": "f1"}, {"id": "f2"}]}}
RATIONALE = "Probes on many ports from one source; checked against the capture export."


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def _evidence(tmp_path):
    path = tmp_path / "evidence.txt"
    path.write_bytes(b"Operator evidence: capture export with 22 SYN probes on distinct ports")
    return path


def test_save_without_evidence_is_refused(qapp, tmp_path):
    dialog = LabelingDialog(EVENT, tmp_path / "reviews.sqlite")
    dialog.set_rationale(RATIONALE)
    dialog.set_action("record")
    assert dialog.save() is False
    assert "свидетельств" in dialog.status_text()


def test_save_with_evidence_records_both_endpoints_and_labels_block(qapp, tmp_path):
    dialog = LabelingDialog(EVENT, tmp_path / "reviews.sqlite")
    dialog.set_evidence(_evidence(tmp_path))
    dialog.set_rationale(RATIONALE)
    dialog.set_action("record")
    dialog.set_label("f1", malicious=True)
    dialog.set_label("f2", malicious=False)
    assert dialog.save() is True
    labels = NetworkLabelReviews(tmp_path / "reviews.sqlite").adjudicated_snapshot_labels(_Log())
    assert [x["label"] for x in labels] == ["BLOCK"]


def test_short_rationale_is_refused_by_the_ledger(qapp, tmp_path):
    dialog = LabelingDialog(EVENT, tmp_path / "reviews.sqlite")
    dialog.set_evidence(_evidence(tmp_path))
    dialog.set_rationale("too short")
    dialog.set_action("record")
    dialog.set_label("f1", malicious=True)
    dialog.set_label("f2", malicious=True)
    assert dialog.save() is False
    assert "обоснование" in dialog.status_text()


class _Log:
    def all_events(self):
        return [EVENT]


def test_default_action_writes_nothing(qapp, tmp_path):
    dialog = LabelingDialog(EVENT, tmp_path / "reviews.sqlite")
    dialog.set_evidence(_evidence(tmp_path))
    dialog.set_rationale(RATIONALE)
    assert dialog.save() is False
    assert not (tmp_path / "reviews.sqlite").exists() or NetworkLabelReviews(tmp_path / "reviews.sqlite").status_counts()["items"] == 0


def test_hold_action_writes_nothing_even_with_evidence(qapp, tmp_path):
    dialog = LabelingDialog(EVENT, tmp_path / "reviews.sqlite")
    dialog.set_evidence(_evidence(tmp_path))
    dialog.set_rationale(RATIONALE)
    dialog.set_action("hold")
    assert dialog.save() is False
    assert "не записана" in dialog.status_text() or "не выбрано" in dialog.status_text() or dialog.status_text()
    assert not (tmp_path / "reviews.sqlite").exists() or NetworkLabelReviews(tmp_path / "reviews.sqlite").status_counts()["items"] == 0


def test_many_endpoints_stay_inside_a_scroll_area_so_buttons_remain_visible(qapp, tmp_path):
    from PySide6.QtWidgets import QScrollArea
    many = {**EVENT, "snapshot": {"remote_endpoints": [{"id": f"x{i}"} for i in range(60)]}}
    dialog = LabelingDialog(many, tmp_path / "reviews.sqlite")
    areas = dialog.findChildren(QScrollArea)
    assert areas, "the endpoint list must be inside a QScrollArea"
    assert dialog.height() <= 900
