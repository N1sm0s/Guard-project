"""Operator dialog: label each remote endpoint of one captured snapshot, with one evidence file.

Writes only to the label ledger (network_label_reviews). It never blocks or changes traffic.
The ledger decides whether the votes are accepted; this dialog only collects them and shows the reason
when they are refused.
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (QComboBox, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel,
                               QLineEdit, QPushButton, QVBoxLayout)

from .network_label_reviews import NetworkLabelReviews
from .snapshot_labeling import label_snapshot


class LabelingDialog(QDialog):
    def __init__(self, event: dict, ledger_path: Path, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Разметка снимка с файлом-свидетельством")
        self._event = event
        self._reviews = NetworkLabelReviews(Path(ledger_path))
        self._evidence: Path | None = None
        self._combos: dict[str, QComboBox] = {}

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Каждый удалённый адрес снимка нужно разметить. Снимок станет «угроза», если хотя бы "
                                "один адрес вредоносный; «безопасный», если все адреса безопасные."))
        form = QFormLayout()
        for flow in (event.get("snapshot", {}).get("remote_endpoints") or []):
            if not isinstance(flow, dict) or not flow.get("id"):
                continue
            fid = str(flow["id"])
            combo = QComboBox()
            combo.addItems(["вредоносный", "безопасный"])
            self._combos[fid] = combo
            form.addRow(fid, combo)
        layout.addLayout(form)

        evidence_row = QHBoxLayout()
        self._evidence_label = QLabel("Файл-свидетельство не выбран")
        choose = QPushButton("Выбрать файл…")
        choose.clicked.connect(self._choose_evidence)
        evidence_row.addWidget(self._evidence_label)
        evidence_row.addWidget(choose)
        layout.addLayout(evidence_row)

        self._rationale = QLineEdit()
        self._rationale.setPlaceholderText("Обоснование (не менее 20 символов)")
        layout.addWidget(self._rationale)

        self._status = QLabel("")
        self._status.setWordWrap(True)
        layout.addWidget(self._status)

        buttons = QHBoxLayout()
        save = QPushButton("Записать метку")
        save.clicked.connect(self.save)
        close = QPushButton("Закрыть")
        close.clicked.connect(self.reject)
        buttons.addStretch(1)
        buttons.addWidget(save)
        buttons.addWidget(close)
        layout.addLayout(buttons)

    # Small methods the dialog's buttons call; also used directly by tests.
    def set_evidence(self, path: Path) -> None:
        self._evidence = Path(path)
        self._evidence_label.setText(Path(path).name)

    def _choose_evidence(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Файл-свидетельство")
        if name:
            self.set_evidence(Path(name))

    def set_rationale(self, text: str) -> None:
        self._rationale.setText(text)

    def set_label(self, flow_id: str, malicious: bool) -> None:
        self._combos[flow_id].setCurrentIndex(0 if malicious else 1)

    def status_text(self) -> str:
        return self._status.text()

    def save(self) -> bool:
        if self._evidence is None:
            self._status.setText("Выберите файл-свидетельство: без внешнего файла метка не принимается.")
            return False
        labels = {fid: combo.currentIndex() == 0 for fid, combo in self._combos.items()}
        try:
            result = label_snapshot(self._reviews, self._event, labels, self._evidence, self._rationale.text())
        except (ValueError, OSError) as error:
            self._status.setText(f"Метка не записана: {error}")
            return False
        accepted = [fid for fid, decision in result.items() if decision.get("accepted")]
        self._status.setText(f"Голоса записаны: {len(result)}. Принято к обучению: {len(accepted)} из {len(result)}. "
                             "Для согласия нужен голос второго рецензента с тем же выводом.")
        self.accept()
        return True
