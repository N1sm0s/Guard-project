"""Operator dialog: label each remote endpoint of one captured snapshot, with one evidence file.

For each endpoint the operator ticks «вредоносный» if it is malicious; an unticked endpoint means «безопасный».
Nothing is written until the operator chooses «Записать метку» (the default is «Ничего не делать»).
Writes only to the label ledger (network_label_reviews). It never blocks or changes traffic.
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel,
                               QLineEdit, QPushButton, QScrollArea, QVBoxLayout, QWidget)

from .network_label_reviews import NetworkLabelReviews
from .snapshot_labeling import label_snapshot

_ACTIONS = (("none", "Ничего не делать"), ("record", "Записать метку"), ("hold", "Оставить на проверке"))


class LabelingDialog(QDialog):
    def __init__(self, event: dict, ledger_path: Path, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Разметка снимка с файлом-свидетельством")
        self.resize(720, 640)
        self._event = event
        self._reviews = NetworkLabelReviews(Path(ledger_path))
        self._evidence: Path | None = None
        self._checks: dict[str, QCheckBox] = {}

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Отметьте галочкой адреса, которые вредоносные. Неотмеченный адрес — безопасный. "
                                "Снимок станет «угроза», если хотя бы один адрес вредоносный."))
        endpoint_box = QWidget()
        form = QFormLayout(endpoint_box)
        for flow in (event.get("snapshot", {}).get("remote_endpoints") or []):
            if not isinstance(flow, dict) or not flow.get("id"):
                continue
            fid = str(flow["id"])
            check = QCheckBox("вредоносный")
            self._checks[fid] = check
            form.addRow(fid, check)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(endpoint_box)
        scroll.setMinimumHeight(160)
        scroll.setMaximumHeight(380)
        layout.addWidget(scroll)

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

        self._action = QComboBox()
        for key, text in _ACTIONS:
            self._action.addItem(text, key)
        layout.addWidget(QLabel("Что сделать со снимком:"))
        layout.addWidget(self._action)

        self._status = QLabel("")
        self._status.setWordWrap(True)
        layout.addWidget(self._status)

        buttons = QHBoxLayout()
        save = QPushButton("Выполнить")
        save.clicked.connect(self.save)
        close = QPushButton("Закрыть")
        close.clicked.connect(self.reject)
        buttons.addStretch(1)
        buttons.addWidget(save)
        buttons.addWidget(close)
        layout.addLayout(buttons)

    # Methods the buttons call; the tests use them directly as well.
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
        self._checks[flow_id].setChecked(bool(malicious))

    def set_action(self, key: str) -> None:
        self._action.setCurrentIndex(next(i for i, (k, _t) in enumerate(_ACTIONS) if k == key))

    def status_text(self) -> str:
        return self._status.text()

    def save(self) -> bool:
        action = self._action.currentData()
        if action == "none":
            self._status.setText("Выберите действие. По умолчанию ничего не записывается.")
            return False
        if action == "hold":
            self._status.setText("Снимок оставлен на проверке. Метка не записана.")
            return False
        if self._evidence is None:
            self._status.setText("Выберите файл-свидетельство: без внешнего файла метка не принимается.")
            return False
        labels = {fid: check.isChecked() for fid, check in self._checks.items()}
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
