"""Baseline models on the pre-registered CIC-IDS2017 split (docs/nn-registrations/cicids2017-split-20261203.json).

Stage 'validation' only: train on Monday+Tuesday, evaluate on Wednesday (development).
The Friday test split is NOT loaded by this script; a test stage must be added and registered before it is run.

Feature profile (registered): all 79 CSV columns minus Flow ID, Source/Destination IP and Port, Timestamp, Label.
Threshold rule (registered): 99.75th percentile of TRAINING benign scores.

Usage:
  python tools/cicids2017_baselines.py --stage validation --out outputs/cicids2017/validation
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
CLEAN = ROOT / "data" / "processed" / "cicids2017" / "clean"
SEED = 1907
EXCLUDE = {"Flow ID", "Source IP", "Destination IP", "Source Port", "Destination Port", "Timestamp", "Label"}
TRAIN_FILES = ["Monday-WorkingHours.pcap_ISCX.csv", "Tuesday-WorkingHours.pcap_ISCX.csv"]
VALIDATION_FILES = ["Wednesday-workingHours.pcap_ISCX.csv"]
STAGES = {"validation": (TRAIN_FILES, VALIDATION_FILES)}


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def load(files: list[str]) -> tuple[np.ndarray, np.ndarray]:
    csv.field_size_limit(10**8)
    xs, ys = [], []
    for name in files:
        with (CLEAN / name).open(newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            header = [h.strip() for h in next(reader)]
            keep = [i for i, h in enumerate(header) if h not in EXCLUDE]
            label_i = header.index("Label")
            rows, labels = [], []
            for row in reader:
                rows.append([float(row[i]) for i in keep])
                labels.append(0 if row[label_i].strip() == "BENIGN" else 1)
        xs.append(np.asarray(rows, dtype=np.float32))
        ys.append(np.asarray(labels, dtype=np.int8))
        print(f"loaded {name}: rows={len(labels)} attack={sum(labels)} features={len(keep)}", flush=True)
    return np.concatenate(xs), np.concatenate(ys)


def fit_logistic(x, y):
    mean, std = x.mean(axis=0), x.std(axis=0) + 1e-9
    model = LogisticRegression(max_iter=500, class_weight="balanced", random_state=SEED)
    model.fit((x - mean) / std, y)
    return lambda z: model.predict_proba((z - mean) / std)[:, 1]


def fit_boosting(x, y):
    model = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, class_weight="balanced",
                                           random_state=SEED)
    model.fit(x, y)
    return lambda z: model.predict_proba(z)[:, 1]


MODELS = {"logistic_regression": fit_logistic, "gradient_boosting": fit_boosting}


def evaluate(name, fit, x_tr, y_tr, x_ev, y_ev) -> dict:
    score = fit(x_tr, y_tr)
    threshold = float(np.quantile(score(x_tr[y_tr == 0]), 0.9975))
    s = score(x_ev)
    n_att, n_ben = int((y_ev == 1).sum()), int((y_ev == 0).sum())
    tp = int(((s >= threshold) & (y_ev == 1)).sum())
    fp = int(((s >= threshold) & (y_ev == 0)).sum())
    auc = float(roc_auc_score(y_ev, s)) if n_att and n_ben else None
    recall = tp / max(n_att, 1)
    fpr = fp / max(n_ben, 1)
    return {"model": name, "threshold": threshold, "auc": auc,
            "attack": n_att, "benign": n_ben, "tp": tp, "fp": fp,
            "recall": recall, "recall_ci95": list(wilson(tp, n_att)),
            "fpr": fpr, "fpr_ci95": list(wilson(fp, n_ben))}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stage", choices=sorted(STAGES), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    train_files, eval_files = STAGES[args.stage]
    x_tr, y_tr = load(train_files)
    x_ev, y_ev = load(eval_files)
    results = [evaluate(n, f, x_tr, y_tr, x_ev, y_ev) for n, f in MODELS.items()]
    for r in results:
        print(json.dumps(r, ensure_ascii=False), flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.json").write_text(json.dumps({
        "stage": args.stage, "train_files": train_files, "eval_files": eval_files,
        "features": "all columns minus EXCLUDE", "seed": SEED, "research_only": True,
        "promotion_eligible": False, "results": results}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
