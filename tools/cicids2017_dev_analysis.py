"""Development analysis on split v2 (VALIDATION only): threshold curve and per-family recall for gradient boosting.

Thresholds are fixed by TRAINING benign scores only: for each registered quantile q, threshold = quantile(q)
of the training benign scores. The validation half of Wednesday is only used to report recall and FPR.
Per-family recall uses the attack label of each validation row (family = CSV Label).
The Friday test is NOT loaded.

Registration: docs/nn-registrations/cicids2017-dev-analysis-20261206.json
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicids2017_baselines as v1  # noqa: E402
import cicids2017_baselines_v2 as v2  # noqa: E402

QUANTILES = [0.9975, 0.999, 0.9995, 0.9999]


def load_with_labels(name: str, start: float, end: float):
    """Same rows and slicing as cicids2017_baselines_v2.load_rows, plus the label string of each row."""
    csv.field_size_limit(10**8)
    with (v1.CLEAN / name).open(newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = [h.strip() for h in next(reader)]
        keep = [i for i, h in enumerate(header) if h not in v2.EXCLUDE]
        label_i = header.index("Label")
        rows = list(reader)
    lo, hi = int(len(rows) * start), int(len(rows) * end)
    part = rows[lo:hi]
    x = np.asarray([[float(r[i]) for i in keep] for r in part], dtype=np.float32)
    labels = [r[label_i].strip() for r in part]
    return x, labels


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "cicids2017" / "dev-analysis"
    parts = [v2.load_rows(n) for n in v2.FULL_TRAIN] + [v2.load_rows(v2.WED, 0.0, 0.5)]
    x_tr = np.concatenate([p[0] for p in parts])
    y_tr = np.concatenate([p[1] for p in parts])
    x_ev, labels = load_with_labels(v2.WED, 0.5, 1.0)
    y_ev = np.asarray([0 if l == "BENIGN" else 1 for l in labels], dtype=np.int8)

    score = v1.fit_boosting(x_tr, y_tr)
    s_train_benign = score(x_tr[y_tr == 0])
    s_ev = score(x_ev)
    labels_arr = np.asarray(labels)
    n_att, n_ben = int((y_ev == 1).sum()), int((y_ev == 0).sum())

    curve = []
    for q in QUANTILES:
        threshold = float(np.quantile(s_train_benign, q))
        flagged = s_ev >= threshold
        tp = int((flagged & (y_ev == 1)).sum())
        fp = int((flagged & (y_ev == 0)).sum())
        families = {}
        for family in sorted(set(labels) - {"BENIGN"}):
            mask = labels_arr == family
            n = int(mask.sum())
            hit = int((flagged & mask).sum())
            families[family] = {"attack": n, "tp": hit, "recall": hit / n,
                                "recall_ci95": list(v1.wilson(hit, n))}
        curve.append({"train_benign_quantile": q, "threshold": threshold,
                      "attack": n_att, "benign": n_ben, "tp": tp, "fp": fp,
                      "recall": tp / max(n_att, 1), "recall_ci95": list(v1.wilson(tp, n_att)),
                      "fpr": fp / max(n_ben, 1), "fpr_ci95": list(v1.wilson(fp, n_ben)),
                      "families": families})
        print(f"q={q} thr={threshold:.5f} recall={tp / max(n_att, 1):.4f} fpr={fp / max(n_ben, 1):.5f}", flush=True)

    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps({
        "stage": "dev_analysis_validation_v2", "model": "gradient_boosting (v1 settings)",
        "quantiles": QUANTILES, "curve": curve, "test_loaded": False, "research_only": True,
        "promotion_eligible": False}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
