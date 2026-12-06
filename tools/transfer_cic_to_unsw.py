"""External evaluation: train on CIC-IDS2017 (split v2 training rows), evaluate on UNSW-NB15 training CSV.

UNSW-NB15 is not in any registered split; its attack categories (Exploits, Fuzzers, Generic, Reconnaissance,
Backdoor, Shellcode, Worms, Analysis, DoS) are new families for the model. Only 12 features are shared by
meaning; they are computed from each dataset's own columns (mapping below, units converted). The mapping is
approximate: results show transfer under this mapping, not a property of either dataset alone.

Train: CIC Monday + Tuesday + Wednesday rows 0-50% (split v2 training rows), 12 features.
Threshold: 99.75th percentile of CIC TRAINING benign scores (not re-tuned on UNSW).
Eval: all UNSW rows; attack = label 1; recall per attack_cat; FPR on UNSW Normal rows.
Models: gradient boosting (v1 settings) and MLP (v2 settings). Friday and Thursday are not used.

Registration: docs/nn-registrations/transfer-cic-to-unsw-20261206.json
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
import cicids2017_nn_v2 as nn2  # noqa: E402

UNSW = ROOT / "data" / "raw" / "unsw-nb15" / "UNSW_NB15_training-set.csv"
CIC_FEATURES = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets",
                "Total Length of Fwd Packets", "Total Length of Bwd Packets",
                "Fwd Packet Length Mean", "Bwd Packet Length Mean", "Flow Bytes/s", "Flow Packets/s",
                "Flow IAT Mean", "Fwd IAT Mean", "Bwd IAT Mean"]
Q = 0.9975


def cic_rows(name: str, start: float, end: float):
    csv.field_size_limit(10**8)
    with (v1.CLEAN / name).open(newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = [h.strip() for h in next(reader)]
        idx = [header.index(c) for c in CIC_FEATURES]
        label_i = header.index("Label")
        rows = list(reader)
    lo, hi = int(len(rows) * start), int(len(rows) * end)
    part = rows[lo:hi]
    x = np.asarray([[float(r[i]) for i in idx] for r in part], dtype=np.float64)
    y = np.asarray([0 if r[label_i].strip() == "BENIGN" else 1 for r in part], dtype=np.int8)
    return x, y


def unsw_rows():
    csv.field_size_limit(10**8)
    with UNSW.open(newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        h = [c.strip().lstrip("﻿") for c in next(reader)]
        rows = list(reader)
    g = {c: h.index(c) for c in ["dur", "spkts", "dpkts", "sbytes", "dbytes", "smean", "dmean",
                                 "attack_cat", "label"]}
    out = []
    cats = []
    labels = []
    for r in rows:
        dur = float(r[g["dur"]])
        spk, dpk = float(r[g["spkts"]]), float(r[g["dpkts"]])
        sby, dby = float(r[g["sbytes"]]), float(r[g["dbytes"]])
        total_pk, total_by = spk + dpk, sby + dby
        duration_us = dur * 1e6
        flow_iat_mean = (dur / (total_pk - 1)) * 1e6 if total_pk > 1 else 0.0
        out.append([
            duration_us, spk, dpk, sby, dby,
            float(r[g["smean"]]), float(r[g["dmean"]]),
            total_by / dur if dur > 0 else 0.0,
            total_pk / dur if dur > 0 else 0.0,
            flow_iat_mean,
            flow_iat_mean,
            flow_iat_mean,
        ])
        cats.append(r[g["attack_cat"]].strip())
        labels.append(int(r[g["label"]]))
    return np.asarray(out, dtype=np.float64), np.asarray(labels, dtype=np.int8), np.asarray(cats)


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "cicids2017" / "transfer-cic-to-unsw"
    parts = [cic_rows(n, 0.0, 1.0) for n in v2.FULL_TRAIN] + [cic_rows(v2.WED, 0.0, 0.5)]
    x_tr = np.concatenate([p[0] for p in parts]).astype(np.float32)
    y_tr = np.concatenate([p[1] for p in parts])
    x_u, y_u, cat_u = unsw_rows()
    x_u = x_u.astype(np.float32)
    normal = cat_u == "Normal"
    results = {}
    for name, fit in (("gradient_boosting", v1.fit_boosting), ("mlp_128_64", None)):
        if fit is None:
            nn2.set_seed()
            score = nn2.train_mlp(x_tr, y_tr)
        else:
            score = fit(x_tr, y_tr)
        threshold = float(np.quantile(score(x_tr[y_tr == 0]), Q))
        s = score(x_u)
        flagged = s >= threshold
        n_att = int((~normal).sum())
        tp = int((flagged & ~normal).sum())
        n_norm = int(normal.sum())
        fp = int((flagged & normal).sum())
        per_cat = {}
        for cat in sorted(set(cat_u) - {"Normal"}):
            m = cat_u == cat
            n = int(m.sum())
            hit = int((flagged & m).sum())
            per_cat[cat] = {"attack": n, "tp": hit, "recall": hit / n, "recall_ci95": list(v1.wilson(hit, n))}
        results[name] = {"threshold": threshold, "attack": n_att, "tp": tp, "recall": tp / n_att,
                         "recall_ci95": list(v1.wilson(tp, n_att)), "normal": n_norm, "fp": fp,
                         "fpr": fp / n_norm, "fpr_ci95": list(v1.wilson(fp, n_norm)), "per_category": per_cat}
        print(name, json.dumps({k: results[name][k] for k in ("threshold", "recall", "fpr")}), flush=True)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps({
        "stage": "transfer_cic_to_unsw", "features": CIC_FEATURES, "quantile": Q, "results": results,
        "test_loaded": False, "research_only": True, "promotion_eligible": False},
        ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
