"""Leave-one-family-out check on DEVELOPMENT data of CIC-IDS2017 (no Friday, no Thursday).

For each attack family F present in development data (Tuesday, Wednesday):
  train: Monday + Tuesday + first half of Wednesday, benign and attacks, EXCEPT rows labelled F
  threshold: 99.75th percentile of TRAINING benign scores (the registered operating point, not re-tuned)
  eval:  all rows labelled F (from any development part) and the benign rows of the second half of Wednesday
Reported: recall of F with Wilson 95% interval, FPR on the held-out benign rows.
This is a generalisation check for development only: no pass/fail decision, no threshold selection here.

Registration: docs/nn-registrations/cicids2017-family-holdout-dev-20261206.json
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

Q = 0.9975
MON = "Monday-WorkingHours.pcap_ISCX.csv"
TUE = "Tuesday-WorkingHours.pcap_ISCX.csv"
PARTS = ("train_part", "eval_part")  # 'eval_part' = second half of Wednesday, never trained on


def load_all():
    csv.field_size_limit(10**8)
    xs, labels, parts = [], [], []

    def add(name, start, end, tag):
        with (v1.CLEAN / name).open(newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            header = [h.strip() for h in next(reader)]
            keep = [i for i, h in enumerate(header) if h not in v2.EXCLUDE]
            label_i = header.index("Label")
            rows = list(reader)
        lo, hi = int(len(rows) * start), int(len(rows) * end)
        part = rows[lo:hi]
        xs.append(np.asarray([[float(r[i]) for i in keep] for r in part], dtype=np.float32))
        labels.extend(r[label_i].strip() for r in part)
        parts.extend([tag] * len(part))
        print(f"loaded {name} [{start:.2f}:{end:.2f}] {tag} rows={len(part)}", flush=True)

    add(MON, 0.0, 1.0, "train_part")
    add(TUE, 0.0, 1.0, "train_part")
    add(v2.WED, 0.0, 0.5, "train_part")
    add(v2.WED, 0.5, 1.0, "eval_part")
    return np.concatenate(xs), np.asarray(labels), np.asarray(parts)


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "cicids2017" / "family-holdout-dev"
    x, labels, parts = load_all()
    attack_families = sorted(set(labels) - {"BENIGN"})
    print("families:", attack_families, flush=True)
    results = []
    for family in attack_families:
        train = (parts == "train_part") & (labels != family)
        x_tr, y_tr = x[train], (labels[train] != "BENIGN").astype(np.int8)
        score = v1.fit_boosting(x_tr, y_tr)
        threshold = float(np.quantile(score(x_tr[y_tr == 0]), Q))
        fam_mask = labels == family
        benign_eval = (parts == "eval_part") & (labels == "BENIGN")
        s_fam = score(x[fam_mask])
        s_ben = score(x[benign_eval])
        n_att, n_ben = int(fam_mask.sum()), int(benign_eval.sum())
        tp = int((s_fam >= threshold).sum())
        fp = int((s_ben >= threshold).sum())
        row = {"held_out_family": family, "train_rows": int(train.sum()), "threshold": threshold,
               "attack": n_att, "tp": tp, "recall": tp / max(n_att, 1),
               "recall_ci95": list(v1.wilson(tp, n_att)),
               "benign_eval": n_ben, "fp": fp, "fpr": fp / max(n_ben, 1),
               "fpr_ci95": list(v1.wilson(fp, n_ben))}
        results.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps({
        "stage": "family_holdout_dev", "quantile": Q, "folds": results, "test_loaded": False,
        "research_only": True, "promotion_eligible": False}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
