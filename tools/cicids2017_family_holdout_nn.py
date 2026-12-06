"""Leave-one-family-out check on DEVELOPMENT data, neural network (MLP) variant.

Same folds, same data rules and same threshold rule as tools/cicids2017_family_holdout_dev.py
(imported, not copied): train without the held-out family, threshold = 99.75th percentile of training
benign scores, eval = held-out family rows plus Wednesday second-half benign rows.
Friday (test) and Thursday (used holdouts) are not loaded.

Registration: docs/nn-registrations/cicids2017-family-holdout-nn-dev-20261206.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicids2017_baselines as v1  # noqa: E402
import cicids2017_family_holdout_dev as fh  # noqa: E402
import cicids2017_nn_v2 as nn2  # noqa: E402


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "cicids2017" / "family-holdout-nn-dev"
    x, labels, parts = fh.load_all()
    attack_families = sorted(str(f) for f in set(labels) - {"BENIGN"})
    print("families:", attack_families, flush=True)
    results = []
    for family in attack_families:
        nn2.set_seed()
        train = (parts == "train_part") & (labels != family)
        x_tr, y_tr = x[train], (labels[train] != "BENIGN").astype(np.int8)
        score = nn2.train_mlp(x_tr, y_tr)
        threshold = float(np.quantile(score(x_tr[y_tr == 0]), fh.Q))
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
        "stage": "family_holdout_nn_dev", "quantile": fh.Q, "model": "mlp_128_64 (cicids2017_nn_v2 settings)",
        "folds": results, "test_loaded": False, "research_only": True, "promotion_eligible": False},
        ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
