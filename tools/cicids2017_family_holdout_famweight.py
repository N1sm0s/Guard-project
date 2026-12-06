"""Leave-one-family-out on DEVELOPMENT data for the family-weighted MLP.

Same folds, data rules and threshold rule as tools/cicids2017_family_holdout_dev.py and
tools/cicids2017_family_holdout_nn.py (imported). Loss weights are recomputed inside each fold
from that fold's training families (tools/cicids2017_nn_v2_famweight.py). Friday and Thursday are not loaded.

Registration: docs/nn-registrations/cicids2017-family-holdout-famweight-dev-20261206.json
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
import cicids2017_nn_v2_famweight as fw  # noqa: E402


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "cicids2017" / "family-holdout-famweight-dev"
    x, labels, parts = fh.load_all()
    attack_families = sorted(str(f) for f in set(labels) - {"BENIGN"})
    print("families:", attack_families, flush=True)
    results = []
    for family in attack_families:
        nn2.set_seed()
        train = (parts == "train_part") & (labels != family)
        x_tr, lab_tr = x[train], labels[train]
        y_tr = (lab_tr != "BENIGN").astype(np.int8)
        score = fw.train_family_weighted(x_tr, y_tr, lab_tr)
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
        "stage": "family_holdout_famweight_dev", "quantile": fh.Q, "folds": results,
        "test_loaded": False, "research_only": True, "promotion_eligible": False},
        ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
