"""Does adding UNSW-NB15 to training help? Combined training vs CIC-only control, same 12 shared features.

Training sets:
  control:  CIC training rows (split v2 training rows) only
  combined: the same CIC rows + UNSW first half (rows 0-50%)
Evaluation (never trained on):
  CIC validation v2 (Wednesday rows 50-100%)
  UNSW second half (rows 50-100%), attack = label 1, FPR on attack_cat Normal rows
Threshold: 99.75th percentile of each model's TRAINING benign scores (benign = CIC BENIGN + UNSW Normal in training).
Models: gradient boosting (v1 settings) and MLP (v2 settings, 8 epochs), seed 1907.
Friday (test) and Thursday are not used.

Registration: docs/nn-registrations/combined-cic-unsw-20261206.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicids2017_baselines as v1  # noqa: E402
import cicids2017_baselines_v2 as v2  # noqa: E402
import cicids2017_nn_v2 as nn2  # noqa: E402
import transfer_cic_to_unsw as t  # noqa: E402

Q = 0.9975


def unsw_stratified_split(x, y, cats, seed=1907):
    """Random 50/50 split inside each attack category. The UNSW file is not shuffled (its first half is
    mostly Normal, all Generic rows are in the second half), so a row-order split would confound
    category and position. Every category appears in both halves."""
    rng = np.random.default_rng(seed)
    train_idx, eval_idx = [], []
    for cat in sorted(set(cats)):
        idx = np.flatnonzero(cats == cat)
        rng.shuffle(idx)
        half = len(idx) // 2
        train_idx.append(idx[:half])
        eval_idx.append(idx[half:])
    tr = np.sort(np.concatenate(train_idx))
    ev = np.sort(np.concatenate(eval_idx))
    return (x[tr], y[tr], cats[tr]), (x[ev], y[ev], cats[ev])


def fit_and_score(name, x_tr, y_tr, x_evals):
    if name == "gradient_boosting":
        score = v1.fit_boosting(x_tr, y_tr)
    else:
        nn2.set_seed()
        score = nn2.train_mlp(x_tr, y_tr)
    threshold = float(np.quantile(score(x_tr[y_tr == 0]), Q))
    return threshold, {k: score(x) for k, (x, _y, _c) in x_evals.items()}


def summarise(flagged, y, cats):
    attack = y == 1 if cats is None else cats != "Normal"
    normal = ~attack
    n_att, n_norm = int(attack.sum()), int(normal.sum())
    tp, fp = int((flagged & attack).sum()), int((flagged & normal).sum())
    out = {"attack": n_att, "tp": tp, "recall": tp / max(n_att, 1), "recall_ci95": list(v1.wilson(tp, n_att)),
           "normal": n_norm, "fp": fp, "fpr": fp / max(n_norm, 1), "fpr_ci95": list(v1.wilson(fp, n_norm))}
    if cats is not None:
        out["per_category"] = {}
        for cat in sorted(set(cats) - {"Normal"}):
            m = cats == cat
            n = int(m.sum())
            hit = int((flagged & m).sum())
            out["per_category"][cat] = {"attack": n, "recall": hit / n, "recall_ci95": list(v1.wilson(hit, n))}
    return out


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "cicids2017" / "combined-cic-unsw"
    parts = [t.cic_rows(n, 0.0, 1.0) for n in v2.FULL_TRAIN] + [t.cic_rows(v2.WED, 0.0, 0.5)]
    x_cic = np.concatenate([p[0] for p in parts]).astype(np.float32)
    y_cic = np.concatenate([p[1] for p in parts])
    cic_val_x, cic_val_y = t.cic_rows(v2.WED, 0.5, 1.0)
    cic_val_x = cic_val_x.astype(np.float32)

    x_u, y_u, cat_u = t.unsw_rows()
    x_u = x_u.astype(np.float32)
    (u_tr_x, u_tr_y, _), (u_ev_x, u_ev_y, u_ev_c) = unsw_stratified_split(x_u, y_u, cat_u)

    results = {}
    for model in ("gradient_boosting", "mlp_128_64"):
        for setting in ("control_cic_only", "combined_cic_plus_unsw"):
            if setting == "control_cic_only":
                x_tr, y_tr = x_cic, y_cic
            else:
                x_tr = np.concatenate([x_cic, u_tr_x])
                y_tr = np.concatenate([y_cic, u_tr_y])
            evals = {"cic_validation_v2": (cic_val_x, cic_val_y, None),
                     "unsw_second_half": (u_ev_x, u_ev_y, u_ev_c)}
            threshold, scores = fit_and_score(model, x_tr, y_tr, evals)
            per_eval = {}
            for key, (_x, y, c) in evals.items():
                flagged = scores[key] >= threshold
                per_eval[key] = summarise(flagged, y, c)
            results[f"{model}/{setting}"] = {"threshold": threshold, "evals": per_eval}
            print(model, setting, {k: round(v["recall"] * 100, 2) for k, v in per_eval.items()}, flush=True)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps({
        "stage": "combined_cic_unsw", "features": t.CIC_FEATURES, "quantile": Q, "results": results,
        "test_loaded": False, "research_only": True, "promotion_eligible": False},
        ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
