"""Threshold grid for the gradient-boosting model (12 shared features), control and combined training.

Thresholds: 99.75th-or-lower percentiles of each model's TRAINING benign scores, q in GRID. Lower
thresholds than the registered 0.9975 are included this time, which the earlier CIC-only curve did not cover.
Selection (fixed in the registration): on CIC validation v2 only, largest recall among thresholds with FPR <= 0.5%.
UNSW evaluation half is reported at every threshold for information; it does not select anything.
Friday (test) and Thursday are not used.

Registration: docs/nn-registrations/threshold-grid-gb-20261206.json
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
import combined_cic_unsw as cu  # noqa: E402
import transfer_cic_to_unsw as t  # noqa: E402

GRID = [0.98, 0.99, 0.995, 0.9975, 0.999]


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "cicids2017" / "threshold-grid-gb"
    parts = [t.cic_rows(n, 0.0, 1.0) for n in v2.FULL_TRAIN] + [t.cic_rows(v2.WED, 0.0, 0.5)]
    x_cic = np.concatenate([p[0] for p in parts]).astype(np.float32)
    y_cic = np.concatenate([p[1] for p in parts])
    cv_x, cv_y = t.cic_rows(v2.WED, 0.5, 1.0)
    cv_x = cv_x.astype(np.float32)
    x_u, y_u, cat_u = t.unsw_rows()
    x_u = x_u.astype(np.float32)
    (u_tr_x, u_tr_y, _), (u_ev_x, u_ev_y, u_ev_c) = cu.unsw_stratified_split(x_u, y_u, cat_u)

    results = {}
    for setting in ("control_cic_only", "combined_cic_plus_unsw"):
        if setting == "control_cic_only":
            x_tr, y_tr = x_cic, y_cic
        else:
            x_tr = np.concatenate([x_cic, u_tr_x])
            y_tr = np.concatenate([y_cic, u_tr_y])
        score = v1.fit_boosting(x_tr, y_tr)
        benign_scores = score(x_tr[y_tr == 0])
        s_cv, s_u = score(cv_x), score(u_ev_x)
        rows = []
        for q in GRID:
            thr = float(np.quantile(benign_scores, q))
            cv = cu.summarise(s_cv >= thr, cv_y, None)
            un = cu.summarise(s_u >= thr, u_ev_y, u_ev_c)
            rows.append({"q": q, "threshold": thr,
                         "cic_validation": {k: cv[k] for k in ("recall", "fpr", "tp", "fp", "attack", "normal")},
                         "unsw_eval": {k: un[k] for k in ("recall", "fpr", "tp", "fp", "attack", "normal")}})
            print(setting, q, round(cv["recall"] * 100, 2), round(cv["fpr"] * 100, 3),
                  "| unsw", round(un["recall"] * 100, 2), round(un["fpr"] * 100, 3), flush=True)
        eligible = [r for r in rows if r["cic_validation"]["fpr"] <= 0.005]
        chosen = max(eligible, key=lambda r: r["cic_validation"]["recall"]) if eligible else None
        results[setting] = {"grid": rows, "chosen_by_cic_validation_rule": chosen["q"] if chosen else None}
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps({
        "stage": "threshold_grid_gb", "grid": GRID, "results": results, "test_loaded": False,
        "research_only": True, "promotion_eligible": False}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
