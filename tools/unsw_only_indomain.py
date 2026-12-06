"""Per-source model, in-domain check: gradient boosting trained on UNSW-NB15 training half only, evaluated on
the UNSW evaluation half (stratified split, seed 1907). Same 12 shared features as the CIC work.

Threshold: the adopted development operating point q = 0.995 applied to this model's own TRAINING benign
scores (the same quantile as the CIC-only model; not re-tuned on the evaluation half).
Purpose: how well a model separates attacks from normal traffic when it is trained on the same traffic
source it is tested on. This is the reference for what is achievable per source, not a cross-source result.
Friday (test) and Thursday are not used. CIC is not loaded.

Registration: docs/nn-registrations/unsw-only-indomain-20261206.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicids2017_baselines as v1  # noqa: E402
import combined_cic_unsw as cu  # noqa: E402
import transfer_cic_to_unsw as t  # noqa: E402

Q = 0.995


def main(argv=None) -> int:
    out = Path(argv[0]) if argv else ROOT / "outputs" / "unsw-only" / "indomain"
    x_u, y_u, cat_u = t.unsw_rows()
    x_u = x_u.astype(np.float32)
    (tr_x, tr_y, _), (ev_x, ev_y, ev_c) = cu.unsw_stratified_split(x_u, y_u, cat_u)
    score = v1.fit_boosting(tr_x, tr_y)
    thr = float(np.quantile(score(tr_x[tr_y == 0]), Q))
    res = cu.summarise(score(ev_x) >= thr, ev_y, ev_c)
    print(json.dumps({k: res[k] for k in ("recall", "fpr", "attack", "normal")}), flush=True)
    for cat, v in res["per_category"].items():
        print(f"  {cat:<15} n={v['attack']:>6} recall={v['recall'] * 100:6.2f}%", flush=True)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps({
        "stage": "unsw_only_indomain", "quantile": Q, "threshold": thr, "result": res,
        "test_loaded": False, "research_only": True, "promotion_eligible": False},
        ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
