"""Gradient boosting comparison on the v4 data split (research only, not loaded by the application).

Same training attacks, same background training list, calibration, and test sets as lab candidate v4
(imported from train_lab_candidate_v4.py). Learner: sklearn HistGradientBoostingClassifier.
Threshold: 99.75th percentile of calibration-background scores. Output: outputs/lab/candidates/boost-v1/.
Registration: docs/nn-registrations/lab-boost-candidate-20261206.json
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402
import train_lab_candidate_v4 as v4  # noqa: E402

CLEAN16 = "real-benign-16-mixed-clean-w3600"
OUT = ROOT / "outputs" / "lab" / "candidates" / "boost-v1"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    reg = json.loads((ROOT / "docs/nn-registrations/lab-boost-candidate-20261206.json").read_text(encoding="utf-8"))
    if sha(Path(__file__)) != reg["script"]["sha256"]:
        raise SystemExit("script differs from the registered version")
    xs, ys = [], []
    for sid in v4.ATTACK_SHARDS + v4.BACKGROUND_TRAIN:
        x, y = v4.load(sid)
        xs.append(x); ys.append(y)
    x_tr = np.concatenate(xs); y_tr = np.concatenate(ys)
    clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31,
                                         class_weight="balanced", random_state=loco.SEED)
    clf.fit(x_tr, y_tr)
    x_cal, _ = v4.load(v4.CALIBRATION)
    s_cal = clf.predict_proba(x_cal)[:, 1]
    threshold = float(np.quantile(s_cal, 1 - 0.0025))

    def fp_on(sids):
        scores = [clf.predict_proba(v4.load(s)[0])[:, 1] for s in sids]
        s = np.concatenate(scores)
        return int((s >= threshold).sum()), len(s)

    fp_test, n_test = fp_on(v4.TEST_BENIGN_SET)
    out = {"kind": "boost_candidate_manifest", "research_only": True, "promotion_eligible": False,
           "registration_sha256": sha(ROOT / "docs/nn-registrations/lab-boost-candidate-20261206.json"),
           "script_sha256": sha(Path(__file__)), "threshold": threshold,
           "training_rows": int(len(y_tr)), "training_attack_rows": int(y_tr.sum()),
           "test_background": {"sets": v4.TEST_BENIGN_SET, "flows": n_test, "flagged": fp_test,
                               "fpr": fp_test / n_test, "wilson95_upper": loco.wilson(fp_test, n_test)[1]},
           "held_out_lab": {}}
    x16 = np.load(ROOT / "outputs/lab/shards" / f"{CLEAN16}.npz")["x"][:, loco.KEEP]
    raw16 = np.load(ROOT / "outputs/lab/shards" / f"{CLEAN16}.npz")["x"]
    s16 = clf.predict_proba(x16)[:, 1]
    flag = s16 >= threshold
    tcp = raw16[:, 4] > 0.5; udp = raw16[:, 5] > 0.5
    out["held_out_lab"][CLEAN16] = {"tcp_flagged": int(flag[tcp].sum()), "tcp_n": int(tcp.sum()),
                                    "udp_flagged": int(flag[udp].sum()), "udp_n": int(udp.sum())}
    for sid in v4.HELD_OUT_LAB:
        s = clf.predict_proba(v4.load(sid)[0])[:, 1]
        out["held_out_lab"][sid] = {"flows": len(s), "flagged": int((s >= threshold).sum())}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "boost-v1-manifest.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
