"""Score the held-out UDP v2 shard with the registered boosting candidate (research only).

Retrains exactly as tools/lab/boost_lab_candidate.py (same lists, seed and settings) and checks that the threshold
equals the registered value; no threshold, split or criteria change. Pre-registered: lab-udp-heldout-scoring-20261206.
"""
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402
import train_lab_candidate_v4 as v4  # noqa: E402

REGISTERED_THRESHOLD = 0.04260282784952268
SHARD = ROOT / "outputs/lab/shards/real-udp-heldout-v2-w3600.npz"
OUT = ROOT / "outputs/lab/candidates/boost-udp-heldout-v2"
UDP_COL = 5
TCP_COL = 4


def main() -> int:
    xs, ys = [], []
    for sid in v4.ATTACK_SHARDS + v4.BACKGROUND_TRAIN:
        x, y = v4.load(sid)
        xs.append(x); ys.append(y)
    clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31,
                                         class_weight="balanced", random_state=loco.SEED)
    clf.fit(np.concatenate(xs), np.concatenate(ys))
    x_cal, _ = v4.load(v4.CALIBRATION)
    threshold = float(np.quantile(clf.predict_proba(x_cal)[:, 1], 1 - 0.0025))
    if abs(threshold - REGISTERED_THRESHOLD) > 1e-12:
        raise SystemExit(f"threshold {threshold!r} differs from the registered {REGISTERED_THRESHOLD!r}; stop")

    data = np.load(SHARD)
    raw, y = data["x"], data["y"]
    if y.sum() != 0:
        raise SystemExit("shard has attack-labelled flows; the rule must give benign only")
    s = clf.predict_proba(raw[:, loco.KEEP])[:, 1]
    flag = s >= threshold
    udp = raw[:, UDP_COL] > 0.5
    tcp = raw[:, TCP_COL] > 0.5
    n_udp, n_tcp = int(udp.sum()), int(tcp.sum())
    out = {"kind": "boost_udp_heldout_v2_result", "research_only": True, "promotion_eligible": False,
           "threshold": threshold, "shard": SHARD.name, "flows": int(len(y)),
           "udp_flows": n_udp, "udp_flagged": int(flag[udp].sum()),
           "udp_wilson95_upper": loco.wilson(int(flag[udp].sum()), n_udp)[1] if n_udp else None,
           "tcp_flows": n_tcp, "tcp_flagged": int(flag[tcp].sum()),
           "reference": {"benign16_udp_flagged": "899 of 914", "benign13b_udp_flagged": "120 of 480"}}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "boost-udp-heldout-v2-result.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
