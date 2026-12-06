"""Gradient boosting ablation: bytes_per_pkt_log1p removed (research only, not loaded by the application).

Same as tools/lab/boost_lab_candidate.py (full training attacks, same background, calibration, threshold rule,
test and held-out sets), except that one feature is dropped: bytes_per_pkt_log1p, which is raw column 8 of the
46-column shard matrix and column 8 of the 33-column kept matrix (train_lab_candidate_v4 / loco.KEEP).
Output: outputs/lab/candidates/boost-no-bytes-per-pkt-v1/.
Registration: docs/nn-registrations/lab-boost-no-bytes-per-pkt-20261206.json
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
OUT = ROOT / "outputs" / "lab" / "candidates" / "boost-no-bytes-per-pkt-v1"
REG = ROOT / "docs/nn-registrations/lab-boost-no-bytes-per-pkt-20261206.json"
RAW_BPP = 8  # bytes_per_pkt_log1p in the 46-column shard matrix
KEPT_BPP = loco.KEEP.index(RAW_BPP)  # its column in the 33-column kept matrix (8)
UDP_COL = 5


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def drop(x: np.ndarray) -> np.ndarray:
    return np.delete(x, KEPT_BPP, axis=1)


def main() -> int:
    reg = json.loads(REG.read_text(encoding="utf-8"))
    if sha(Path(__file__)) != reg["script"]["sha256"]:
        raise SystemExit("script differs from the registered version")
    assert KEPT_BPP == 8, "column mapping changed"

    xs, ys = [], []
    for sid in v4.ATTACK_SHARDS + v4.BACKGROUND_TRAIN:
        x, y = v4.load(sid)
        xs.append(drop(x)); ys.append(y)
    x_tr = np.concatenate(xs); y_tr = np.concatenate(ys)

    clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31,
                                         class_weight="balanced", random_state=loco.SEED)
    clf.fit(x_tr, y_tr)
    x_cal, _ = v4.load(v4.CALIBRATION)
    threshold = float(np.quantile(clf.predict_proba(drop(x_cal))[:, 1], 1 - 0.0025))

    def fp_on(sids):
        s = np.concatenate([clf.predict_proba(drop(v4.load(sid)[0]))[:, 1] for sid in sids])
        return int((s >= threshold).sum()), len(s)

    fp_test, n_test = fp_on(v4.TEST_BENIGN_SET)
    out = {"kind": "boost_no_port53_manifest", "research_only": True, "promotion_eligible": False,
           "registration_sha256": sha(REG), "script_sha256": sha(Path(__file__)), "threshold": threshold,
           "training_rows": int(len(y_tr)), "training_attack_rows": int(y_tr.sum()),
           "test_background": {"sets": v4.TEST_BENIGN_SET, "flows": n_test, "flagged": fp_test,
                               "fpr": fp_test / n_test, "wilson95_upper": loco.wilson(fp_test, n_test)[1]},
           "held_out_lab": {}}
    raw16 = np.load(v4.SHARDS / f"{CLEAN16}.npz")["x"]
    flag = clf.predict_proba(drop(raw16[:, loco.KEEP]))[:, 1] >= threshold
    tcp = raw16[:, 4] > 0.5; udp = raw16[:, UDP_COL] > 0.5
    out["held_out_lab"][CLEAN16] = {"tcp_flagged": int(flag[tcp].sum()), "tcp_n": int(tcp.sum()),
                                    "udp_flagged": int(flag[udp].sum()), "udp_n": int(udp.sum())}
    for sid in v4.HELD_OUT_LAB:
        s = clf.predict_proba(drop(v4.load(sid)[0]))[:, 1]
        out["held_out_lab"][sid] = {"flows": len(s), "flagged": int((s >= threshold).sum())}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "boost-no-bytes-per-pkt-v1-manifest.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
