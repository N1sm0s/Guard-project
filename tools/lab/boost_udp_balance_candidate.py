"""Gradient boosting with a capped UDP attack share (research only, not loaded by the application).

Variant of tools/lab/boost_lab_candidate.py. Only change: UDP rows of the training attack shards are
subsampled to UDP_CAP rows in total (equal to the UDP rows in the training background), seed loco.SEED.
Everything else (learner, split, calibration, threshold rule, test and held-out sets) is identical.
Output: outputs/lab/candidates/boost-udp-balance-v1/.
Registration: docs/nn-registrations/lab-boost-udp-balance-20261206.json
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
OUT = ROOT / "outputs" / "lab" / "candidates" / "boost-udp-balance-v1"
REG = ROOT / "docs/nn-registrations/lab-boost-udp-balance-20261206.json"
UDP_COL = 5  # same column the boosting script uses for UDP
UDP_CAP = 3248  # = UDP rows in the training background (pre-registered constant)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def capped_attacks(rng: np.random.Generator):
    """Return (x, y) of all training attack shards with the UDP rows capped to UDP_CAP in total."""
    parts = []
    udp_pool = []  # (part index, row index) for every UDP attack row
    for sid in v4.ATTACK_SHARDS:
        raw = np.load(v4.SHARDS / f"{sid}.npz")["x"]
        x, y = v4.load(sid)
        parts.append([sid, x, y, raw[:, UDP_COL] > 0.5])
        for r in np.where(parts[-1][3])[0]:
            udp_pool.append((len(parts) - 1, int(r)))
    keep_udp = set()
    if len(udp_pool) > UDP_CAP:
        pick = rng.choice(len(udp_pool), size=UDP_CAP, replace=False)
        keep_udp = {udp_pool[i] for i in pick}
    else:
        keep_udp = set(udp_pool)
    xs, ys = [], []
    for i, (sid, x, y, is_udp) in enumerate(parts):
        keep = ~is_udp  # non-UDP attack rows always kept
        for r in np.where(is_udp)[0]:
            keep[r] = (i, int(r)) in keep_udp
        xs.append(x[keep]); ys.append(y[keep])
    return np.concatenate(xs), np.concatenate(ys), len(udp_pool), len(keep_udp)


def main() -> int:
    reg = json.loads(REG.read_text(encoding="utf-8"))
    if sha(Path(__file__)) != reg["script"]["sha256"]:
        raise SystemExit("script differs from the registered version")

    rng = np.random.default_rng(loco.SEED)
    x_att, y_att, udp_before, udp_kept = capped_attacks(rng)
    xs, ys = [x_att], [y_att]
    for sid in v4.BACKGROUND_TRAIN:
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
        s = np.concatenate([clf.predict_proba(v4.load(sid)[0])[:, 1] for sid in sids])
        return int((s >= threshold).sum()), len(s)

    fp_test, n_test = fp_on(v4.TEST_BENIGN_SET)
    out = {"kind": "boost_udp_balance_manifest", "research_only": True, "promotion_eligible": False,
           "registration_sha256": sha(REG), "script_sha256": sha(Path(__file__)), "threshold": threshold,
           "udp_attack_rows_before_cap": udp_before, "udp_attack_rows_kept": udp_kept,
           "training_rows": int(len(y_tr)), "training_attack_rows": int(y_tr.sum()),
           "test_background": {"sets": v4.TEST_BENIGN_SET, "flows": n_test, "flagged": fp_test,
                               "fpr": fp_test / n_test, "wilson95_upper": loco.wilson(fp_test, n_test)[1]},
           "held_out_lab": {}}
    raw16 = np.load(v4.SHARDS / f"{CLEAN16}.npz")["x"]
    flag = clf.predict_proba(raw16[:, loco.KEEP])[:, 1] >= threshold
    tcp = raw16[:, 4] > 0.5; udp = raw16[:, UDP_COL] > 0.5
    out["held_out_lab"][CLEAN16] = {"tcp_flagged": int(flag[tcp].sum()), "tcp_n": int(tcp.sum()),
                                    "udp_flagged": int(flag[udp].sum()), "udp_n": int(udp.sum())}
    for sid in v4.HELD_OUT_LAB:
        s = clf.predict_proba(v4.load(sid)[0])[:, 1]
        out["held_out_lab"][sid] = {"flows": len(s), "flagged": int((s >= threshold).sum())}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "boost-udp-balance-v1-manifest.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
