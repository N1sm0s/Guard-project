"""udp53 size-feature checks on existing shards (research-only).

Pre-registered: docs/nn-registrations/lab-udp53-size-20261206.json.
M1: ROC AUC of each size feature for udp53 attacks versus background test flows (and versus background training).
M2: leave-udp53-out model with only the six size features, same criteria as the family check.
No lab capture is run. Nothing is promoted; nothing is loaded by the application.

Usage: python tools/lab/udp53_size_score.py --registration docs/nn-registrations/lab-udp53-size-20261206.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
from scipy.stats import rankdata

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402
import family_holdout_score as fh  # noqa: E402
from train_lab_candidate_v4 import BACKGROUND_TRAIN, CALIBRATION  # noqa: E402

OUT = ROOT / "outputs" / "lab" / "candidates" / "udp53-size-v1"
SIZE_RAW = [1, 2, 3, 8, 9, 12]
SIZE_NAMES = ["total_packets_log1p", "total_bytes_log1p", "max_direction_bytes_log1p",
              "bytes_per_pkt_log1p", "pkt_rate_log1p", "log_total_pkts_x_dur"]


def raw(sid: str):
    with np.load(fh.SHARDS / f"{sid}.npz") as d:
        return d["x"].astype(float), d["y"].astype(np.int64)


def auc(pos: np.ndarray, neg: np.ndarray) -> float:
    """Mann-Whitney AUC: probability that a positive value is above a negative one (ties count half)."""
    both = np.concatenate([pos, neg])
    ranks = rankdata(both)
    n1, n0 = len(pos), len(neg)
    return float((ranks[:n1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def m1(attack_x, bg_test_x, bg_train_x):
    out = {}
    for col, name in zip(SIZE_RAW, SIZE_NAMES):
        out[name] = {"auc_vs_background_test": auc(attack_x[:, col], bg_test_x[:, col]),
                     "auc_vs_background_train": auc(attack_x[:, col], bg_train_x[:, col])}
    return out


def m2(size_cols_keep):
    def load(sid):
        x, y = fh.load(sid)
        return x[:, size_cols_keep], y

    bg = [load(s) for s in BACKGROUND_TRAIN]
    other = [load(s) for name, shards in fh.FAMILIES.items() if name != "udp53" for s in shards]
    clf = fh.fit(np.concatenate([x for x, _ in bg + other]), np.concatenate([y for _, y in bg + other]))
    cal_x, _ = load(CALIBRATION)
    thr = float(np.quantile(clf.predict_proba(cal_x)[:, 1], 0.9975))
    held = [load(s) for s in fh.FAMILIES["udp53"]]
    held_x = np.concatenate([x for x, _ in held])
    held_y = np.concatenate([y for _, y in held])
    attacks = held_x[held_y == 1]
    flagged = int((clf.predict_proba(attacks)[:, 1] >= thr).sum())
    lo, _ = loco.wilson(flagged, len(attacks))
    test_x = np.concatenate([load(s)[0] for s in fh.BACKGROUND_TEST])
    bg_flag = int((clf.predict_proba(test_x)[:, 1] >= thr).sum())
    _, bg_up = loco.wilson(bg_flag, len(test_x))
    c1, c2 = lo >= 0.50, bg_up <= 0.01
    return {"recall": flagged / max(len(attacks), 1), "recall_wilson95_lower": lo, "attack_flows": int(len(attacks)),
            "background_flagged": bg_flag, "background_flows": int(len(test_x)),
            "background_fpr_wilson95_upper": bg_up, "C1_pass": c1, "C2_pass": c2, "pass": c1 and c2}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registration", type=Path, required=True)
    args = parser.parse_args(argv)
    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("status") != "preregistered_design_not_run":
        raise SystemExit("registration status is not the registered pre-run state")
    if fh.sha256_file(Path(__file__)) != reg.get("script_sha256"):
        raise SystemExit("script differs from the registered version")
    if OUT.exists():
        raise SystemExit(f"{OUT} exists; refusing to overwrite evidence")

    attack_x = np.concatenate([raw(s)[0][raw(s)[1] == 1] for s in fh.FAMILIES["udp53"]])
    bg_test_x = np.concatenate([raw(s)[0][raw(s)[1] == 0] for s in fh.BACKGROUND_TEST])
    bg_train_x = np.concatenate([raw(s)[0][raw(s)[1] == 0] for s in BACKGROUND_TRAIN])
    m1_out = m1(attack_x, bg_test_x, bg_train_x)
    for name, v in m1_out.items():
        print(f"M1 {name}: AUC test {v['auc_vs_background_test']:.3f}, train {v['auc_vs_background_train']:.3f}",
              flush=True)

    size_keep = [i for i, raw_col in enumerate(loco.KEEP) if raw_col in SIZE_RAW]
    m2_out = m2(size_keep)
    print(f"M2 size-only: recall {m2_out['recall']:.3f} lower {m2_out['recall_wilson95_lower']:.3f} "
          f"background {m2_out['background_flagged']}/{m2_out['background_flows']} pass {m2_out['pass']}", flush=True)

    decision = "M2_pass" if m2_out["pass"] else "M2_fail"
    out = {"registration_sha256": fh.sha256_file(args.registration), "script_sha256": fh.sha256_file(Path(__file__)),
           "M1_auc": m1_out, "M2": m2_out, "decision": decision}
    OUT.mkdir(parents=True)
    (OUT / "udp53-size-v1-result.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"decision": decision}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
