"""udp53 size checks and feature-group ablation on the copy-free v2 shards (research-only).

Pre-registered: docs/nn-registrations/lab-udp53-v2-size-ablation-20261206.json.
Same checks as lab-udp53-size-20261206 (M1 AUC, M2 size-only) and lab-udp53-ablation-20261206 (groups), on
outputs/lab/shards_v2. Training lists are filtered to shards that exist in v2 (flood-02, scan-01/02/03, ssh-01 and
sess-benign-07 are excluded there by the v2 registration). Nothing is promoted; the v1 shards are not read.

Usage: python tools/lab/udp53_v2_size_ablation.py --registration docs/nn-registrations/lab-udp53-v2-size-ablation-20261206.json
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

V2 = ROOT / "outputs" / "lab" / "shards_v2"
OUT = ROOT / "outputs" / "lab" / "candidates" / "udp53-v2-size-ablation"
PORT53_RAW = 25
SIZE_RAW = [1, 2, 3, 8, 9, 12]
SIZE_NAMES = ["total_packets_log1p", "total_bytes_log1p", "max_direction_bytes_log1p",
              "bytes_per_pkt_log1p", "pkt_rate_log1p", "log_total_pkts_x_dur"]
GROUPS = {"none": [], "size": SIZE_RAW, "duration": [0], "direction": [10], "ports_other": list(range(20, 40))}


def exists(sid: str) -> bool:
    return (V2 / f"{sid}.npz").exists()


def raw(sid: str):
    with np.load(V2 / f"{sid}.npz") as d:
        return d["x"].astype(float), d["y"].astype(np.int64)


def keep_cols(sid: str):
    x, y = raw(sid)
    return x[:, loco.KEEP], y


def auc(pos, neg):
    both = np.concatenate([pos, neg])
    ranks = rankdata(both)
    n1, n0 = len(pos), len(neg)
    return float((ranks[:n1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def drop_positions(raw_cols):
    drop = set(raw_cols) | {PORT53_RAW}
    return [i for i, r in enumerate(loco.KEEP) if r not in drop]


def fold(families, background_train, positions):
    def load(sid):
        x, y = keep_cols(sid)
        return x[:, positions], y

    # Held-out family excluded from training (fixed after a bug that included it).
    parts = [load(s) for s in background_train] + [load(s) for name, v in families.items() if name != "udp53" for s in v]
    clf = fh.fit(np.concatenate([x for x, _ in parts]), np.concatenate([y for _, y in parts]))
    cal_x, _ = load(CALIBRATION)
    thr = float(np.quantile(clf.predict_proba(cal_x)[:, 1], 0.9975))
    held = [load(s) for s in families["udp53"]]
    held_x = np.concatenate([x for x, _ in held])
    held_y = np.concatenate([y for _, y in held])
    attacks = held_x[held_y == 1]
    flagged = int((clf.predict_proba(attacks)[:, 1] >= thr).sum())
    lo, _ = loco.wilson(flagged, len(attacks))
    test_x = np.concatenate([load(s)[0] for s in ["sess-benign-08", "real-benign-09-fix"]])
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

    families = {k: [s for s in v if exists(s)] for k, v in fh.FAMILIES.items()}
    background_train = [s for s in BACKGROUND_TRAIN if exists(s)]
    missing = sorted({s for v in fh.FAMILIES.values() for s in v if not exists(s)} |
                     {s for s in BACKGROUND_TRAIN if not exists(s)})

    attack_x = np.concatenate([raw(s)[0][raw(s)[1] == 1] for s in families["udp53"]])
    bg_test = np.concatenate([raw(s)[0][raw(s)[1] == 0] for s in ["sess-benign-08", "real-benign-09-fix"]])
    bg_train = np.concatenate([raw(s)[0][raw(s)[1] == 0] for s in background_train])
    m1 = {n: {"auc_vs_background_test": auc(attack_x[:, c], bg_test[:, c]),
              "auc_vs_background_train": auc(attack_x[:, c], bg_train[:, c])}
          for c, n in zip(SIZE_RAW, SIZE_NAMES)}
    for n, v in m1.items():
        print(f"M1 {n}: test {v['auc_vs_background_test']:.3f} train {v['auc_vs_background_train']:.3f}", flush=True)

    size_pos = [i for i, r in enumerate(loco.KEEP) if r in SIZE_RAW]
    m2 = fold(families, background_train, size_pos)
    print(f"M2 size-only: recall {m2['recall']:.3f} lower {m2['recall_wilson95_lower']:.3f} pass {m2['pass']}", flush=True)

    ablation = {}
    for name, cols in GROUPS.items():
        ablation[name] = fold(families, background_train, drop_positions(cols))
        print(f"ablation {name}: recall {ablation[name]['recall']:.3f} pass {ablation[name]['pass']}", flush=True)

    out = {"registration_sha256": fh.sha256_file(args.registration), "script_sha256": fh.sha256_file(Path(__file__)),
           "missing_in_v2_excluded": missing, "udp53_shards": families["udp53"],
           "M1_auc": m1, "M2_size_only": m2, "ablation": ablation}
    OUT.mkdir(parents=True)
    (OUT / "udp53-v2-size-ablation-result.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("done", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
