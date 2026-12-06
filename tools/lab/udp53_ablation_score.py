"""udp53 held-out check with one feature group removed at a time (research-only).

Pre-registered: docs/nn-registrations/lab-udp53-ablation-20261206.json.
Base: udp53 held out, destination_port_53 removed (as lab-udp53-no-port-20261206). For each group in GROUPS the
same check is run with that group also removed from every shard. Nothing is promoted; nothing is loaded by the app.

Usage: python tools/lab/udp53_ablation_score.py --registration docs/nn-registrations/lab-udp53-ablation-20261206.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402
import family_holdout_score as fh  # noqa: E402
from train_lab_candidate_v4 import BACKGROUND_TRAIN, CALIBRATION  # noqa: E402

OUT = ROOT / "outputs" / "lab" / "candidates" / "udp53-ablation-v1"
PORT53_RAW = 25
GROUPS = {
    "none": [],
    "size": [1, 2, 3, 8, 9, 12],
    "duration": [0],
    "direction": [10],
    "ports_other": list(range(20, 40)),
}


def drop_raw_columns(raw_cols):
    drop = set(raw_cols) | {PORT53_RAW}
    return [i for i, raw in enumerate(loco.KEEP) if raw not in drop]


def run_fold(keep_positions):
    def load(sid):
        x, y = fh.load(sid)
        return x[:, keep_positions], y

    bg = [load(s) for s in BACKGROUND_TRAIN]
    other = [load(s) for name, shards in fh.FAMILIES.items() if name != "udp53" for s in shards]
    train_x = np.concatenate([x for x, _ in bg + other])
    train_y = np.concatenate([y for _, y in bg + other])
    clf = fh.fit(train_x, train_y)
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

    results = {}
    for name, cols in GROUPS.items():
        print(f"run {name}", flush=True)
        results[name] = run_fold(drop_raw_columns(cols))
        print(f"  {name}: recall {results[name]['recall']:.3f} lower {results[name]['recall_wilson95_lower']:.3f} "
              f"pass {results[name]['pass']}", flush=True)
    all_pass = all(results[g]["pass"] for g in GROUPS if g != "none")
    decision = ("all_groups_pass" if all_pass else
                "any_group_fails: " + ", ".join(g for g in GROUPS if g != "none" and not results[g]["pass"]))
    out = {"registration_sha256": fh.sha256_file(args.registration), "script_sha256": fh.sha256_file(Path(__file__)),
           "runs": results, "decision": decision}
    OUT.mkdir(parents=True)
    (OUT / "udp53-ablation-v1-result.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"decision": decision}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
