"""Leave-one-family-out check on existing lab shards (research-only).

Pre-registered: docs/nn-registrations/lab-family-holdout-20261206.json.
For each attack family: train on the other families plus the background training shards (boost-v1 settings,
33 kept base features), set the threshold on calibration background, then measure detection on the held-out family
and false positives on held-out background. Nothing is promoted and nothing is loaded by the application.

Usage: python tools/lab/family_holdout_score.py --registration docs/nn-registrations/lab-family-holdout-20261206.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402  (KEEP, SEED, wilson)
from train_lab_candidate_v4 import BACKGROUND_TRAIN, CALIBRATION  # noqa: E402

SHARDS = ROOT / "outputs" / "lab" / "shards"
OUT = ROOT / "outputs" / "lab" / "candidates" / "family-holdout-v1"
FAMILIES = {
    "udp53": ["sess-udp-03", "seg-68b743878383", "seg-96dc621453ef"],
    "flood": ["real-flood-02", "real-flood-03"],
    "scan": ["real-scan-01", "real-scan-02", "real-scan-03", "real-scan-04",
             "real-scan-01-r2", "real-scan-02-r2", "real-scan-03-r2"],
    "ssh": ["real-ssh-01", "real-ssh-02"],
}
BACKGROUND_TEST = ["sess-benign-08", "real-benign-09-fix"]
MIN_FLOWS_FOR_C1 = 1000
C1_LOWER = 0.50
C2_UPPER = 0.01


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(sid: str):
    with np.load(SHARDS / f"{sid}.npz") as data:
        return data["x"][:, loco.KEEP].astype(float), data["y"].astype(np.int64)


def fit(x: np.ndarray, y: np.ndarray) -> HistGradientBoostingClassifier:
    clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31,
                                         class_weight="balanced", random_state=loco.SEED)
    clf.fit(x, y)
    return clf


def criteria_ok(folds: dict) -> tuple[bool, list[str]]:
    """C1 and C2 for every fold; returns (all passed, list of failure descriptions)."""
    failures = []
    for name, r in folds.items():
        if r["attack_flows"] >= MIN_FLOWS_FOR_C1 and r["recall_wilson95_lower"] < C1_LOWER:
            failures.append(f"C1 {name}: recall lower bound {r['recall_wilson95_lower']:.3f} < {C1_LOWER}")
        if r["background_fpr_wilson95_upper"] > C2_UPPER:
            failures.append(f"C2 {name}: background FPR upper bound {r['background_fpr_wilson95_upper']:.4f} > {C2_UPPER}")
    return (not failures), failures


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registration", type=Path, required=True)
    args = parser.parse_args(argv)
    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("status") != "preregistered_design_not_run":
        raise SystemExit("registration status is not the registered pre-run state")
    if sha256_file(Path(__file__)) != reg.get("script_sha256"):
        raise SystemExit("script differs from the registered version")
    if OUT.exists():
        raise SystemExit(f"{OUT} exists; refusing to overwrite evidence")

    bg_x, bg_y = zip(*[load(s) for s in BACKGROUND_TRAIN])
    bg_x, bg_y = np.concatenate(bg_x), np.concatenate(bg_y)
    cal_x, _ = load(CALIBRATION)
    test = [load(s) for s in BACKGROUND_TEST]
    test_x = np.concatenate([t[0] for t in test])
    fam = {name: [load(s) for s in shards] for name, shards in FAMILIES.items()}

    folds = {}
    for held in FAMILIES:
        train_x = [bg_x] + [x for name, parts in fam.items() if name != held for x, _ in parts]
        train_y = [bg_y] + [y for name, parts in fam.items() if name != held for _, y in parts]
        clf = fit(np.concatenate(train_x), np.concatenate(train_y))
        thr = float(np.quantile(clf.predict_proba(cal_x)[:, 1], 0.9975))
        held_x = np.concatenate([x for x, _ in fam[held]])
        held_y = np.concatenate([y for _, y in fam[held]])
        attacks = held_x[held_y == 1]
        flagged = int((clf.predict_proba(attacks)[:, 1] >= thr).sum())
        lo, _ = loco.wilson(flagged, len(attacks))
        bg_flag = int((clf.predict_proba(test_x)[:, 1] >= thr).sum())
        _, bg_up = loco.wilson(bg_flag, len(test_x))
        folds[held] = {"threshold": thr, "attack_flows": int(len(attacks)), "flagged": flagged,
                       "recall": flagged / max(len(attacks), 1), "recall_wilson95_lower": lo,
                       "background_flows": int(len(test_x)), "background_flagged": bg_flag,
                       "background_fpr": bg_flag / len(test_x), "background_fpr_wilson95_upper": bg_up}
        print(f"{held}: recall {folds[held]['recall']:.3f} (lower {lo:.3f}), background {bg_flag}/{len(test_x)}",
              flush=True)

    ok, failures = criteria_ok(folds)
    result = {"registration_sha256": sha256_file(args.registration), "script_sha256": sha256_file(Path(__file__)),
              "folds": folds, "criteria_passed": ok, "failures": failures,
              "decision": "pass" if ok else "fail"}
    OUT.mkdir(parents=True)
    (OUT / "family-holdout-v1-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"decision": result["decision"], "failures": failures}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
