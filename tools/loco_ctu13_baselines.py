"""Baseline models for the LOCO transfer diagnostic on CTU-13 publisher labels.

Development diagnostic only, same protocol as tools/loco_ctu13_diagnostic.py: identical captures,
identical folds, identical feature profile (no_endpoint_port_v10, 33 features), identical threshold
rule (99.75th percentile of TRAINING benign scores). Models: standardized logistic regression and
gradient boosting. Their results are the reference for the neural network on the same folds.

Usage:
  python tools/loco_ctu13_baselines.py --out <dir> --registration <json>
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import train_v9 as tv  # noqa: E402
from loco_ctu13_diagnostic import ALWAYS_TRAIN, HELD_OUT, KEEP, SEED, sha256_file, wilson  # noqa: E402


def fit_logistic(x: np.ndarray, y: np.ndarray):
    mean, std = x.mean(axis=0), x.std(axis=0) + 1e-9
    model = LogisticRegression(max_iter=500, class_weight="balanced", random_state=SEED)
    model.fit((x - mean) / std, y)
    return lambda z: model.predict_proba((z - mean) / std)[:, 1]


def fit_boosting(x: np.ndarray, y: np.ndarray):
    model = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, class_weight="balanced",
                                           random_state=SEED)
    model.fit(x, y)
    return lambda z: model.predict_proba(z)[:, 1]


MODELS = {"logistic_regression": fit_logistic, "gradient_boosting": fit_boosting}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--registration", type=Path, required=True)
    args = parser.parse_args(argv)
    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("status") != "preregistered_development_only":
        raise SystemExit("registration is not in the pre-registered state")
    if sha256_file(Path(__file__)) != reg["diagnostic_sha256"]:
        raise SystemExit("this script differs from the pre-registered version")

    tv.configure_feature_schema(10)
    caps = {**tv.TRAIN_CAPTURES, **tv.CTU_ADDITIONAL_TRAIN_CAPTURES}
    data = {}
    for cid in HELD_OUT + ALWAYS_TRAIN:
        x, y, _udp, excluded = tv.load_capture(cid, caps[cid])
        data[cid] = (x[:, KEEP], y)
        print(f"loaded {cid}: attack={int(y.sum())} benign={int((y == 0).sum())} excluded={excluded}", flush=True)

    report_models = {}
    for name, fit in MODELS.items():
        rows = []
        for held in HELD_OUT:
            started = time.time()
            train_ids = [c for c in HELD_OUT + ALWAYS_TRAIN if c != held]
            x_tr = np.concatenate([data[c][0] for c in train_ids])
            y_tr = np.concatenate([data[c][1] for c in train_ids])
            score = fit(x_tr, y_tr)
            threshold = float(np.quantile(score(x_tr[y_tr == 0]), 1 - 0.0025))
            x_h, y_h = data[held]
            s_h = score(x_h)
            n_att, n_ben = int((y_h == 1).sum()), int((y_h == 0).sum())
            tp = int(((s_h >= threshold) & (y_h == 1)).sum())
            fp = int(((s_h >= threshold) & (y_h == 0)).sum())
            rec = tp / max(n_att, 1)
            fpr = fp / max(n_ben, 1)
            auc = float(roc_auc_score(y_h, s_h)) if 0 < n_att and 0 < n_ben else None
            row = {"held_out": held, "threshold_from_train": threshold, "auc": auc,
                   "attack": n_att, "benign": n_ben, "tp": tp, "fp": fp,
                   "recall": rec, "recall_ci95": list(wilson(tp, n_att)),
                   "fpr": fpr, "fpr_ci95_upper": wilson(fp, n_ben)[1],
                   "seconds": round(time.time() - started, 1)}
            rows.append(row)
            print(f"{name} held {held}: AUC={auc if auc is None else round(auc, 4)} recall={rec:.4f} "
                  f"fpr={fpr:.5f} thr={threshold:.4f} ({row['seconds']}s)", flush=True)
        recalls = [r["recall"] for r in rows]
        aucs = [r["auc"] for r in rows if r["auc"] is not None]
        report_models[name] = {
            "summary": {"folds": len(rows), "recall_median": float(np.median(recalls)),
                        "recall_min": float(min(recalls)), "recall_max": float(max(recalls)),
                        "auc_median": float(np.median(aucs)) if aucs else None,
                        "folds_fpr_ci_upper_le_0_0025": sum(1 for r in rows if r["fpr_ci95_upper"] <= 0.0025)},
            "folds": rows}

    report = {"kind": "loco_ctu13_baseline_diagnostic", "research_only": True,
              "promotion_eligible": False, "enforcement_applied": False,
              "registration_sha256": sha256_file(args.registration),
              "script_sha256": sha256_file(Path(__file__)),
              "feature_profile": "no_endpoint_port_v10", "kept_indices": KEEP, "seed": SEED,
              "threshold_rule": "99.75th percentile of training benign scores (train-only)",
              "independent_test_loaded": False, "target_loaded": False,
              "models": report_models}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "baseline_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                                   encoding="utf-8")
    for name, body in report_models.items():
        print("summary", name, json.dumps(body["summary"], ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
