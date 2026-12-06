"""Window host-pair aggregation experiment: rebuild, train, score (research-only).

Pre-registered: docs/nn-registrations/lab-window-pair-aggregation-20261206.json.
Rebuilds every training and evaluation shard from its registered capture (expected SHA-256 from the shard
manifest; any mismatch stops the run), collects the host-pair bag of each kept flow, trains HistGradientBoosting
with boost-v1 settings on (base features + bag features) and on (base features only) as the retrained baseline,
sets the threshold on calibration background, and evaluates P1 (UDP) and P3 (TCP). P2 is descriptive.
Nothing is promoted and nothing is loaded by the application.

Usage: python tools/lab/window_pair_score.py --registration docs/nn-registrations/lab-window-pair-aggregation-20261206.json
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
from integrityguard.stream_ingest import ingest_capture  # noqa: E402
from integrityguard.window_pair_features import (  # noqa: E402
    feature_matrix_with_bags,
    overall_decision,
    p1_passes,
    p3_passes,
    pair_bag_key,
    threshold_for_calibration,
)
from train_lab_candidate_v4 import (  # noqa: E402
    ATTACK_SHARDS, BACKGROUND_TRAIN, CALIBRATION, TEST_BENIGN_SET,
)

SHARDS = ROOT / "outputs" / "lab" / "shards"
OUT = ROOT / "outputs" / "lab" / "candidates" / "window-pair-v1"
EXCLUDED = {"real-flood-02"}  # amendment (a): source capture missing, hash mismatch
EVAL_UDP_SETS = ["real-benign-16-mixed-clean-w3600", "real-benign-13b-full", "real-udp-heldout-v2-w3600",
                 "real-udp-sep-a-w3600", "real-udp-sep-b-w3600"]
TCP_SET = "real-benign-16-mixed-clean-w3600"
PROTO_TCP, PROTO_UDP = 4, 5  # raw column indices (protocol_tcp, protocol_udp)
TRAIN_ATTACK = [s for s in ATTACK_SHARDS if s not in EXCLUDED]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve(path_text: str) -> Path:
    p = Path(path_text.replace("\\", "/"))
    return p if p.is_absolute() else ROOT / p


def all_source_ids() -> list[str]:
    ids = TRAIN_ATTACK + BACKGROUND_TRAIN + [CALIBRATION] + TEST_BENIGN_SET + EVAL_UDP_SETS
    return list(dict.fromkeys(ids))


def preflight(ids: list[str]) -> None:
    """Every shard manifest must exist and its source capture and label rule must exist. Otherwise stop."""
    missing = []
    for sid in ids:
        m = json.loads((SHARDS / f"{sid}.manifest.json").read_text(encoding="utf-8"))
        for label, path in (("source", resolve(m["source"]["source"])),
                            ("label_rule", resolve(m["label_rule"]["path"]))):
            if not path.exists():
                missing.append(f"{sid}: {label} {path}")
    if missing:
        raise SystemExit("precondition failed (no partial sets):\n  " + "\n  ".join(missing))


def rebuild(sid: str, out_dir: Path) -> dict:
    """Re-ingest one shard from its registered capture; return kept features, labels, bag ids and ports."""
    m = json.loads((SHARDS / f"{sid}.manifest.json").read_text(encoding="utf-8"))
    pairs: list[tuple] = []

    def hook(flow, index):
        pairs.append((pair_bag_key(flow, index), int(flow["responder_port"])))

    ingest_capture(source=str(resolve(m["source"]["source"])), source_id=sid, role=m["role"],
                   label_rule_path=resolve(m["label_rule"]["path"]), out_dir=out_dir,
                   zip_member=m["source"].get("zip_member"), expected_sha256=m["source"]["capture_sha256"],
                   window_seconds=m["adapter"]["window_seconds"],
                   dedupe_same_timestamp=m["adapter"].get("dedupe_same_timestamp", False),
                   feature_version=m.get("feature_version", 10), on_kept_flow=hook)
    new = np.load(out_dir / f"{sid}.npz")
    old = np.load(SHARDS / f"{sid}.npz")
    if not (np.array_equal(new["y"], old["y"]) and np.allclose(new["x"], old["x"], equal_nan=True)):
        raise SystemExit(f"rebuilt shard differs from registered shard: {sid}")
    if len(pairs) != len(new["y"]):
        raise SystemExit(f"bag rows do not align with shard rows: {sid}")
    x = new["x"].astype(float)
    bag_ids = [(sid,) + key for key, _ in pairs]
    ports = [port for _, port in pairs]
    return {"raw": x, "kept": x[:, loco.KEEP], "y": new["y"].astype(np.int64),
            "bag_ids": bag_ids, "ports": ports}


def fit(x: np.ndarray, y: np.ndarray) -> HistGradientBoostingClassifier:
    clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31,
                                         class_weight="balanced", random_state=loco.SEED)
    clf.fit(x, y)
    return clf


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registration", type=Path, required=True)
    args = parser.parse_args(argv)
    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("status") != "preregistered_design_amended_not_run":
        raise SystemExit("registration status is not the registered pre-run state")
    if sha256_file(Path(__file__)) != reg.get("scripts", {}).get("window_pair_score"):
        raise SystemExit("script differs from the registered version")
    if OUT.exists():
        raise SystemExit(f"{OUT} exists; refusing to overwrite evidence")

    ids = all_source_ids()
    preflight(ids)
    shard_dir = OUT / "shards"
    shard_dir.mkdir(parents=True)
    data = {}
    for n, sid in enumerate(ids, 1):
        print(f"[{n}/{len(ids)}] rebuild {sid}", flush=True)
        data[sid] = rebuild(sid, shard_dir)

    def stack(sids, key_fn):
        xs = [key_fn(data[s]) for s in sids]
        return np.concatenate(xs), np.concatenate([data[s]["y"] for s in sids])

    bag_train, y_train = stack(TRAIN_ATTACK + BACKGROUND_TRAIN, lambda d: feature_matrix_with_bags(
        d["kept"], d["bag_ids"], d["ports"]))
    base_train, _ = stack(TRAIN_ATTACK + BACKGROUND_TRAIN, lambda d: d["kept"])

    models = {}
    for name, x_tr in (("bag", bag_train), ("base", base_train)):
        clf = fit(x_tr, y_train)
        cal = clf.predict_proba(feature_matrix_with_bags(data[CALIBRATION]["kept"], data[CALIBRATION]["bag_ids"],
                                                         data[CALIBRATION]["ports"]) if name == "bag"
                                else data[CALIBRATION]["kept"])[:, 1]
        models[name] = {"clf": clf, "threshold": threshold_for_calibration(cal)}
        print(f"{name}: threshold {models[name]['threshold']!r}", flush=True)

    def features_for(name, sid):
        d = data[sid]
        if name == "bag":
            return feature_matrix_with_bags(d["kept"], d["bag_ids"], d["ports"])
        return d["kept"]

    def flagged(name, sid):
        scores = models[name]["clf"].predict_proba(features_for(name, sid))[:, 1]
        return scores >= models[name]["threshold"]

    result = {"registration_sha256": sha256_file(args.registration), "script_sha256": sha256_file(Path(__file__)),
              "thresholds": {k: v["threshold"] for k, v in models.items()}, "excluded": sorted(EXCLUDED),
              "udp": {}, "tcp": {}, "p2_descriptive": {}, "background_informational": {}}

    for name in ("bag", "base"):
        udp_flag = sum(int(flagged(name, s)[data[s]["raw"][:, PROTO_UDP] == 1].sum()) for s in EVAL_UDP_SETS)
        udp_n = sum(int((data[s]["raw"][:, PROTO_UDP] == 1).sum()) for s in EVAL_UDP_SETS)
        tcp_mask = data[TCP_SET]["raw"][:, PROTO_TCP] == 1
        tcp_flag = int(flagged(name, TCP_SET)[tcp_mask].sum())
        result["udp"][name] = {"flagged": udp_flag, "n": udp_n, "rate": udp_flag / max(udp_n, 1)}
        result["tcp"][name] = {"flagged": tcp_flag, "n": int(tcp_mask.sum())}
        atk_flag = sum(int(flagged(name, s)[data[s]["y"] == 1].sum()) for s in TRAIN_ATTACK)
        atk_n = sum(int((data[s]["y"] == 1).sum()) for s in TRAIN_ATTACK)
        lo, hi = loco.wilson(atk_flag, atk_n)
        result["p2_descriptive"][name] = {"flagged": atk_flag, "n": atk_n, "wilson95": [lo, hi],
                                          "note": "in-sample: all attack shards are in training"}
        bg = {s: [int(flagged(name, s).sum()), len(data[s]["y"])] for s in TEST_BENIGN_SET}
        result["background_informational"][name] = bg

    p1 = p1_passes(result["udp"]["bag"]["flagged"], result["udp"]["bag"]["n"])
    p3 = p3_passes(result["tcp"]["bag"]["flagged"], result["tcp"]["base"]["flagged"])
    result["criteria"] = {"P1_pass": p1, "P3_pass": p3, "P3_baseline": "retrained base model (amendment)",
                          "boost_v1_reference": "see outputs/lab/candidates/boost-v1/boost-v1-manifest.json"}
    result["decision"] = overall_decision(p1, p3)
    (OUT / "window-pair-v1-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("udp", "tcp", "criteria", "decision")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
