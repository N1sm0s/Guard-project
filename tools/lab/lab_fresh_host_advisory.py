"""Research-only descriptive alarm rate on fresh unlabelled host background (advisory, not FPR).

Training: lab v13 attack shards (all four families) and lab v13 benign shards only.
No host shard is used for training, so the alarm rate is measured on traffic the model has never seen.
Shards: outputs/lab/fresh_host_v13/ (unlabelled, y=-1), ordered by source_id (capture start time, UTC).
Threshold: 99th percentile of the score on the first half of fresh shards (earlier in time).
Check: the second half (later in time) -> alarm rate = share of flows at or above the threshold.
Host traffic has no ground truth. The alarm rate is a descriptive number, NOT an FPR and NOT comparable to
the release-gate FPR. Attack recall is not computed here. No blocking; no promotion.

Usage: python tools/lab/lab_fresh_host_advisory.py --registration <json> --out <dir>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import loco_ctu13_diagnostic as loco  # noqa: E402
from integrityguard import network_flow_schema_v13 as v13  # noqa: E402
from integrityguard.stream_ingest import IngestError, load_shard  # noqa: E402

SHARDS = ROOT / "outputs" / "lab" / "shards_v13"
FRESH = ROOT / "outputs" / "lab" / "fresh_host_v13"
FAMILIES = {
    "flood": ["v13-udp-03", "v13-flood-02", "v13-flood-03"],
    "scan": ["v13-scan-01", "v13-scan-02", "v13-scan-03", "v13-scan-04"],
    "ssh": ["v13-ssh-01", "v13-ssh-02"],
}
TRAIN_BACKGROUND = ["v13-benign-06", "v13-benign-07", "v13-benign-09", "v13-benign-13", "v13-benign-14b"]
THRESHOLD_QUANTILE = 0.99
DIRECTION = list(v13.FEATURE_NAMES).index("direction_asym")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_lab(sid: str):
    with np.load(SHARDS / f"{sid}.npz") as data:
        return data["x"], data["y"].astype(np.int64)


def fresh_shard_ids() -> list[str]:
    """Shard ids in capture-time order (source_id is fresh-YYYYMMDDTHHMMSSZ, so lexical = chronological)."""
    ids = []
    for manifest in sorted(FRESH.glob("fresh-*.manifest.json")):
        ids.append(manifest.name[: -len(".manifest.json")])
    return ids


def load_fresh(sid: str):
    x, y, _manifest = load_shard(FRESH / f"{sid}.manifest.json", expected_role="dev", allow_unlabeled=True)
    if not np.all(y == -1):
        raise IngestError(f"Fresh shard {sid} has labels other than -1; refusing host-rate analysis")
    return x, y


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registration", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--dry-run", action="store_true", help="only list shards and check hashes; no model")
    args = parser.parse_args(argv)

    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("status") != "preregistered_development_only":
        raise SystemExit("registration is not pre-registered")
    if sha256_file(Path(__file__)) != reg["script_sha256"]:
        raise SystemExit("script differs from the registered version")

    ids = fresh_shard_ids()
    half = len(ids) // 2
    threshold_ids, check_ids = ids[:half], ids[half:]
    if args.dry_run:
        print(f"fresh shards: {len(ids)}; threshold {len(threshold_ids)}; check {len(check_ids)}")
        return 0
    if len(threshold_ids) < reg["min_shards_per_part"] or len(check_ids) < reg["min_shards_per_part"]:
        raise SystemExit("not enough fresh shards for the registered split; run after capture ends")

    train_ids = [s for ids_ in FAMILIES.values() for s in ids_] + TRAIN_BACKGROUND
    xs, ys = zip(*(load_lab(s) for s in train_ids))
    x_tr, y_tr = np.concatenate(xs), np.concatenate(ys)
    started = time.time()
    model, median, scale = loco.train_model(x_tr, y_tr, epochs=20, device="cpu")

    x_thr = np.concatenate([load_fresh(s)[0] for s in threshold_ids])
    threshold = float(np.quantile(loco.score(model, median, scale, x_thr, "cpu"), THRESHOLD_QUANTILE))

    x_chk = np.concatenate([load_fresh(s)[0] for s in check_ids])
    s_chk = loco.score(model, median, scale, x_chk, "cpu")
    flagged = s_chk >= threshold
    one_way = x_chk[:, DIRECTION] > 0.99

    def stratum(mask):
        n = int(mask.sum())
        alerts = int(flagged[mask].sum())
        return {"flows": n, "alerts": alerts, "alarm_rate": alerts / max(n, 1),
                "alarm_rate_ci95": list(loco.wilson(alerts, n))}

    report = {
        "kind": "lab_fresh_host_advisory",
        "research_only": True,
        "promotion_eligible": False,
        "host_label_status": "unlabeled (y=-1); alarm rate is descriptive, not FPR",
        "threshold": threshold,
        "threshold_quantile": THRESHOLD_QUANTILE,
        "threshold_shards": threshold_ids,
        "check_shards": check_ids,
        "train_shards_lab": train_ids,
        "train_rows": int(len(y_tr)),
        "check_overall": stratum(np.ones(len(s_chk), dtype=bool)),
        "check_one_way_udp": stratum(one_way),
        "check_other": stratum(~one_way),
        "seconds": round(time.time() - started, 1),
        "registration_sha256": sha256_file(args.registration),
        "script_sha256": sha256_file(Path(__file__)),
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "lab_fresh_host_advisory.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("threshold", "check_overall", "check_one_way_udp", "check_other")},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
