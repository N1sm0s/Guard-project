"""udp53 leave-one-family-out with the destination-port-53 feature removed (research-only).

Pre-registered: docs/nn-registrations/lab-udp53-no-port-20261206.json.
Reuses the shard loader, learner and criteria of family_holdout_score.py. Only the udp53 fold is run, with
raw column 25 (destination_port_53) removed from every shard before training and testing.
Nothing is promoted and nothing is loaded by the application.

Usage: python tools/lab/udp53_no_port_score.py --registration docs/nn-registrations/lab-udp53-no-port-20261206.json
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

OUT = ROOT / "outputs" / "lab" / "candidates" / "udp53-no-port-v1"
PORT53_RAW = 25
DROP = loco.KEEP.index(PORT53_RAW)  # position of destination_port_53 among the kept columns


def load_no_port(sid: str):
    x, y = fh.load(sid)
    return np.delete(x, DROP, axis=1), y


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

    bg = [load_no_port(s) for s in BACKGROUND_TRAIN]
    other = [load_no_port(s) for name, shards in fh.FAMILIES.items() if name != "udp53" for s in shards]
    train_x = np.concatenate([x for x, _ in bg + other])
    train_y = np.concatenate([y for _, y in bg + other])
    clf = fh.fit(train_x, train_y)

    cal_x, _ = load_no_port(CALIBRATION)
    thr = float(np.quantile(clf.predict_proba(cal_x)[:, 1], 0.9975))

    held = [load_no_port(s) for s in fh.FAMILIES["udp53"]]
    held_x = np.concatenate([x for x, _ in held])
    held_y = np.concatenate([y for _, y in held])
    attacks = held_x[held_y == 1]
    flagged = int((clf.predict_proba(attacks)[:, 1] >= thr).sum())
    lo, _ = loco.wilson(flagged, len(attacks))

    test_x = np.concatenate([load_no_port(s)[0] for s in fh.BACKGROUND_TEST])
    bg_flag = int((clf.predict_proba(test_x)[:, 1] >= thr).sum())
    _, bg_up = loco.wilson(bg_flag, len(test_x))

    fold = {"threshold": thr, "attack_flows": int(len(attacks)), "flagged": flagged,
            "recall": flagged / max(len(attacks), 1), "recall_wilson95_lower": lo,
            "background_flows": int(len(test_x)), "background_flagged": bg_flag,
            "background_fpr_wilson95_upper": bg_up}
    c1 = lo >= 0.50
    c2 = bg_up <= 0.01
    result = {"registration_sha256": fh.sha256_file(args.registration), "script_sha256": fh.sha256_file(Path(__file__)),
              "removed_column": PORT53_RAW, "fold": fold, "C1_pass": c1, "C2_pass": c2,
              "decision": "pass" if (c1 and c2) else "fail"}
    OUT.mkdir(parents=True)
    (OUT / "udp53-no-port-v1-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
