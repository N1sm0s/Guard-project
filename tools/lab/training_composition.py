"""Training-composition study on the copy-free v2 shards (research-only).

Pre-registered: docs/nn-registrations/lab-training-composition-20261206.json.
udp53 is held out in every composition. Background training, calibration and background test as in the registration.
Attack families in training differ by composition (T1 all, T2 no scan, T3 no flood, T4 no ssh, T5 none).
Uses the corrected fold from udp53_v2_size_ablation (held-out family excluded from training). Nothing is promoted.

Usage: python tools/lab/training_composition.py --registration docs/nn-registrations/lab-training-composition-20261206.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import family_holdout_score as fh  # noqa: E402
import udp53_v2_size_ablation as u  # noqa: E402
from train_lab_candidate_v4 import BACKGROUND_TRAIN  # noqa: E402

OUT = ROOT / "outputs" / "lab" / "candidates" / "training-composition-v1"
SCAN = ["real-scan-04", "real-scan-01-r2", "real-scan-02-r2", "real-scan-03-r2"]
SSH = ["real-ssh-02"]
FLOOD = ["real-flood-03"]
UDP53 = ["sess-udp-03", "seg-68b743878383", "seg-96dc621453ef"]
COMPOSITIONS = {
    "T1_all": {"scan": SCAN, "ssh": SSH, "flood": FLOOD},
    "T2_no_scan": {"ssh": SSH, "flood": FLOOD},
    "T3_no_flood": {"scan": SCAN, "ssh": SSH},
    "T4_no_ssh": {"scan": SCAN, "flood": FLOOD},
    "T5_none": {},
}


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

    avail = {p.stem for p in u.V2.glob("*.npz")}
    background = [s for s in BACKGROUND_TRAIN if s in avail]
    positions = u.drop_positions([])  # destination_port_53 removed, as in the registration
    results = {}
    for name, families in COMPOSITIONS.items():
        fam = {"udp53": [s for s in UDP53 if s in avail]}
        fam.update({k: [s for s in v if s in avail] for k, v in families.items()})
        print(f"run {name}", flush=True)
        results[name] = {"families_in_training": {k: v for k, v in fam.items() if k != "udp53"},
                         **u.fold(fam, background, positions)}
        r = results[name]
        print(f"  recall {r['recall']:.3f} lower {r['recall_wilson95_lower']:.3f} "
              f"bg {r['background_flagged']}/{r['background_flows']} pass {r['pass']}", flush=True)
    t1 = results["T1_all"]["C1_pass"]
    failing = [k for k in ("T2_no_scan", "T3_no_flood", "T4_no_ssh") if not results[k]["C1_pass"]]
    if t1 and not failing:
        decision = "held-out detection does not depend on the families (C1 holds for T1-T4)"
    elif t1 and failing:
        decision = "depends on families: C1 fails for " + ", ".join(failing)
    else:
        decision = "T1 does not pass C1; see per-composition results"
    if results["T5_none"]["C1_pass"]:
        decision += "; T5 (no attack training) also passes C1: warning about the lab data"
    out = {"registration_sha256": fh.sha256_file(args.registration), "script_sha256": fh.sha256_file(Path(__file__)),
           "compositions": results, "decision": decision}
    OUT.mkdir(parents=True)
    (OUT / "training-composition-v1-result.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("decision:", decision, flush=True)
    print("done", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
