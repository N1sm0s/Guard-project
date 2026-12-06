"""Training-composition study without size features (research-only).

Pre-registered: docs/nn-registrations/lab-training-composition-nosize-20261206.json.
Same compositions, held-out family, background and criteria as lab-training-composition-20261206 (v2 shards), but the six
size features are removed as well as destination_port_53. Tests whether the flood-03 dependence is carried by size.

Usage: python tools/lab/training_composition_nosize.py --registration docs/nn-registrations/lab-training-composition-nosize-20261206.json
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
import training_composition as tc  # noqa: E402
from train_lab_candidate_v4 import BACKGROUND_TRAIN  # noqa: E402

OUT = ROOT / "outputs" / "lab" / "candidates" / "training-composition-nosize-v1"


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
    positions = u.drop_positions(u.SIZE_RAW)  # destination_port_53 and the six size features removed
    results = {}
    for name, families in tc.COMPOSITIONS.items():
        if name == "T5_none":
            continue
        fam = {"udp53": [s for s in tc.UDP53 if s in avail]}
        fam.update({k: [s for s in v if s in avail] for k, v in families.items()})
        print(f"run {name}", flush=True)
        results[name] = {"families_in_training": {k: v for k, v in fam.items() if k != "udp53"},
                         **u.fold(fam, background, positions)}
        r = results[name]
        print(f"  recall {r['recall']:.3f} lower {r['recall_wilson95_lower']:.3f} "
              f"bg {r['background_flagged']}/{r['background_flows']} pass {r['pass']}", flush=True)
    OUT.mkdir(parents=True)
    out = {"registration_sha256": fh.sha256_file(args.registration), "script_sha256": fh.sha256_file(Path(__file__)),
           "compositions": results}
    (OUT / "training-composition-nosize-v1-result.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("done", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
