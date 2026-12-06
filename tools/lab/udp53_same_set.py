"""udp53 size and ablation checks on the SAME shard set in v1 and v2 (research-only).

Pre-registered: docs/nn-registrations/lab-udp53-same-set-20261206.json.
The shard list is the set present in v2 (v2 excludes flood-02, scan-01/02/03, ssh-01, sess-benign-07). v1 is restricted
to the same names, so the only difference between the two runs is the frame-copy removal and the rebuild.
Runs M2 (size-only) and the group ablation of udp53_v2_size_ablation.py on each folder.

Usage: python tools/lab/udp53_same_set.py --registration docs/nn-registrations/lab-udp53-same-set-20261206.json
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
import udp53_v2_size_ablation as u  # noqa: E402
from train_lab_candidate_v4 import BACKGROUND_TRAIN  # noqa: E402

V1 = ROOT / "outputs" / "lab" / "shards"
V2 = ROOT / "outputs" / "lab" / "shards_v2"
OUT = ROOT / "outputs" / "lab" / "candidates" / "udp53-same-set"


def run_dir(folder: Path, avail: set):
    u.V2 = folder  # the helpers in udp53_v2_size_ablation read this global
    families = {k: [s for s in v if s in avail] for k, v in fh.FAMILIES.items()}
    background = [s for s in BACKGROUND_TRAIN if s in avail]
    size_pos = [i for i, r in enumerate(loco.KEEP) if r in u.SIZE_RAW]
    res = {"M2_size_only": u.fold(families, background, size_pos), "ablation": {}}
    for name, cols in u.GROUPS.items():
        res["ablation"][name] = u.fold(families, background, u.drop_positions(cols))
    return res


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
    avail = {p.stem for p in V2.glob("*.npz")}
    result = {"registration_sha256": fh.sha256_file(args.registration),
              "script_sha256": fh.sha256_file(Path(__file__)), "shard_set": sorted(avail)}
    for label, folder in (("v1", V1), ("v2", V2)):
        print(f"run {label}", flush=True)
        result[label] = run_dir(folder, avail)
        m2 = result[label]["M2_size_only"]
        print(f"  {label} M2 recall {m2['recall']:.3f} pass {m2['pass']}", flush=True)
        for name, r in result[label]["ablation"].items():
            print(f"  {label} ablation {name}: recall {r['recall']:.3f} pass {r['pass']}", flush=True)
    OUT.mkdir(parents=True)
    (OUT / "udp53-same-set-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("done", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
