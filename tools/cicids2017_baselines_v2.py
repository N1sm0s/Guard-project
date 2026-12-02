"""Baseline models, split v2 of CIC-IDS2017 (registered in docs/nn-registrations/cicids2017-split-v2-20261203.json).

Why v2: split v1 trained on brute-force attacks only (Monday, Tuesday) and validated on DoS attacks
(Wednesday). Its result (recall 0.1-1.4%) was recorded as a failure of that split, not of the models.

Split v2 (stage 'validation_v2'):
  train: Monday + Tuesday + first half of Wednesday (rows 0..mid)
  eval:  second half of Wednesday (rows mid..end), development only
Friday (test) is NOT loaded here.

Row order is assumed chronological (the CSV has no timestamp column). Measured: attack share 60.5% in the
first half and 3.0% in the second half of Wednesday, which is consistent with time-ordered capture.

Feature profile (actual, registered): all columns except Label and Destination Port (77 features).
The v1 description listed more identifier columns, but this CSV version does not contain them.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicids2017_baselines as v1  # noqa: E402

CLEAN = v1.CLEAN
EXCLUDE = {"Label", "Destination Port"}
FULL_TRAIN = ["Monday-WorkingHours.pcap_ISCX.csv", "Tuesday-WorkingHours.pcap_ISCX.csv"]
WED = "Wednesday-workingHours.pcap_ISCX.csv"


def load_rows(name: str, start: float = 0.0, end: float = 1.0) -> tuple[np.ndarray, np.ndarray]:
    csv.field_size_limit(10**8)
    with (CLEAN / name).open(newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = [h.strip() for h in next(reader)]
        keep = [i for i, h in enumerate(header) if h not in EXCLUDE]
        label_i = header.index("Label")
        rows = [row for row in reader]
    lo, hi = int(len(rows) * start), int(len(rows) * end)
    part = rows[lo:hi]
    x = np.asarray([[float(r[i]) for i in keep] for r in part], dtype=np.float32)
    y = np.asarray([0 if r[label_i].strip() == "BENIGN" else 1 for r in part], dtype=np.int8)
    print(f"loaded {name} [{start:.2f}:{end:.2f}] rows={len(y)} attack={int(y.sum())} features={len(keep)}",
          flush=True)
    return x, y


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    parts = [load_rows(n) for n in FULL_TRAIN] + [load_rows(WED, 0.0, 0.5)]
    x_tr = np.concatenate([p[0] for p in parts])
    y_tr = np.concatenate([p[1] for p in parts])
    x_ev, y_ev = load_rows(WED, 0.5, 1.0)
    results = [v1.evaluate(n, f, x_tr, y_tr, x_ev, y_ev) for n, f in v1.MODELS.items()]
    for r in results:
        print(json.dumps(r, ensure_ascii=False), flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.json").write_text(json.dumps({
        "split": "v2", "stage": "validation_v2", "train": FULL_TRAIN + [f"{WED} [0.00:0.50]"],
        "eval": f"{WED} [0.50:1.00]", "features": "all columns minus Label and Destination Port (77)",
        "seed": v1.SEED, "research_only": True, "promotion_eligible": False, "test_loaded": False,
        "results": results}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
