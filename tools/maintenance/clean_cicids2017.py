"""Clean the CIC-IDS2017 daily CSVs: drop rows with NaN/inf feature values, count exact duplicates.

Input:  data/raw/cicids2017/extracted/*.csv   (unpacked from MachineLearningCSV.zip)
Output: data/processed/cicids2017/clean/*.csv (same header, NaN/inf rows removed)
        data/processed/cicids2017/cleaning-report.json

Exact duplicate rows are removed (first occurrence kept), decided 03.12.2026.
Thursday files are cleaned like the others but marked in the report as already used holdouts.
"""
from __future__ import annotations

import csv
import glob
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data" / "raw" / "cicids2017" / "extracted"
OUT = ROOT / "data" / "processed" / "cicids2017"
BAD_VALUES = {"nan", "inf", "-inf", "infinity", "-infinity"}
USED_HOLDOUT_MARKER = "Thursday"  # cic-ids2017-thursday is in docs/nn-used-holdouts.json


def clean_file(path: Path, out_path: Path) -> dict:
    kept = dropped = duplicates = 0
    seen: set[bytes] = set()
    with path.open(newline="", encoding="utf-8", errors="replace") as src, \
            out_path.open("w", newline="", encoding="utf-8") as dst:
        reader = csv.reader(src)
        header = next(reader)
        writer = csv.writer(dst)
        writer.writerow(header)
        label_index = len(header) - 1
        for row in reader:
            values = row[:label_index]
            if any(v.strip() == "" or v.strip().lower() in BAD_VALUES for v in values):
                dropped += 1
                continue
            digest = hashlib.blake2b("\x1f".join(row).encode("utf-8", "replace"), digest_size=16).digest()
            if digest in seen:
                duplicates += 1
                continue
            seen.add(digest)
            writer.writerow(row)
            kept += 1
    return {"file": path.name, "kept": kept, "dropped_nan_inf": dropped,
            "dropped_exact_duplicates": duplicates,
            "used_holdout": USED_HOLDOUT_MARKER in path.name}


def main() -> int:
    csv.field_size_limit(10**8)
    files = sorted(glob.glob(str(RAW / "*.csv")))
    if not files:
        print(f"no input files in {RAW}", file=sys.stderr)
        return 1
    (OUT / "clean").mkdir(parents=True, exist_ok=True)
    report = {"kind": "cicids2017_cleaning",
              "rule": "drop rows with empty/NaN/inf feature values; drop exact duplicate rows (first kept)",
              "files": []}
    for name in files:
        path = Path(name)
        entry = clean_file(path, OUT / "clean" / path.name)
        report["files"].append(entry)
        print(entry, flush=True)
    report["totals"] = {k: sum(f[k] for f in report["files"])
                        for k in ("kept", "dropped_nan_inf", "dropped_exact_duplicates")}
    (OUT / "cleaning-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("totals", report["totals"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
