"""Rebuild lab flow shards without frame copies (v2). Research-only.

Pre-registered: docs/nn-registrations/lab-shards-v2-nocopy-20261206.json.
For each v1 manifest not excluded in the registration: ingest the registered capture (expected SHA-256 from the v1
manifest; a mismatch is recorded and the shard is not written) with dedupe_copies_window=0.001 into
outputs/lab/shards_v2. Acceptance per shard: same flow count and label counts as v1; dropped frames equal total
packets minus distinct frames (computed here with a separate pass). Volume medians are reported.
v1 shards are not touched.

Usage: python tools/lab/rebuild_shards_v2.py --registration docs/nn-registrations/lab-shards-v2-nocopy-20261206.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT)]
from integrityguard.stream_ingest import (  # noqa: E402
    IngestError, ingest_capture, iter_stream_packets, open_capture_source,
)

V1 = ROOT / "outputs" / "lab" / "shards"
OUT = ROOT / "outputs" / "lab" / "shards_v2"
WINDOW = 0.001
EXCLUDED = {"real-flood-02", "real-scan-01", "real-scan-02", "real-scan-03", "real-ssh-01", "sess-benign-07"}
PROTO_TCP, PROTO_UDP = 4, 5


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve(text: str) -> Path:
    p = Path(text.replace(chr(92), "/"))
    return p if p.is_absolute() else ROOT / p


def count_total_and_distinct(path: Path):
    seen, total = set(), 0
    opened = open_capture_source(str(path), timeout=120.0)
    try:
        for _ts, _lt, frame, _orig in iter_stream_packets(opened.stream):
            total += 1
            seen.add(hashlib.sha1(bytes(frame)).digest())
    finally:
        opened.close()
    return total, len(seen)


def medians(x, y):
    out = {}
    for proto, col in (("tcp", PROTO_TCP), ("udp", PROTO_UDP)):
        mask = x[:, col] == 1
        if mask.any():
            out[proto] = {"n": int(mask.sum()), "median_total_packets_log1p": float(np.median(x[mask, 1])),
                          "median_total_bytes_log1p": float(np.median(x[mask, 2]))}
    return out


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
        raise SystemExit(f"{OUT} exists; refusing to overwrite")
    OUT.mkdir(parents=True)

    results, failures = {}, {}
    manifests = sorted(V1.glob("*.manifest.json"))
    for n, mp in enumerate(manifests, 1):
        sid = mp.name.replace(".manifest.json", "")
        if sid in EXCLUDED:
            print(f"[{n}/{len(manifests)}] {sid}: excluded by registration", flush=True)
            continue
        m = json.loads(mp.read_text(encoding="utf-8"))
        print(f"[{n}/{len(manifests)}] {sid}", flush=True)
        try:
            ingest_capture(source=str(resolve(m["source"]["source"])), source_id=sid, role=m["role"],
                           label_rule_path=resolve(m["label_rule"]["path"]), out_dir=OUT,
                           zip_member=m["source"].get("zip_member"), expected_sha256=m["source"]["capture_sha256"],
                           window_seconds=m["adapter"]["window_seconds"],
                           dedupe_same_timestamp=m["adapter"].get("dedupe_same_timestamp", False),
                           feature_version=m.get("feature_version", 10), dedupe_copies_window=WINDOW)
        except IngestError as error:
            failures[sid] = f"ingest refused: {error}"
            print(f"  refused: {error}", flush=True)
            continue
        v1 = np.load(V1 / f"{sid}.npz")
        v2 = np.load(OUT / f"{sid}.npz")
        v2m = json.loads((OUT / f"{sid}.manifest.json").read_text(encoding="utf-8"))
        problems = []
        if len(v1["y"]) != len(v2["y"]):
            problems.append(f"flows v1 {len(v1['y'])} v2 {len(v2['y'])}")
        for label in (-1, 0, 1):
            if int((v1["y"] == label).sum()) != int((v2["y"] == label).sum()):
                problems.append(f"label {label} count differs")
        total, distinct = count_total_and_distinct(resolve(m["source"]["source"]))
        dropped = int(v2m["adapter"]["duplicate_frames_dropped"])
        if dropped != total - distinct:
            problems.append(f"dropped {dropped} != total {total} - distinct {distinct}")
        results[sid] = {"flows_v1": int(len(v1["y"])), "flows_v2": int(len(v2["y"])),
                        "packets_total": total, "frames_distinct": distinct, "frames_dropped": dropped,
                        "accepted": not problems, "problems": problems,
                        "v1_medians": medians(v1["x"], v1["y"]), "v2_medians": medians(v2["x"], v2["y"])}
        print(f"  accepted={not problems} flows={len(v2['y'])} dropped={dropped} problems={problems}", flush=True)

    summary = {"registration_sha256": sha256_file(args.registration), "script_sha256": sha256_file(Path(__file__)),
               "window_seconds_copy_rule": WINDOW, "excluded_by_registration": sorted(EXCLUDED),
               "refused": failures, "shards": results,
               "accepted_count": sum(1 for r in results.values() if r["accepted"]),
               "not_accepted": sorted(s for s, r in results.items() if not r["accepted"])}
    (OUT / "v2-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("accepted_count", "not_accepted", "refused")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
