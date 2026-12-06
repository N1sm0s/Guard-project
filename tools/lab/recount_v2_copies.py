"""Independent recount of frame copies for the v2 shards, under the amended acceptance rule (research-only).

Amendment in docs/nn-registrations/lab-shards-v2-nocopy-20261206.json (amendments_after_first_results).
For each v2 manifest: re-read the registered capture (v2 manifest's source path, SHA-256 checked against the
capture_sha256 recorded there), count frames that repeat within 1 ms of the last kept copy (the same rule as
dedupe_frame_copies), and compare with the dropped count stored in the v2 manifest. Also report flow and label
counts against v1. Nothing is written to the shards.

Usage: python tools/lab/recount_v2_copies.py --registration docs/nn-registrations/lab-shards-v2-nocopy-20261206.json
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
from integrityguard.stream_ingest import iter_stream_packets, open_capture_source  # noqa: E402

V1 = ROOT / "outputs" / "lab" / "shards"
V2 = ROOT / "outputs" / "lab" / "shards_v2"
WINDOW = 0.001


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def resolve(text: str) -> Path:
    p = Path(text.replace(chr(92), "/"))
    return p if p.is_absolute() else ROOT / p


def recount(path: Path):
    last, copies, total = {}, 0, 0
    opened = open_capture_source(str(path), timeout=120.0)
    try:
        for ts, _lt, frame, _orig in iter_stream_packets(opened.stream):
            total += 1
            digest = hashlib.sha1(bytes(frame)).digest()
            if digest in last and ts - last[digest] < WINDOW:
                copies += 1
                continue
            last[digest] = ts
    finally:
        opened.close()
    return total, copies


def counts(y):
    return {int(k): int((y == k).sum()) for k in (-1, 0, 1)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registration", type=Path, required=True)
    args = parser.parse_args(argv)
    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("script_recount") != sha256_file(Path(__file__)):
        raise SystemExit("recount script differs from the registered version")

    rows = {}
    for mp in sorted(V2.glob("*.manifest.json")):
        sid = mp.name.replace(".manifest.json", "")
        m2 = json.loads(mp.read_text(encoding="utf-8"))
        src = resolve(m2["source"]["source"])
        if sha256_file(src) != m2["source"]["capture_sha256"]:
            rows[sid] = {"error": "capture hash differs from the v2 manifest"}
            print(sid, "capture hash differs", flush=True)
            continue
        total, copies = recount(src)
        dropped = int(m2["adapter"]["duplicate_frames_dropped"])
        v2 = np.load(V2 / f"{sid}.npz")
        v1 = np.load(V1 / f"{sid}.npz")
        rows[sid] = {"packets_total": total, "copies_recounted": copies, "copies_dropped_in_v2": dropped,
                     "copies_match": copies == dropped, "flows_v1": int(len(v1["y"])), "flows_v2": int(len(v2["y"])),
                     "labels_v1": counts(v1["y"]), "labels_v2": counts(v2["y"])}
        print(sid, "match" if copies == dropped else "MISMATCH", copies, dropped, flush=True)

    matched = [s for s, r in rows.items() if r.get("copies_match")]
    out = {"registration_sha256": sha256_file(args.registration), "script_sha256": sha256_file(Path(__file__)),
           "shards": rows, "copies_match_count": len(matched),
           "shards_checked": len(rows),
           "flow_changes": {s: [r["flows_v1"], r["flows_v2"]] for s, r in rows.items()
                            if "flows_v1" in r and r["flows_v1"] != r["flows_v2"]}}
    (V2 / "recount-v2.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("copies_match_count", "shards_checked", "flow_changes")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
