"""Rebuild lab background shards after the port-reuse fix in network_packet_flows.aggregate_packets.

For each original shard: same source capture, same label rule file (sha checked against its manifest),
same metadata, same window and feature version as the original manifest. New source_id: <original>-fix.
Originals are not touched (the ingest refuses to overwrite). Summary written to
outputs/lab/candidates/rebuild-background-fix-20261206.json.

Usage: .venv/Scripts/python.exe tools/lab/rebuild_background_fix.py real-benign-09 real-benign-10 real-benign-11 real-benign-12
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from integrityguard.stream_ingest import IngestError, ingest_capture  # noqa: E402

SHARDS = ROOT / "outputs" / "lab" / "shards"
OUT = ROOT / "outputs" / "lab" / "candidates" / "rebuild-background-fix-20261206.json"


def main(argv: list[str]) -> int:
    summary = {"research_only": True, "promotion_eligible": False, "rebuilt": {}}
    for original in argv:
        manifest = json.loads((SHARDS / f"{original}.manifest.json").read_text(encoding="utf-8"))
        rule_path = ROOT / manifest["label_rule"]["path"].replace("\\", "/")
        rule_sha = hashlib.sha256(rule_path.read_bytes()).hexdigest()
        if rule_sha != manifest["label_rule"]["sha256"]:
            raise SystemExit(f"{original}: label rule file changed since the original ingest")
        source = ROOT / manifest["source"]["source"]
        window = manifest["adapter"]["window_seconds"]
        try:
            new = ingest_capture(source=str(source), source_id=original + "-fix", role="dev",
                                 label_rule_path=rule_path, out_dir=SHARDS,
                                 metadata=manifest["metadata"], feature_version=manifest["feature_version"],
                                 window_seconds=window)
        except IngestError as error:
            summary["rebuilt"][original] = {"ok": False, "reason": str(error)[:300]}
            print(original, "FAILED", str(error)[:200], flush=True)
            continue
        c = new["counts"]
        summary["rebuilt"][original] = {
            "ok": True, "source_id": original + "-fix", "source": manifest["source"]["source"],
            "source_sha256": new["source"]["capture_sha256"], "window_seconds": window,
            "label_rule": manifest["label_rule"]["path"], "label_rule_sha256": rule_sha,
            "flows_total": c["flows_total"], "incomplete_excluded": c["flows_incomplete_excluded"],
            "benign": c["benign"], "attack": c["attack"], "unlabeled": c["unlabeled"],
            "original_flows_total": manifest["counts"]["flows_total"],
            "original_benign": manifest["counts"]["benign"],
        }
        print(original, json.dumps(summary["rebuilt"][original]), flush=True)
    OUT.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
