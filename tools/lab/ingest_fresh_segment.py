"""Turn one fresh host pcapng segment into an unlabelled v13 shard, then delete the pcapng.

The pcapng is deleted only after the shard is written. Labels: the unlabelled host rule (lab subnet
excluded, every other flow is unlabelled, never benign). Output: outputs/lab/fresh_host_v13/.

Usage: python tools/lab/ingest_fresh_segment.py <seg-....pcapng>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from integrityguard.stream_ingest import IngestError, ingest_capture  # noqa: E402

RULE = ROOT / "outputs" / "lab" / "session" / "host-background-rules-unlabeled-v2.json"
OUT = ROOT / "outputs" / "lab" / "fresh_host_v13"


def main() -> int:
    pcap = Path(sys.argv[1])
    source_id = "fresh-" + pcap.stem.replace("seg-", "")[:32]
    try:
        manifest = ingest_capture(source=str(pcap), source_id=source_id, role="dev", label_rule_path=RULE,
                                  out_dir=OUT, metadata={"group": "fresh-host"}, feature_version=13)
    except IngestError as error:
        print(json.dumps({"ok": False, "source_id": source_id, "reason": str(error)[:200]}), flush=True)
        return 1
    pcap.unlink()
    print(json.dumps({"ok": True, "source_id": source_id, "unlabeled": manifest["counts"]["unlabeled"],
                      "attack": manifest["counts"]["attack"], "benign": manifest["counts"]["benign"]}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
