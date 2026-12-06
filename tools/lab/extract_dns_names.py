"""Read-only DNS query extraction for lab captures (research only).

Usage: python tools/lab/extract_dns_names.py <capture.pcapng> [more captures...]
Writes outputs/lab/dns/<capture-stem>.dns.jsonl (one query per line) and prints the counts.
The capture files are not modified, and no feature, shard or model is changed.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT)]
from integrityguard.dns_domain_features import dns_queries_deduped_from_capture  # noqa: E402

OUT = ROOT / "outputs/lab/dns"


def main(paths) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for raw in paths:
        capture = Path(raw)
        rows = dns_queries_deduped_from_capture(str(capture))
        out = OUT / f"{capture.stem}.dns.jsonl"
        with out.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        distinct = len({row["name"] for row in rows})
        print(f"{capture.name}: dns_queries={len(rows)} distinct_names={distinct} -> {out}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    raise SystemExit(main(sys.argv[1:]))
