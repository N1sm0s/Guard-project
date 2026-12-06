"""Check lab shards for class sizes before they are used (recommendation 9).

Prints a WARN line for every shard with fewer than MIN_PER_CLASS attack flows or, for background shards,
fewer than MIN_PER_CLASS benign flows. Exit code 0 always; this is a report, not a gate.
Usage: python tools/lab/check_shard_counts.py [shards_dir]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

MIN_PER_CLASS = 50
ROOT = Path(__file__).resolve().parents[2]


def main(argv=None) -> int:
    d = Path(argv[0]) if argv else ROOT / "outputs" / "lab" / "shards"
    warn = 0
    for p in sorted(d.glob("*.manifest.json")):
        m = json.loads(p.read_text(encoding="utf-8"))
        c = m.get("counts", {})
        att, ben = int(c.get("attack", 0)), int(c.get("benign", 0))
        sid = p.name[: -len(".manifest.json")]
        if att and att < MIN_PER_CLASS:
            print(f"WARN {sid}: attack flows {att} < {MIN_PER_CLASS}")
            warn += 1
        if ben and ben < MIN_PER_CLASS:
            print(f"WARN {sid}: benign flows {ben} < {MIN_PER_CLASS}")
            warn += 1
        if not att and not ben:
            print(f"WARN {sid}: no labelled flows")
            warn += 1
    print(f"checked {len(list(d.glob('*.manifest.json')))} manifests, warnings: {warn}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
