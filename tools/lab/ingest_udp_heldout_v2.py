"""Ingest the held-out UDP v2 capture into a shard (research only). Pre-registered: lab-udp-heldout-scoring-20261206.

Label rule: outputs/lab/session/r2-udp-heldout-v2-rules.json (benign, udp 172.20.0.5 -> 172.20.0.10, journal window).
One 3600 s window so flows are not split at window edges (as for the other one-window lab shards).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT)]
from integrityguard.stream_ingest import ingest_capture  # noqa: E402

SOURCE = ROOT / "outputs/lab/session/udp-heldout-20261206T152749Z.pcapng"
EXPECTED_SHA256 = "00028ad525ae6ddb10b642bd71fc735b8b2360812de2b3f34cecf719430feb97"


def main() -> int:
    manifest = ingest_capture(
        source=str(SOURCE), source_id="real-udp-heldout-v2-w3600", role="dev",
        label_rule_path=ROOT / "outputs/lab/session/r2-udp-heldout-v2-rules.json",
        out_dir=ROOT / "outputs/lab/shards", window_seconds=3600.0,
        expected_sha256=EXPECTED_SHA256, feature_version=10,
        metadata={"scenario": "udp-heldout-v2", "registration": "lab-udp-heldout-scoring-20261206"})
    print({k: manifest.get(k) for k in ("counts", "source_id")})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
