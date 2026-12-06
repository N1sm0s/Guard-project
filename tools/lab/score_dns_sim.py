"""Score the DNS simulation (pre-registered: lab-dns-sim-20261206). Research only.

Reads the capture named in the registration and the journal entry, then checks C1, C2 and C3.
Writes outputs/lab/candidates/dns-sim-v1/dns-sim-v1-result.json. No model is trained here.
"""
import hashlib
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT)]
from integrityguard.dns_domain_features import dns_queries_deduped_from_capture  # noqa: E402
from integrityguard.stream_ingest import iter_stream_packets, open_capture_source  # noqa: E402

REG = ROOT / "docs/nn-registrations/lab-dns-sim-20261206.json"
SESSION = ROOT / "outputs/lab/session"
OUT = ROOT / "outputs/lab/candidates/dns-sim-v1"
PORTS = (53, 5354)
SENT_PER_ARM = 300


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def out_of_scope_frames(pcap: Path) -> int:
    """Count IPv4 frames with an endpoint outside 172.20.0.0/24 (C3)."""
    bad = 0
    opened = open_capture_source(str(pcap), timeout=60.0)
    try:
        for _ts, lt, frame, _orig in iter_stream_packets(opened.stream):
            if lt != 1 or len(frame) < 34 or frame[12:14] != b"\x08\x00":
                continue
            src, dst = frame[26:30], frame[30:34]
            if not (src[:3] == bytes([172, 20, 0]) and dst[:3] == bytes([172, 20, 0])):
                bad += 1
    finally:
        opened.close()
    return bad


def main() -> int:
    reg = json.loads(REG.read_text(encoding="utf-8"))
    if sha(Path(__file__)) != reg["scripts"]["scoring"]["sha256"]:
        raise SystemExit("scoring script differs from the registered version")
    pcap = SESSION / reg["capture_file"]
    rows = dns_queries_deduped_from_capture(str(pcap), ports=PORTS)
    ordinary = [r["features"]["entropy_bits"] for r in rows if "-" in r["name"].split(".")[0]]
    generated = [r["features"]["entropy_bits"] for r in rows if "-" not in r["name"].split(".")[0]]
    c1_count = len(rows)
    c1 = c1_count >= 0.95 * (2 * SENT_PER_ARM)
    median_b = statistics.median(ordinary) if ordinary else None
    median_g = statistics.median(generated) if generated else None
    c2 = (median_b is not None and median_g is not None and median_g - median_b >= 0.5)
    bad = out_of_scope_frames(pcap)
    c3 = bad == 0
    result = {
        "registration": reg["registration_id"],
        "capture": reg["capture_file"],
        "dns_queries_parsed": c1_count,
        "arm_B_queries_parsed": len(ordinary),
        "arm_G_queries_parsed": len(generated),
        "median_entropy_B": median_b,
        "median_entropy_G": median_g,
        "out_of_scope_frames": bad,
        "C1_capture_completeness_passed": c1,
        "C2_entropy_separation_passed": c2,
        "C3_scope_passed": c3,
        "primary_criterion": "C2",
        "primary_passed": c2,
        "research_only": True,
        "promotion_eligible": False,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "dns-sim-v1-result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
