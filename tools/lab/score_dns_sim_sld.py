"""Secondary SLD analysis of the DNS simulation (pre-registered: lab-dns-sim-sld-secondary-20261206). Research only.

Reads the dns-sim capture named in the journal (scenario_id dns-sim, pcapng field), extracts DNS queries
on ports 53 and 5354, and computes the median normalized entropy of the second-level label per arm.
Arm split by construction: ordinary names have a hyphen in the second-level label (arm B), generated names do not (arm G).
Writes outputs/lab/candidates/dns-sim-sld-v1/dns-sim-sld-v1-result.json.
"""
import hashlib
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT)]
from integrityguard.dns_domain_features import dns_queries_deduped_from_capture, domain_features_sld  # noqa: E402

REG = ROOT / "docs/nn-registrations/lab-dns-sim-sld-secondary-20261206.json"
SESSION = ROOT / "outputs/lab/session"
OUT = ROOT / "outputs/lab/candidates/dns-sim-sld-v1"
PORTS = (53, 5354)
SENT_PER_ARM = 300
S1_MIN_GAP = 0.15


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dns_sim_capture() -> str:
    """Latest dns-sim journal entry that names a pcapng."""
    found = None
    for line in (SESSION / "session-log.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if entry.get("scenario_id") == "dns-sim" and entry.get("pcapng"):
            found = entry["pcapng"]
    if not found:
        raise SystemExit("no dns-sim journal entry with a capture; stop")
    return found


def main() -> int:
    reg = json.loads(REG.read_text(encoding="utf-8"))
    expected = reg.get("scoring", {}).get("sha256")
    if expected and sha(Path(__file__)) != expected:
        raise SystemExit("scoring script differs from the registered version")
    capture = SESSION / dns_sim_capture()
    rows = dns_queries_deduped_from_capture(str(capture), ports=PORTS)
    arm_b = [domain_features_sld(r["name"])["entropy_norm"] for r in rows if "-" in r["name"].split(".")[-2]]
    arm_g = [domain_features_sld(r["name"])["entropy_norm"] for r in rows if "-" not in r["name"].split(".")[-2]]
    s2_passed = len(rows) >= 0.95 * (2 * SENT_PER_ARM)
    if arm_b and arm_g:
        med_b, med_g = statistics.median(arm_b), statistics.median(arm_g)
        gap = med_g - med_b
    else:
        med_b = med_g = gap = None
    s1_passed = gap is not None and gap >= S1_MIN_GAP
    result = {
        "registration": reg["registration_id"],
        "capture": capture.name,
        "dns_queries_parsed": len(rows),
        "arm_B_parsed": len(arm_b),
        "arm_G_parsed": len(arm_g),
        "median_entropy_norm_B": med_b,
        "median_entropy_norm_G": med_g,
        "gap_G_minus_B": None if gap is None else round(gap, 6),
        "S1_entropy_separation_passed": s1_passed,
        "S2_parsed_queries_passed": s2_passed,
        "research_only": True,
        "promotion_eligible": False,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "dns-sim-sld-v1-result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
