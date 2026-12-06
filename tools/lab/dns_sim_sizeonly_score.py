"""DNS simulation: size-only model on ordinary-name and generated-name flows (research-only).

Pre-registered: docs/nn-registrations/lab-dns-sim-sizeonly-20261206.json.
Steps: check the capture hash; build flows from the capture with the ingest path (all unlabeled); read the DNS
queries (port 5354); match flows and queries one to one in time order; check the counts, the name patterns and the
timing; train the six-size-feature model on background and all attack families; threshold from calibration
background; report the flagged rates of arm B (ordinary names, criterion D1) and arm G (generated names, descriptive).
Nothing is promoted and nothing is loaded by the application.

Usage: python tools/lab/dns_sim_sizeonly_score.py --registration docs/nn-registrations/lab-dns-sim-sizeonly-20261206.json
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402
import family_holdout_score as fh  # noqa: E402
from train_lab_candidate_v4 import BACKGROUND_TRAIN, CALIBRATION  # noqa: E402
from integrityguard.stream_ingest import ingest_capture  # noqa: E402
from integrityguard.dns_domain_features import dns_queries_from_capture  # noqa: E402

CAPTURE = ROOT / "outputs" / "lab" / "session" / "dns-sim-20261206T170745Z.pcapng"
CAPTURE_SHA256 = "52cabf25bbc5cb860fb6c64c306269c52e9fff8f6608ebf51b132c8b93471cac"
CLIENT = ROOT / "tools" / "lab" / "dns_sim_client.py"
OUT = ROOT / "outputs" / "lab" / "candidates" / "dns-sim-sizeonly-v1"
PORT = 5354
PER_ARM = 300
SIZE_RAW = [1, 2, 3, 8, 9, 12]
MAX_TIME_OFFSET_S = 2.0
B_RE = re.compile(r"^([a-z]+)-([a-z]+)\.(com|net)$")
G_RE = re.compile(r"^[a-z]{8,16}\.(com|net)$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def client_words() -> set:
    tree = ast.parse(CLIENT.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "WORDS" for t in node.targets):
            return set(ast.literal_eval(node.value))
    raise SystemExit("WORDS list not found in dns_sim_client.py")


def stop(msg: str):
    raise SystemExit("stop: " + msg)


def query_rows(path: str) -> list:
    """(ts, DNS ID, name) for every packet to UDP port PORT that parses as a DNS question (queries only)."""
    from integrityguard.stream_ingest import iter_stream_packets, open_capture_source
    from integrityguard.dns_domain_features import dns_query_name_from_frame

    rows = []
    opened = open_capture_source(path, timeout=60.0)
    try:
        for ts, linktype, frame, _orig in iter_stream_packets(opened.stream):
            name = dns_query_name_from_frame(frame, linktype, ports=(PORT,))
            if name is None:
                continue
            udp = 14 + (frame[14] & 0x0F) * 4
            rows.append((float(ts), bytes(frame[udp + 8:udp + 10]), name))
    finally:
        opened.close()
    return rows


def dedup_queries(rows: list) -> list:
    """Drop copies of the same query (library rule: same DNS ID and name within 0.5 s of the last kept copy)."""
    from integrityguard.dns_domain_features import dedupe_dns_copies
    return dedupe_dns_copies(rows)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registration", type=Path, required=True)
    args = parser.parse_args(argv)
    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("status") != "preregistered_design_not_run":
        stop("registration status is not the registered pre-run state")
    if sha256_file(Path(__file__)) != reg.get("script_sha256"):
        stop("script differs from the registered version")
    if sha256_file(CAPTURE) != CAPTURE_SHA256:
        stop("capture hash differs from the registration")
    if OUT.exists():
        stop(f"{OUT} exists; refusing to overwrite evidence")
    OUT.mkdir(parents=True)

    rule = OUT / "unlabeled-rule.json"
    rule.write_text(json.dumps({"rule_id": "lab-dns-sim-sizeonly-unlabeled-20261206",
                                "publisher_reference": "lab-dns-sim-sizeonly-20261206: all flows unlabeled; arms are assigned by query order",
                                "default": "unlabeled", "rules": []}), encoding="utf-8")
    first_seen = []
    ingest_capture(source=str(CAPTURE), source_id="dns-sim-20261206", role="dev", label_rule_path=rule,
                   out_dir=OUT / "shards", expected_sha256=CAPTURE_SHA256, window_seconds=10.0,
                   dedupe_same_timestamp=False, feature_version=10,
                   on_kept_flow=lambda flow, index: first_seen.append(float(flow["first_seen"])))
    shard = np.load(OUT / "shards" / "dns-sim-20261206.npz")
    x = shard["x"].astype(float)
    if len(x) != 2 * PER_ARM:
        stop(f"flow count {len(x)} != {2 * PER_ARM}")

    queries = dedup_queries(query_rows(str(CAPTURE)))
    if len(queries) != 2 * PER_ARM:
        stop(f"query count {len(queries)} != {2 * PER_ARM}")
    order = np.argsort(first_seen, kind="stable")
    x = x[order]
    times = np.array(first_seen)[order]
    query_ts = np.array([q["ts"] for q in queries])
    offsets = np.abs(times - query_ts)
    if offsets.max() > MAX_TIME_OFFSET_S:
        stop(f"flow and query times differ by up to {offsets.max():.2f} s (limit {MAX_TIME_OFFSET_S} s)")

    words = client_words()
    names = [q["name"] for q in queries]
    b_names, g_names = names[:PER_ARM], names[PER_ARM:]
    b_ok = all((m := B_RE.match(n)) and m.group(1) in words and m.group(2) in words for n in b_names)
    g_ok = all(G_RE.match(n) for n in g_names)
    if not (b_ok and g_ok):
        stop("name patterns do not match arm B (fixed words) and arm G (generated)")

    def load(sid):
        x_, y_ = fh.load(sid)
        return x_, y_

    size_keep = [i for i, raw in enumerate(loco.KEEP) if raw in SIZE_RAW]
    bg = [load(s) for s in BACKGROUND_TRAIN]
    atk = [load(s) for shards in fh.FAMILIES.values() for s in shards]
    tr = bg + atk
    train_x = np.concatenate([x_[:, size_keep] for x_, _ in tr])
    train_y = np.concatenate([y_ for _, y_ in tr])
    clf = fh.fit(train_x, train_y)
    cal_x, _ = load(CALIBRATION)
    thr = float(np.quantile(clf.predict_proba(cal_x[:, size_keep])[:, 1], 0.9975))

    flagged = clf.predict_proba(x[:, SIZE_RAW])[:, 1] >= thr
    b_flag, g_flag = int(flagged[:PER_ARM].sum()), int(flagged[PER_ARM:].sum())
    b_lo, b_up = loco.wilson(b_flag, PER_ARM)
    g_lo, g_up = loco.wilson(g_flag, PER_ARM)
    d1 = b_up <= 0.01
    result = {"registration_sha256": sha256_file(args.registration), "script_sha256": sha256_file(Path(__file__)),
              "threshold": thr, "max_time_offset_s": float(offsets.max()), "median_time_offset_s": float(np.median(offsets)),
              "arm_B_ordinary": {"flows": PER_ARM, "flagged": b_flag, "rate": b_flag / PER_ARM,
                                 "wilson95": [b_lo, b_up]},
              "arm_G_generated": {"flows": PER_ARM, "flagged": g_flag, "rate": g_flag / PER_ARM,
                                  "wilson95": [g_lo, g_up], "descriptive": True},
              "D1_pass": d1, "decision": "pass" if d1 else "fail"}
    (OUT / "dns-sim-sizeonly-v1-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("threshold", "arm_B_ordinary", "arm_G_generated", "decision")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
