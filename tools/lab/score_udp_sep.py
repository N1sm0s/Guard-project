"""Score both arms of the port-vs-reply-size separation capture (research only). Pre-registered: lab-udp-port-size-separation-20261206.

Steps (run only after the capture has finished and its journal entry exists):
1. Split the pcapng by UDP port: arm A = port 5300, arm B = port 5400 (either direction), into classic pcap files.
2. Build the label rule from the udp-sep journal entry: benign, udp, 172.20.0.5 -> 172.20.0.10, window start-5 s .. end+5 s.
3. Ingest each arm into its own shard (role dev, window 3600 s, feature_version 10).
4. Retrain the registered boosting candidate exactly as tools/lab/score_udp_heldout_v2.py does and check the threshold.
5. Count UDP flows flagged per arm, with Wilson 95 % upper bound. Write the result JSON.
"""
import calendar
import hashlib
import json
import struct
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402
import train_lab_candidate_v4 as v4  # noqa: E402
from integrityguard import stream_ingest as si  # noqa: E402
from integrityguard.stream_ingest import ingest_capture  # noqa: E402

REGISTERED_THRESHOLD = 0.04260282784952268
SESSION = ROOT / "outputs/lab/session"
SHARDS = ROOT / "outputs/lab/shards"
OUT = ROOT / "outputs/lab/candidates/boost-udp-sep-v1"
UDP_COL = 5
ARMS = {"A": 5300, "B": 5400}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def udp_ports(frame: bytes, linktype: int):
    if linktype != 1 or len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != 17:
        return None
    ihl = (frame[14] & 0x0F) * 4
    off = 14 + ihl
    if len(frame) < off + 4:
        return None
    return int.from_bytes(frame[off:off + 2], "big"), int.from_bytes(frame[off + 2:off + 4], "big")


def split_by_port(pcapng: Path) -> dict:
    counts, writers, linktype0 = {}, {}, None
    outs = {arm: SESSION / f"{pcapng.stem}-arm{arm}-port{port}.pcap" for arm, port in ARMS.items()}
    files = {}
    o = si.open_capture_source(str(pcapng), timeout=60)
    try:
        for ts, lt, frame, orig in si.iter_stream_packets(o.stream):
            if linktype0 is None:
                linktype0 = lt
                for arm, path in outs.items():
                    files[arm] = open(path, "wb")
                    files[arm].write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, lt))
            ports = udp_ports(frame, lt)
            if ports is None:
                continue
            for arm, port in ARMS.items():
                if port in ports:
                    sec = int(ts); usec = int(round((ts - sec) * 1e6))
                    files[arm].write(struct.pack("<IIII", sec, usec, len(frame), orig))
                    files[arm].write(frame)
                    counts[arm] = counts.get(arm, 0) + 1
                    break
    finally:
        o.close()
        for f in files.values():
            f.close()
    return {arm: {"pcap": outs[arm].name, "packets": counts.get(arm, 0)} for arm in ARMS}


def build_rule(journal_end_seconds: int, start: int) -> Path:
    rule = {"rule_id": "lab-udp-sep-20261206", "default": "exclude",
            "publisher_reference": "Operator journal udp-sep (session-log.jsonl). Pre-registration lab-udp-port-size-separation-20261206.",
            "rules": [{"label": "benign", "protocol": "udp", "ip_src": ["172.20.0.5"], "ip_dst": ["172.20.0.10"],
                       "note": "udp-sep arms A and B", "time_from": start - 5, "time_to": journal_end_seconds + 5}]}
    path = SESSION / "r2-udp-sep-rules.json"
    path.write_text(json.dumps(rule, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def journal_entry(scenario: str, pcap_name: str) -> dict:
    for line in (SESSION / "session-log.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        e = json.loads(line)
        if e.get("pcapng") == pcap_name and e.get("scenario_id") == scenario:
            return e
    raise SystemExit("journal entry for the capture not found; stop")


def iso_seconds(s: str) -> int:
    return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))


def main() -> int:
    reg = json.loads((ROOT / "docs/nn-registrations/lab-udp-port-size-separation-20261206.json").read_text(encoding="utf-8"))
    if sha(Path(__file__)) != reg["scripts"]["scoring"]["sha256"]:
        raise SystemExit("scoring script differs from the registered version")
    pcapng_name = reg["capture_file"]
    pcapng = SESSION / pcapng_name
    entry = journal_entry("udp-sep", pcapng_name)
    parts = split_by_port(pcapng)
    rule_path = build_rule(iso_seconds(entry["end_utc"]), iso_seconds(entry["start_utc"]))

    shard_info = {}
    for arm, info in parts.items():
        sid = f"real-udp-sep-{arm.lower()}-w3600"
        m = ingest_capture(source=str(SESSION / info["pcap"]), source_id=sid, role="dev",
                           label_rule_path=rule_path, out_dir=SHARDS, window_seconds=3600.0,
                           feature_version=10, metadata={"arm": arm, "registration": reg["registration_id"]})
        shard_info[arm] = {"shard": sid, "counts": m.get("counts")}

    xs, ys = [], []
    for sid in v4.ATTACK_SHARDS + v4.BACKGROUND_TRAIN:
        x, y = v4.load(sid)
        xs.append(x); ys.append(y)
    clf = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31,
                                         class_weight="balanced", random_state=loco.SEED)
    clf.fit(np.concatenate(xs), np.concatenate(ys))
    x_cal, _ = v4.load(v4.CALIBRATION)
    threshold = float(np.quantile(clf.predict_proba(x_cal)[:, 1], 1 - 0.0025))
    if abs(threshold - REGISTERED_THRESHOLD) > 1e-12:
        raise SystemExit(f"threshold {threshold!r} differs from the registered {REGISTERED_THRESHOLD!r}; stop")

    result = {"kind": "boost_udp_sep_result", "research_only": True, "promotion_eligible": False,
              "threshold": threshold, "pcapng": pcapng_name, "arms": {}}
    for arm, info in shard_info.items():
        d = np.load(SHARDS / f"{info['shard']}.npz")
        raw, y = d["x"], d["y"]
        if int(y.sum()) != 0:
            raise SystemExit(f"arm {arm} has attack-labelled flows; stop")
        flag = clf.predict_proba(raw[:, loco.KEEP])[:, 1] >= threshold
        udp = raw[:, UDP_COL] > 0.5
        n = int(udp.sum()); f = int(flag[udp].sum())
        result["arms"][arm] = {"shard": info["shard"], "udp_flows": n, "udp_flagged": f,
                               "wilson95_upper": loco.wilson(f, n)[1] if n else None,
                               "port": ARMS[arm], "split_packets": parts[arm]["packets"]}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "boost-udp-sep-v1-result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
