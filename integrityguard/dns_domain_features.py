"""DNS question names and string features for domain-generation (DGA) research.

Pure functions, no model and no verdict: they read the query name from a captured DNS query
and describe its shape. Used as inputs for a later, separately validated detector.
"""
import math
import struct

_VOWELS = set("aeiou")


def parse_dns_question_name(payload: bytes):
    """Return the first question name of a DNS message as a lowercase dotted string, or None.

    Compression pointers in the question name and any malformed or truncated message return None.
    """
    if not payload or len(payload) < 12:
        return None
    qdcount = struct.unpack(">H", payload[4:6])[0]
    if qdcount == 0:
        return None
    offset = 12
    labels = []
    total = 0
    while True:
        if offset >= len(payload):
            return None
        length = payload[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 or length > 63:
            return None
        end = offset + 1 + length
        if end > len(payload):
            return None
        try:
            label = payload[offset + 1:end].decode("ascii")
        except UnicodeDecodeError:
            return None
        labels.append(label)
        total += length + 1
        if total > 253:
            return None
        offset = end
    if not labels or offset + 4 > len(payload):
        return None
    return ".".join(labels).lower()


def dns_query_name_from_frame(frame: bytes, linktype: int, ports=(53,)):
    """Query name of a DNS query (UDP destination port in `ports`) in an Ethernet/IPv4 frame, else None.

    Port 53 is the default. Lab simulations use 5353 because the victim cannot bind 53 without a password.
    """
    if linktype != 1 or frame is None or len(frame) < 42:
        return None
    if frame[12:14] != b"\x08\x00" or frame[23] != 17:
        return None
    ihl = (frame[14] & 0x0F) * 4
    udp = 14 + ihl
    if len(frame) < udp + 8:
        return None
    dst_port = int.from_bytes(frame[udp + 2:udp + 4], "big")
    if dst_port not in ports:
        return None
    return parse_dns_question_name(frame[udp + 8:])


def dns_queries_from_capture(path: str, ports=(53,)) -> list:
    """Read every DNS query in a pcap/pcapng file. Read-only: the capture is not changed.

    Returns [{"ts": float, "name": str, "features": dict}, ...] in capture order.
    """
    from .stream_ingest import iter_stream_packets, open_capture_source

    rows = []
    opened = open_capture_source(path, timeout=60.0)
    try:
        for ts, linktype, frame, _orig in iter_stream_packets(opened.stream):
            name = dns_query_name_from_frame(frame, linktype, ports=ports)
            if name:
                rows.append({"ts": float(ts), "name": name, "features": domain_features(name)})
    finally:
        opened.close()
    return rows


def domain_features_sld(name: str) -> dict:
    """Second-level label (the label before the TLD) and its normalized Shannon entropy.

    Secondary analysis, registered separately from the leftmost-label features in
    domain_features (which the lab DNS simulation registration scores). The TLD is taken as the
    last label; two-part public suffixes such as co.uk are not handled.
    entropy_norm = H / log2(length), where H uses character occurrence frequencies.
    """
    labels = [part for part in (name or "").lower().split(".") if part]
    sld = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
    if not sld:
        return {"sld": "", "length": 0, "entropy_norm": 0.0}
    counts = {}
    for ch in sld:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = -sum((c / len(sld)) * math.log2(c / len(sld)) for c in counts.values())
    norm = entropy / math.log2(len(sld)) if len(sld) > 1 else 0.0
    return {"sld": sld, "length": len(sld), "entropy_norm": round(norm, 6)}


def domain_features(name: str) -> dict:
    """Shape of the leftmost label of a domain name (the part a DGA generates).

    entropy_bits: Shannon entropy of the characters; digit_ratio: share of digits;
    letter_digit_transitions: changes between letter and digit runs; longest_consonant_run:
    longest run of consonant letters; length: characters in the label.
    """
    label = (name or "").split(".")[0].lower()
    if not label:
        return {"length": 0, "entropy_bits": 0.0, "digit_ratio": 0.0,
                "letter_digit_transitions": 0, "longest_consonant_run": 0}
    counts = {}
    for ch in label:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = -sum((c / len(label)) * math.log2(c / len(label)) for c in counts.values())
    digits = sum(ch.isdigit() for ch in label)
    classes = [("d" if ch.isdigit() else "a") for ch in label if ch.isdigit() or ch.isalpha()]
    transitions = sum(1 for a, b in zip(classes, classes[1:]) if a != b)
    longest = run = 0
    for ch in label:
        if ch.isalpha() and ch not in _VOWELS:
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return {
        "length": len(label),
        "entropy_bits": round(entropy, 6) if label else 0.0,
        "digit_ratio": round(digits / len(label), 6),
        "letter_digit_transitions": transitions,
        "longest_consonant_run": longest,
    }


def dedupe_dns_copies(rows, window_s: float = 0.5) -> list:
    """Remove copies of the same DNS query from (ts, dns_id, name) rows, in capture order.

    Captures hold several copies of each packet with microsecond time differences. A row is a copy when the
    same DNS ID and name were kept less than `window_s` seconds earlier; repeated queries are spaced further apart.
    """
    last, kept = {}, []
    for ts, dns_id, name in rows:
        key = (dns_id, name)
        if key in last and ts - last[key] < window_s:
            continue
        last[key] = ts
        kept.append({"ts": ts, "name": name})
    return kept


def dns_queries_deduped_from_capture(path: str, ports=(53,)) -> list:
    """Like dns_queries_from_capture, with copies of the same query removed (see dedupe_dns_copies)."""
    from .stream_ingest import iter_stream_packets, open_capture_source

    rows = []
    opened = open_capture_source(path, timeout=60.0)
    try:
        for ts, linktype, frame, _orig in iter_stream_packets(opened.stream):
            name = dns_query_name_from_frame(frame, linktype, ports=ports)
            if name:
                udp = 14 + (frame[14] & 0x0F) * 4
                rows.append((float(ts), bytes(frame[udp + 8:udp + 10]), name))
    finally:
        opened.close()
    return [{"ts": r["ts"], "name": r["name"], "features": domain_features(r["name"])}
            for r in dedupe_dns_copies(rows)]
