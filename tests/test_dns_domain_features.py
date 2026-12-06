import math
import struct

from integrityguard.dns_domain_features import (
    dns_query_name_from_frame,
    domain_features,
    parse_dns_question_name,
)


def _dns_query(labels, qtype=1, flags=0x0100):
    header = struct.pack(">HHHHHH", 0x1234, flags, 1, 0, 0, 0)
    body = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in labels) + b"\x00"
    return header + body + struct.pack(">HH", qtype, 1)


def _ethernet_ipv4_udp(payload, dst_port=53):
    eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"
    ip = bytearray(20)
    ip[0] = 0x45
    ip[9] = 17  # UDP
    udp = struct.pack(">HHHH", 40000, dst_port, 8 + len(payload), 0)
    return eth + bytes(ip) + udp + payload


def test_parse_dns_question_name_reads_labels():
    payload = _dns_query(["xj3k9sd", "example", "com"])
    assert parse_dns_question_name(payload) == "xj3k9sd.example.com"


def test_parse_dns_question_name_lowercases_and_handles_response_flags():
    payload = _dns_query(["ExAmple", "ORG"], flags=0x8180)
    assert parse_dns_question_name(payload) == "example.org"


def test_parse_dns_question_name_rejects_truncated_message():
    payload = _dns_query(["example", "com"])
    assert parse_dns_question_name(payload[:15]) is None


def test_parse_dns_question_name_rejects_compression_pointer_in_question():
    header = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    assert parse_dns_question_name(header + b"\xc0\x0c" + struct.pack(">HH", 1, 1)) is None


def test_parse_dns_question_name_rejects_no_questions():
    header = struct.pack(">HHHHHH", 1, 0x0100, 0, 0, 0, 0)
    assert parse_dns_question_name(header) is None


def test_dns_query_name_from_frame_reads_udp_port_53_only():
    frame = _ethernet_ipv4_udp(_dns_query(["example", "com"]))
    assert dns_query_name_from_frame(frame, 1) == "example.com"
    other = _ethernet_ipv4_udp(_dns_query(["example", "com"]), dst_port=5300)
    assert dns_query_name_from_frame(other, 1) is None
    assert dns_query_name_from_frame(frame, 101) is None  # not Ethernet linktype


def _classic_pcap(path, frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for sec, frame in frames:
        out += struct.pack("<IIII", sec, 0, len(frame), len(frame)) + frame
    path.write_bytes(out)


def test_dns_queries_from_capture_reads_names_with_timestamps(tmp_path):
    from integrityguard.dns_domain_features import dns_queries_from_capture
    capture = tmp_path / "dns.pcap"
    _classic_pcap(capture, [
        (100, _ethernet_ipv4_udp(_dns_query(["xj3k9sd", "example", "com"]))),
        (101, _ethernet_ipv4_udp(_dns_query(["example", "org"]), dst_port=5300)),  # not DNS
        (102, _ethernet_ipv4_udp(_dns_query(["google", "com"]))),
    ])
    rows = dns_queries_from_capture(str(capture))
    assert [r["name"] for r in rows] == ["xj3k9sd.example.com", "google.com"]
    assert rows[0]["ts"] == 100.0
    assert rows[0]["features"]["length"] == 7


def test_dns_query_name_from_frame_accepts_extra_lab_port():
    frame = _ethernet_ipv4_udp(_dns_query(["xj3k9sd", "example", "com"]), dst_port=5353)
    assert dns_query_name_from_frame(frame, 1) is None  # default: port 53 only
    assert dns_query_name_from_frame(frame, 1, ports=(53, 5353)) == "xj3k9sd.example.com"


def test_dns_queries_from_capture_accepts_ports(tmp_path):
    from integrityguard.dns_domain_features import dns_queries_from_capture
    capture = tmp_path / "dns5353.pcap"
    _classic_pcap(capture, [(7, _ethernet_ipv4_udp(_dns_query(["abc", "example", "com"]), dst_port=5353))])
    assert dns_queries_from_capture(str(capture)) == []
    rows = dns_queries_from_capture(str(capture), ports=(53, 5353))
    assert [r["name"] for r in rows] == ["abc.example.com"]


def test_domain_features_sld_uses_label_before_tld():
    from integrityguard.dns_domain_features import domain_features_sld
    features = domain_features_sld("xj3k9sd.example.com")
    assert features["sld"] == "example"
    assert features["length"] == 7


def test_domain_features_sld_normalized_entropy_bounds():
    from integrityguard.dns_domain_features import domain_features_sld
    assert domain_features_sld("aaaa.com")["entropy_norm"] == 0.0
    assert math.isclose(domain_features_sld("abcd.com")["entropy_norm"], 1.0, rel_tol=1e-6)


def test_domain_features_sld_single_label_and_empty():
    from integrityguard.dns_domain_features import domain_features_sld
    assert domain_features_sld("localhost")["sld"] == "localhost"
    empty = domain_features_sld("")
    assert empty == {"sld": "", "length": 0, "entropy_norm": 0.0}


def test_domain_features_entropy_and_ratios():
    features = domain_features("abcd.example.com")
    assert math.isclose(features["entropy_bits"], 2.0, rel_tol=1e-9)  # "abcd": 4 distinct equiprobable symbols
    assert features["length"] == 4
    assert features["digit_ratio"] == 0.0


def test_domain_features_generated_looking_label_scores_higher_than_word():
    word = domain_features("google.com")
    generated = domain_features("xj3k9sd2qz7.com")
    assert generated["digit_ratio"] > word["digit_ratio"]
    assert generated["letter_digit_transitions"] > word["letter_digit_transitions"]
    assert generated["longest_consonant_run"] >= word["longest_consonant_run"]


def test_domain_features_zero_on_empty_name():
    features = domain_features("")
    assert features["length"] == 0
    assert features["entropy_bits"] == 0.0


from integrityguard.dns_domain_features import dedupe_dns_copies  # noqa: E402


def test_copies_with_same_id_and_name_within_window_are_dropped():
    rows = [(10.000000, b"\x12\x34", "harbor-cloud.net"),
            (10.000020, b"\x12\x34", "harbor-cloud.net"),
            (10.000050, b"\x12\x34", "harbor-cloud.net")]
    out = dedupe_dns_copies(rows)
    assert [r["ts"] for r in out] == [10.000000]


def test_same_name_two_seconds_later_is_a_new_query():
    rows = [(10.0, b"\x12\x34", "a-b.com"), (12.0, b"\x12\x34", "a-b.com")]
    assert len(dedupe_dns_copies(rows)) == 2


def test_different_ids_are_different_queries():
    rows = [(10.0, b"\x00\x01", "a-b.com"), (10.00001, b"\x00\x02", "a-b.com")]
    assert len(dedupe_dns_copies(rows)) == 2
