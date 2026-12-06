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
