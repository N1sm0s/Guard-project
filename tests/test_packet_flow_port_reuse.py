"""A reused client port must start a new TCP flow once the previous one closed (FIN or RST).

Regression for benign-14 (06.12.2026): two SSH connections used client port 60417 and were merged into one
flow record (1124 packets, 75 s). Aggregation keyed flows on the 5-tuple only.
"""
from __future__ import annotations

import struct

from integrityguard import network_packet_flows as npf

A, B = "172.20.0.1", "172.20.0.10"


def _ip(addr):
    return bytes(int(x) for x in addr.split("."))


def _frame(src, dst, sport, dport, flags):
    l4 = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 1024, 0, 0)
    total = 20 + len(l4)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0, _ip(src), _ip(dst))
    return b"\x00" * 12 + b"\x08\x00" + ip + l4


def _connection(t0, sport, closer_flags):
    """SYN, SYN-ACK, ACK, data, then close with the given flags from the originator."""
    return [
        (t0 + 0.0, _frame(A, B, sport, 22, 0x02)),
        (t0 + 0.1, _frame(B, A, 22, sport, 0x12)),
        (t0 + 0.2, _frame(A, B, sport, 22, 0x10)),
        (t0 + 0.3, _frame(B, A, 22, sport, 0x18)),
        (t0 + 0.4, _frame(A, B, sport, 22, closer_flags)),
    ]


def _aggregate(packets):
    return npf.aggregate_packets(lambda: iter([(ts, 1, frame, len(frame)) for ts, frame in packets]),
                                 capture_end_timestamp=1000.0 + 600.0)


def test_reused_port_after_rst_is_two_flows():
    first = _connection(1000.0, 60417, 0x14)   # RST closes the first connection
    second = _connection(1010.0, 60417, 0x14)  # same client port, new connection
    result = _aggregate(first + second)
    tcp = [f for f in result["flows"] if f["protocol"] == "tcp"]
    assert len(tcp) == 2
    assert [f["total_packets"] for f in tcp] == [5, 5]
    assert all(f["complete"] for f in tcp)


def test_reused_port_after_fin_is_two_flows():
    first = _connection(1000.0, 60417, 0x11)   # FIN closes the first connection
    second = _connection(1010.0, 60417, 0x11)
    result = _aggregate(first + second)
    tcp = [f for f in result["flows"] if f["protocol"] == "tcp"]
    assert len(tcp) == 2
    assert all(f["complete"] for f in tcp)


def test_syn_retransmission_on_open_flow_stays_one_flow():
    packets = [
        (1000.0, _frame(A, B, 40000, 80, 0x02)),
        (1001.0, _frame(A, B, 40000, 80, 0x02)),  # retransmitted SYN, connection still open
        (1001.1, _frame(B, A, 80, 40000, 0x12)),
        (1001.2, _frame(A, B, 40000, 80, 0x10)),
        (1001.3, _frame(A, B, 40000, 80, 0x11)),
    ]
    result = _aggregate(packets)
    tcp = [f for f in result["flows"] if f["protocol"] == "tcp"]
    assert len(tcp) == 1
    assert tcp[0]["total_packets"] == 5
