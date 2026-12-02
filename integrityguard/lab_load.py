"""Plan and guard for a controlled lab load test.

Scope is fixed by CLAUDE.md: lab traffic only inside 172.20.0.0/24. This module only validates
targets and builds the plan. Sending is done by tools/lab/controlled_load_test.py, and only with
an explicit --confirm from the user.
"""
from __future__ import annotations

import ipaddress

LAB_SUBNET = ipaddress.ip_network("172.20.0.0/24")
MAX_RATE_PPS = 1000
MAX_SECONDS = 300


def validate_target(address: str) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError as error:
        raise ValueError(f"not an IPv4 address: {address!r}") from error
    if ip not in LAB_SUBNET:
        raise ValueError(f"{ip} is outside the lab subnet {LAB_SUBNET}")
    return ip


def build_plan(address: str, rate_pps: int, seconds: int) -> dict:
    ip = validate_target(address)
    if not 1 <= rate_pps <= MAX_RATE_PPS:
        raise ValueError(f"rate must be 1..{MAX_RATE_PPS} packets per second")
    if not 1 <= seconds <= MAX_SECONDS:
        raise ValueError(f"duration must be 1..{MAX_SECONDS} seconds")
    return {
        "target": str(ip),
        "rate_pps": rate_pps,
        "seconds": seconds,
        "total_packets": rate_pps * seconds,
        "scope": f"lab subnet {LAB_SUBNET} only",
        "sent": False,
    }
