"""NIC-level comparison for the Pktmon sensor.

The physical NIC counter is the denominator: it counts the packets that reached the adapter during
the capture window. The sensor writes and parses a subset of them. The difference is the packets
that did not reach the sensor's output (sensor-side or capture-side loss). Only the difference
between two snapshots is used, so a counter that started earlier does not affect the result.
"""
from __future__ import annotations

import json
from pathlib import Path

# Physical adapter used as the denominator (seen in the real counters snapshot of 02.12.2026).
DEFAULT_NIC_COMPONENT = "Intel(R) Ethernet Controller (3) I225-V"


def load_counters(path: str | Path) -> list:
    """`pktmon counters --json` writes UTF-16 on Windows; UTF-8 is accepted too."""
    raw = Path(path).read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw.decode("utf-8-sig")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("utf-16")
    return json.loads(text)


def component_packets(snapshot: list, component: str) -> int | None:
    """Inbound + outbound packets of the component's first counter (its lowest layer, closest to the wire)."""
    for group in snapshot or []:
        for comp in group.get("Components", []):
            if comp.get("Name") != component:
                continue
            counters = comp.get("Counters") or []
            if not counters:
                return None
            first = counters[0]
            inbound = int((first.get("Inbound") or {}).get("Packets", 0))
            outbound = int((first.get("Outbound") or {}).get("Packets", 0))
            return inbound + outbound
    return None


def nic_delta(before: list | None, after: list | None, component: str) -> dict | None:
    if before is None or after is None:
        return None
    start = component_packets(before, component)
    end = component_packets(after, component)
    if start is None or end is None:
        return {"component": component, "packets": None, "valid": False}
    if end < start:  # counter reset or session restarted: the difference is meaningless
        return {"component": component, "packets": None, "valid": False}
    return {"component": component, "packets": end - start, "valid": True}


def nic_comparable(scope: str) -> bool:
    """The NIC counter matches the ETL only when the capture used the NIC component alone.

    With other components ("all", which adds the lab switch and VMs), the ETL holds packets the NIC
    counter does not count, so the difference would not be a loss on the NIC path.
    """
    return scope == "nics"


def sensor_loss(nic_packets: int | None, written_packets: int, comparable: bool = True) -> dict:
    """Packets seen by the NIC but not written by the sensor. Denominator is the NIC count.

    Invalid (no ratio) when there is no valid NIC delta, when the capture scope is not comparable, or when
    the sensor wrote more packets than the NIC counted: a negative 'loss' means the two sources do not
    describe the same traffic, so it is not reported as a number.
    """
    base = {"denominator": "nic_packets", "nic_packets": nic_packets, "written_packets": written_packets}
    if nic_packets is None or nic_packets <= 0:
        return {**base, "valid": False, "unaccounted_packets": None, "unaccounted_ratio": None,
                "note": "не вычислено: нет валидной дельты NIC-счётчика"}
    if not comparable:
        return {**base, "valid": False, "unaccounted_packets": None, "unaccounted_ratio": None,
                "note": "не вычислено: область захвата не сопоставима с NIC-счётчиком"}
    if written_packets > nic_packets:
        return {**base, "valid": False, "unaccounted_packets": None, "unaccounted_ratio": None,
                "note": "не вычислено: сенсор записал больше пакетов, чем насчитал NIC; источники не совпадают"}
    unaccounted = nic_packets - written_packets
    return {**base, "valid": True, "unaccounted_packets": unaccounted, "unaccounted_ratio": unaccounted / nic_packets,
            "note": "NIC-уровень; не равно строгому счётчику потерь pktmon"}
