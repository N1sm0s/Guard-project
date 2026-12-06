"""NIC-level comparison: packets counted by the physical NIC vs packets the sensor wrote and parsed."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from integrityguard import nic_counters as nc

NIC = "Intel(R) Ethernet Controller (3) I225-V"


def _snapshot(inbound: int, outbound: int, other: int = 999) -> list:
    return [
        {"Group": "Default Switch", "Components": [
            {"Name": "vEthernet (Default Switch)", "Id": 1,
             "Counters": [{"Name": "vmswitch.sys", "Inbound": {"Packets": other, "Bytes": 0},
                           "Outbound": {"Packets": other, "Bytes": 0}}]}]},
        {"Group": NIC, "Components": [
            {"Name": NIC, "Id": 8,
             "Counters": [{"Name": "Upper", "Inbound": {"Packets": inbound, "Bytes": 1},
                           "Outbound": {"Packets": outbound, "Bytes": 1}}]}]},
    ]


class NicCounterTests(unittest.TestCase):
    def test_reads_utf16_snapshot_as_produced_by_pktmon(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "counters.json"
            path.write_bytes(json.dumps(_snapshot(10, 5)).encode("utf-16"))
            loaded = nc.load_counters(path)
        self.assertEqual(nc.component_packets(loaded, NIC), 15)

    def test_missing_component_is_none(self):
        self.assertIsNone(nc.component_packets(_snapshot(1, 1), "no such adapter"))

    def test_delta_is_difference_of_two_snapshots(self):
        delta = nc.nic_delta(_snapshot(100, 50), _snapshot(400, 150), NIC)
        self.assertEqual(delta, {"component": NIC, "packets": 400, "valid": True})

    def test_negative_delta_marks_counter_reset_as_invalid(self):
        delta = nc.nic_delta(_snapshot(400, 150), _snapshot(10, 5), NIC)
        self.assertFalse(delta["valid"])
        self.assertIsNone(delta["packets"])

    def test_missing_snapshot_gives_no_delta(self):
        self.assertIsNone(nc.nic_delta(None, _snapshot(1, 1), NIC))

    def test_sensor_loss_compares_nic_with_written_packets(self):
        loss = nc.sensor_loss(nic_packets=1000, written_packets=990)
        self.assertEqual(loss["unaccounted_packets"], 10)
        self.assertAlmostEqual(loss["unaccounted_ratio"], 0.01)
        self.assertEqual(loss["denominator"], "nic_packets")

    def test_sensor_loss_without_nic_delta_is_not_computed(self):
        loss = nc.sensor_loss(nic_packets=None, written_packets=990)
        self.assertIsNone(loss["unaccounted_ratio"])
        self.assertIn("не вычислено", loss["note"])

    def test_written_above_nic_is_invalid_not_negative_loss(self):
        loss = nc.sensor_loss(nic_packets=1000, written_packets=1010)
        self.assertFalse(loss["valid"])
        self.assertIsNone(loss["unaccounted_ratio"])
        self.assertIn("больше", loss["note"])

    def test_valid_sensor_loss_is_marked_valid(self):
        self.assertTrue(nc.sensor_loss(nic_packets=1000, written_packets=990)["valid"])

    def test_capture_scope_other_than_nics_is_not_comparable(self):
        self.assertTrue(nc.nic_comparable("nics"))
        self.assertFalse(nc.nic_comparable("all"))

    def test_sensor_loss_not_comparable_scope_is_not_computed(self):
        loss = nc.sensor_loss(nic_packets=1000, written_packets=990, comparable=False)
        self.assertFalse(loss["valid"])
        self.assertIsNone(loss["unaccounted_ratio"])
        self.assertIn("не сопоставима", loss["note"])


if __name__ == "__main__":
    unittest.main()
