"""Controlled lab load plan: guarded by the lab subnet and by explicit confirmation. Nothing is sent here."""
from __future__ import annotations

import unittest

from integrityguard import lab_load


class LabLoadGuardTests(unittest.TestCase):
    def test_target_inside_lab_subnet_is_accepted(self):
        self.assertEqual(str(lab_load.validate_target("172.20.0.15")), "172.20.0.15")

    def test_target_outside_lab_subnet_is_rejected(self):
        for address in ("172.20.1.5", "192.168.1.10", "8.8.8.8", "127.0.0.1"):
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    lab_load.validate_target(address)

    def test_malformed_target_is_rejected(self):
        with self.assertRaises(ValueError):
            lab_load.validate_target("not-an-ip")

    def test_plan_limits_rate_and_duration(self):
        plan = lab_load.build_plan("172.20.0.15", rate_pps=100, seconds=60)
        self.assertEqual(plan["total_packets"], 6000)
        with self.assertRaises(ValueError):
            lab_load.build_plan("172.20.0.15", rate_pps=5000, seconds=60)
        with self.assertRaises(ValueError):
            lab_load.build_plan("172.20.0.15", rate_pps=100, seconds=3600)

    def test_plan_is_marked_not_sent(self):
        plan = lab_load.build_plan("172.20.0.15", rate_pps=10, seconds=5)
        self.assertFalse(plan["sent"])
        self.assertIn("172.20.0.0/24", plan["scope"])


if __name__ == "__main__":
    unittest.main()
