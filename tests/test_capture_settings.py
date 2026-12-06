"""Capture settings recorded with each segment, so the NIC comparison can be checked against them."""
import unittest

from integrityguard import pktmon_capture as pc
from integrityguard import nic_counters as nc


class CaptureSettingsTests(unittest.TestCase):
    def test_settings_record_scope_flags_and_size(self):
        settings = pc.capture_settings("nics")
        self.assertEqual(settings["comp"], "nics")
        self.assertEqual(settings["flags"], pc.CAPTURE_FLAGS)
        self.assertEqual(settings["pkt_size"], pc.CAPTURE_PKT_SIZE)
        self.assertEqual(settings["file_size_mb"], pc._ETL_LIMIT_MB)

    def test_nic_comparison_follows_the_recorded_scope(self):
        self.assertTrue(nc.nic_comparable(pc.capture_settings("nics")["comp"]))
        self.assertFalse(nc.nic_comparable(pc.capture_settings("all")["comp"]))


if __name__ == "__main__":
    unittest.main()
