"""Used-holdout registry: an experiment cannot be registered on a capture already used for evaluation."""
from __future__ import annotations

import unittest

from integrityguard import holdout_registry as hr


class HoldoutRegistryTests(unittest.TestCase):
    def test_used_capture_is_refused(self):
        with self.assertRaises(hr.HoldoutUsedError):
            hr.assert_not_used("sme11-win7ad1")

    def test_unused_capture_is_accepted(self):
        hr.assert_not_used("fresh-host-unlabelled-shards")

    def test_used_list_is_loaded_from_repository_file(self):
        used = hr.used_holdouts()
        self.assertIn("sme11-win7ad1", used)
        self.assertIn("iot23-43-1", used)
        self.assertTrue(all("reason" in entry for entry in used.values()))


if __name__ == "__main__":
    unittest.main()
