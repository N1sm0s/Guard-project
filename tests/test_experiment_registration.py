"""An experiment registration cannot name a capture that was already used for evaluation."""
import json
import tempfile
import unittest
from pathlib import Path

from integrityguard import experiment_registration as er
from integrityguard.holdout_registry import HoldoutUsedError


class ExperimentRegistrationTests(unittest.TestCase):
    def test_registration_with_used_capture_is_refused_and_not_written(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "reg.json"
            with self.assertRaises(HoldoutUsedError):
                er.register(out, "exp-1", ["fresh-host-unlabelled-shards", "sme11-win7ad1"])
            self.assertFalse(out.exists())

    def test_registration_with_unused_captures_is_written(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "reg.json"
            er.register(out, "exp-2", ["fresh-host-unlabelled-shards"])
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["experiment_id"], "exp-2")
            self.assertEqual(data["captures"], ["fresh-host-unlabelled-shards"])
            self.assertEqual(data["status"], "preregistered_before_run")

    def test_empty_capture_list_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                er.register(Path(temp) / "reg.json", "exp-3", [])


if __name__ == "__main__":
    unittest.main()
