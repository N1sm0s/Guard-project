"""Regression: ingest_fresh_segment.py printed {"ok": false} but still exited 0, hiding failures."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "lab" / "ingest_fresh_segment.py"


class IngestExitCodeTests(unittest.TestCase):
    def test_failed_ingest_exits_non_zero_and_keeps_the_pcapng(self):
        with tempfile.TemporaryDirectory() as temp:
            pcap = Path(temp) / "seg-broken.pcapng"
            pcap.write_bytes(b"not a capture")
            result = subprocess.run([sys.executable, str(SCRIPT), str(pcap)],
                                    capture_output=True, text=True, timeout=300)
            self.assertIn('"ok": false', result.stdout)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(pcap.exists(), "a failed ingest must keep the pcapng for inspection")


if __name__ == "__main__":
    unittest.main()
