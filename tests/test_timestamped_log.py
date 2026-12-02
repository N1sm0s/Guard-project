"""app.log had no timestamps, so crashes could not be placed in time. Each line now gets one."""
from __future__ import annotations

import io
import re
import tempfile
from pathlib import Path
import unittest

from integrityguard.log_stream import TimestampedStream

STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?[+-]\d{2}:\d{2} ")


class TimestampedStreamTests(unittest.TestCase):
    def test_every_line_gets_a_timestamp_including_partial_writes(self):
        sink = io.StringIO()
        stream = TimestampedStream(sink)
        stream.write("first line\nsecond ")
        stream.write("half\n")
        stream.flush()
        lines = sink.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertRegex(line, STAMP)
        self.assertTrue(lines[0].endswith("first line"))
        self.assertTrue(lines[1].endswith("second half"))

    def test_blank_lines_are_kept_without_extra_stamps(self):
        sink = io.StringIO()
        stream = TimestampedStream(sink)
        stream.write("a\n\nb\n")
        self.assertEqual(len(sink.getvalue().splitlines()), 3)


if __name__ == "__main__":
    unittest.main()


class RotateLogTests(unittest.TestCase):
    def test_large_log_is_rotated_and_old_generations_shift(self):
        from integrityguard.log_stream import rotate_log
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "app.log"
            log.write_bytes(b"x" * 100)
            (Path(temp) / "app.log.1").write_bytes(b"older")
            rotate_log(log, max_bytes=50, keep=3)
            self.assertFalse(log.exists())
            self.assertEqual((Path(temp) / "app.log.1").read_bytes(), b"x" * 100)
            self.assertEqual((Path(temp) / "app.log.2").read_bytes(), b"older")

    def test_small_log_is_left_alone(self):
        from integrityguard.log_stream import rotate_log
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "app.log"
            log.write_bytes(b"short")
            rotate_log(log, max_bytes=50, keep=3)
            self.assertEqual(log.read_bytes(), b"short")
            self.assertFalse((Path(temp) / "app.log.1").exists())

    def test_oldest_generation_is_dropped_beyond_keep(self):
        from integrityguard.log_stream import rotate_log
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / "app.log"
            log.write_bytes(b"x" * 100)
            (Path(temp) / "app.log.1").write_bytes(b"one")
            (Path(temp) / "app.log.2").write_bytes(b"two")
            rotate_log(log, max_bytes=50, keep=2)
            self.assertEqual((Path(temp) / "app.log.2").read_bytes(), b"one")
            self.assertFalse((Path(temp) / "app.log.3").exists())
