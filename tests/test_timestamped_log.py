"""app.log had no timestamps, so crashes could not be placed in time. Each line now gets one."""
from __future__ import annotations

import io
import re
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
