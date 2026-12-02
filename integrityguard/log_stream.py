"""Text stream that prefixes every log line with a local ISO-8601 timestamp.

Used for the pythonw.exe log file (data/app.log), where print() output had no time stamps.
"""
from __future__ import annotations

from datetime import datetime
from typing import TextIO


class TimestampedStream:
    """Write-only wrapper: a stamp is added at the start of each line, including after partial writes."""

    def __init__(self, sink: TextIO):
        self._sink = sink
        self._at_line_start = True

    def write(self, text: str) -> int:
        if not text:
            return 0
        out = []
        for piece in text.splitlines(keepends=True):
            if self._at_line_start and piece not in ("\n", "\r\n"):
                out.append(datetime.now().astimezone().isoformat(timespec="seconds") + " ")
            out.append(piece)
            self._at_line_start = piece.endswith("\n")
        self._sink.write("".join(out))
        return len(text)

    def flush(self) -> None:
        self._sink.flush()

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        return self._sink.fileno()

    @property
    def encoding(self) -> str:
        return getattr(self._sink, "encoding", "utf-8")
