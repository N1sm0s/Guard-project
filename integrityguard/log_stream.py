"""Text stream that prefixes every log line with a local ISO-8601 timestamp.

Used for the pythonw.exe log file (data/app.log), where print() output had no time stamps.
"""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import TextIO

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_KEEP = 5


def rotate_log(path: Path | str, max_bytes: int = DEFAULT_MAX_BYTES, keep: int = DEFAULT_KEEP) -> None:
    """Shift app.log -> app.log.1 -> ... -> app.log.<keep> when the live file exceeds max_bytes.

    Called before the log is opened for appending, so no open handle is affected.
    """
    path = Path(path)
    try:
        if not path.exists() or path.stat().st_size <= max_bytes:
            return
    except OSError:
        return
    for index in range(keep - 1, 0, -1):
        source = path.with_name(f"{path.name}.{index}")
        if source.exists():
            os.replace(source, path.with_name(f"{path.name}.{index + 1}"))
    os.replace(path, path.with_name(f"{path.name}.1"))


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
