"""Write lab scenario journal entries correctly: UTF-8 without BOM, one open line and one closing line per scenario.

Output format is the one tools/lab/make_label_rules.py reads (open line has status open-before-start).
Usage from another script (Python): open_scenario(path, entry) before the run; close_scenario(path, id, end, pcapng) after.
"""
from __future__ import annotations

import json
from pathlib import Path

REQUIRED = ("scenario_id", "label", "lab_subnet", "start_utc", "operator")
ATTACK_REQUIRED = ("attacker_mac", "victim_ip")


class JournalError(ValueError):
    pass


def _append(path: Path, entry: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    with path.open("ab") as handle:       # binary append: never writes a byte-order mark
        handle.write(line)


def _rows(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8-sig").splitlines() if l.strip()]


def open_scenario(path: Path, entry: dict) -> None:
    for key in REQUIRED:
        if not entry.get(key):
            raise JournalError(f"missing {key}")
    if str(entry["label"]).startswith("attack:"):
        for key in ATTACK_REQUIRED:
            if not entry.get(key):
                raise JournalError(f"attack scenario needs {key}")
    sid = entry["scenario_id"]
    if any(r.get("scenario_id") == sid and r.get("status") == "open-before-start" for r in _rows(Path(path))) \
            and not any(r.get("scenario_id") == sid and "pcapng" in r for r in _rows(Path(path))):
        raise JournalError(f"scenario {sid} is already open")
    _append(Path(path), {**entry, "status": "open-before-start", "end_utc": entry["start_utc"]})


def close_scenario(path: Path, scenario_id: str, end_utc: str, pcapng: str) -> None:
    rows = _rows(Path(path))
    opened = [r for r in rows if r.get("scenario_id") == scenario_id and r.get("status") == "open-before-start"]
    if not opened:
        raise JournalError(f"scenario {scenario_id} was not opened")
    if any(r.get("scenario_id") == scenario_id and "pcapng" in r for r in rows):
        raise JournalError(f"scenario {scenario_id} is already closed")
    base = {k: v for k, v in opened[-1].items() if k not in ("status",)}
    _append(Path(path), {**base, "end_utc": end_utc, "pcapng": pcapng})
