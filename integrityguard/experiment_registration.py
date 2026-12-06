"""Registration entry point for an evaluation experiment.

Every capture an experiment will be evaluated on is checked against the used-holdout registry BEFORE the
registration file is written. A registration that names a used capture is refused and nothing is written.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from integrityguard.holdout_registry import REGISTRY_PATH, assert_not_used


def register(out_path: str | Path, experiment_id: str, capture_ids: list[str],
             registry_path: str | Path = REGISTRY_PATH) -> Path:
    if not capture_ids:
        raise ValueError("an experiment must name at least one evaluation capture")
    for capture_id in capture_ids:
        assert_not_used(capture_id, registry_path)  # raises HoldoutUsedError for a used capture
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    body = {
        "experiment_id": experiment_id,
        "status": "preregistered_before_run",
        "captures": list(capture_ids),
        "registered_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    out.write_text(json.dumps(body, ensure_ascii=False, indent=2), encoding="utf-8")
    return out
