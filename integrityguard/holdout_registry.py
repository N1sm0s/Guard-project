"""Registry of captures that were already used for evaluation (independent tests, one-pass runs).

Experiments must not be registered on these captures again. The data lives in docs/nn-used-holdouts.json
and is checked before any registration (see assert_not_used).
"""
from __future__ import annotations

import json
from pathlib import Path

REGISTRY_PATH = Path(__file__).resolve().parents[1] / "docs" / "nn-used-holdouts.json"


class HoldoutUsedError(RuntimeError):
    """Raised when a capture that was already used for evaluation is offered for a new experiment."""


def used_holdouts(path: str | Path = REGISTRY_PATH) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return dict(data["holdouts"])


def assert_not_used(capture_id: str, path: str | Path = REGISTRY_PATH) -> None:
    used = used_holdouts(path)
    if capture_id in used:
        entry = used[capture_id]
        raise HoldoutUsedError(
            f"{capture_id} is already used ({entry.get('use', 'n/a')}); "
            f"a new experiment cannot be registered on it")
