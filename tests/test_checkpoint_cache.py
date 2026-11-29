"""load_checkpoint caches a successfully loaded checkpoint per file version; no torch needed."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrityguard import network_classifier as nc  # noqa: E402


@pytest.fixture(autouse=True)
def _clear_cache():
    nc._CHECKPOINT_CACHE.clear()
    yield
    nc._CHECKPOINT_CACHE.clear()


def test_second_load_of_the_same_file_does_not_reload(tmp_path, monkeypatch):
    path = tmp_path / "c.pt"
    path.write_bytes(b"v1")
    calls = []

    def fake(p):
        calls.append(p)
        return {"loaded": len(calls)}

    monkeypatch.setattr(nc, "_load_checkpoint_uncached", fake)
    first = nc.load_checkpoint(path)
    second = nc.load_checkpoint(path)
    assert first is second
    assert len(calls) == 1


def test_changed_file_is_reloaded(tmp_path, monkeypatch):
    path = tmp_path / "c.pt"
    path.write_bytes(b"v1")
    calls = []
    monkeypatch.setattr(nc, "_load_checkpoint_uncached", lambda p: calls.append(p) or {"n": len(calls)})
    nc.load_checkpoint(path)
    path.write_bytes(b"version two is longer")
    nc.load_checkpoint(path)
    assert len(calls) == 2


def test_missing_file_is_not_cached(tmp_path, monkeypatch):
    monkeypatch.setattr(nc, "_load_checkpoint_uncached", lambda p: pytest.fail("must not load a missing file"))
    assert nc.load_checkpoint(tmp_path / "absent.pt") is None
