"""Startup cost: the GUI module must not pull in torch just to be imported. Runs in a fresh interpreter."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _torch_loaded_after(module: str) -> bool:
    code = f"import sys; import {module}; print('torch' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-500:]
    return out.stdout.strip().endswith("True")


def test_online_learn_import_does_not_load_torch():
    assert _torch_loaded_after("integrityguard.online_learn") is False


def test_gui_import_does_not_load_torch():
    assert _torch_loaded_after("integrityguard.gui") is False
