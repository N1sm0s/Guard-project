"""Registration integrity check: script hashes against the registered sha256. Pure logic on temp files."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "lab"))
import check_registrations as cr  # noqa: E402


def _write_reg(tmp_path, name, script_path, sha):
    reg = {"status": "preregistered_development_only", "script": str(script_path)}
    if sha is not None:
        reg["script_sha256"] = sha
    path = tmp_path / name
    path.write_text(json.dumps(reg), encoding="utf-8")
    return path


def test_matching_hash_is_ok(tmp_path):
    script = tmp_path / "s.py"
    script.write_bytes(b"print(1)\n")
    reg = _write_reg(tmp_path, "a.json", script, hashlib.sha256(b"print(1)\n").hexdigest())
    result = cr.check_one(reg, base=tmp_path)
    assert result["state"] == "ok"


def test_changed_script_is_a_mismatch(tmp_path):
    script = tmp_path / "s.py"
    script.write_bytes(b"print(2)\n")
    reg = _write_reg(tmp_path, "b.json", script, hashlib.sha256(b"print(1)\n").hexdigest())
    assert cr.check_one(reg, base=tmp_path)["state"] == "mismatch"


def test_missing_script_is_reported(tmp_path):
    reg = _write_reg(tmp_path, "c.json", tmp_path / "gone.py", "0" * 64)
    assert cr.check_one(reg, base=tmp_path)["state"] == "missing_script"


def test_registration_without_hash_is_unverifiable_not_failed(tmp_path):
    script = tmp_path / "s.py"
    script.write_bytes(b"x")
    reg = _write_reg(tmp_path, "d.json", script, None)
    assert cr.check_one(reg, base=tmp_path)["state"] == "no_hash"


def test_exit_code_is_nonzero_only_for_mismatch_or_missing(tmp_path):
    script = tmp_path / "s.py"
    script.write_bytes(b"x")
    good = _write_reg(tmp_path, "e.json", script, hashlib.sha256(b"x").hexdigest())
    unverifiable = _write_reg(tmp_path, "f.json", script, None)
    assert cr.run([good, unverifiable], base=tmp_path) == 0
    bad = _write_reg(tmp_path, "g.json", script, "1" * 64)
    assert cr.run([good, bad], base=tmp_path) == 1
