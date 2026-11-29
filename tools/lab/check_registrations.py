"""Check that each lab registration still matches its script (sha256), before any run is trusted.

A registration with a changed script, or a missing script, fails. A registration without a
script_sha256 field cannot be verified and is reported separately; it does not fail the check.

Usage: python tools/lab/check_registrations.py [registration.json ...]   (default: outputs/lab/registrations/*.json)
Exit code 1 when any registration is a mismatch or its script is missing.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def check_one(reg_path: Path, base: Path = ROOT) -> dict:
    name = Path(reg_path).name
    try:
        reg = json.loads(Path(reg_path).read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        return {"file": name, "state": "bad_json", "detail": str(error)}
    script = reg.get("script")
    expected = reg.get("script_sha256")
    if not script:
        return {"file": name, "state": "no_hash", "detail": "no script field"}
    script_path = Path(base) / script
    if not script_path.is_file():
        return {"file": name, "state": "missing_script", "detail": str(script)}
    actual = hashlib.sha256(script_path.read_bytes()).hexdigest()
    if not expected:
        return {"file": name, "state": "no_hash", "detail": "no script_sha256; current script hash " + actual}
    if actual != expected:
        return {"file": name, "state": "mismatch", "detail": "registered " + expected[:12] + ", now " + actual[:12]}
    return {"file": name, "state": "ok", "detail": ""}


def run(paths: list[Path], base: Path = ROOT) -> int:
    results = [check_one(p, base=base) for p in paths]
    for r in results:
        print(f"{r['state']:<15} {r['file']}  {r['detail']}".rstrip())
    failed = [r for r in results if r["state"] in ("mismatch", "missing_script", "bad_json")]
    print(f"checked {len(results)}; failed {len(failed)}")
    return 1 if failed else 0


def main(argv=None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    paths = [Path(a) for a in args] or sorted((ROOT / "outputs" / "lab" / "registrations").glob("*.json"))
    return run(paths)


if __name__ == "__main__":
    raise SystemExit(main())
