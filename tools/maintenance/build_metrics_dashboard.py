"""Build the static metrics dashboard from the runtime evidence database.

Usage (from the project root):
    .venv\\Scripts\\python.exe tools\\maintenance\\build_metrics_dashboard.py
Writes outputs/dashboard/metrics-dashboard.html by default. The page is self-contained: open it in a browser.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from integrityguard.metrics_dashboard import build_dashboard_html  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", type=Path, default=ROOT / "data" / "online" / "network_runtime_metrics.sqlite")
    parser.add_argument("--out", type=Path, default=ROOT / "outputs" / "dashboard" / "metrics-dashboard.html")
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(build_dashboard_html(args.db), encoding="utf-8")
    print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
