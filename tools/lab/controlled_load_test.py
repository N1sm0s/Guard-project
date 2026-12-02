"""Controlled UDP load for the lab subnet 172.20.0.0/24.

Without --confirm this only prints the plan and sends nothing. With --confirm it sends small UDP
datagrams at a fixed rate to one lab address and writes a JSON record of the run.

Usage (project root):
    .venv\\Scripts\\python.exe tools\\lab\\controlled_load_test.py --target 172.20.0.15 --rate 200 --seconds 60
    .venv\\Scripts\\python.exe tools\\lab\\controlled_load_test.py --target 172.20.0.15 --rate 200 --seconds 60 --confirm
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from integrityguard.lab_load import build_plan  # noqa: E402


def send_paced(target: str, port: int, rate_pps: int, seconds: int) -> dict:
    payload = b"integrityguard-lab-load"
    interval = 1.0 / rate_pps
    sent = 0
    started = time.monotonic()
    started_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        deadline = started + seconds
        next_at = started
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            if now < next_at:
                time.sleep(min(next_at - now, 0.05))
                continue
            sock.sendto(payload, (target, port))
            sent += 1
            next_at += interval
    return {"started_utc": started_utc, "elapsed_seconds": round(time.monotonic() - started, 3),
            "packets_sent": sent, "port": port}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True)
    parser.add_argument("--rate", type=int, required=True, help="packets per second")
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--port", type=int, default=9)
    parser.add_argument("--confirm", action="store_true", help="actually send; without it only the plan is printed")
    args = parser.parse_args()

    try:
        plan = build_plan(args.target, args.rate, args.seconds)
    except ValueError as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    plan["port"] = args.port
    if not args.confirm:
        print(json.dumps({**plan, "note": "dry run: add --confirm to send"}, ensure_ascii=False, indent=1))
        return 0

    result = {**plan, **send_paced(plan["target"], args.port, args.rate, args.seconds), "sent": True}
    out_dir = ROOT / "outputs" / "lab" / "load"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"load-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=1))
    print(f"record: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
