"""Non-destructive archive of old evidence rows, sealed by a signed checkpoint.

What it does:
- copies rows older than a cutoff from the two big append-only tables (captured_flows,
  flow_inference_samples) into a separate SQLite file, keeping their record_hash values;
- checks that the copy is a continuous hash chain (each previous_hash equals the prior record_hash);
- writes a checkpoint JSON with the row range, first/last hashes and the archive's SHA-256,
  signed with the anchor key (see network_runtime_evidence._anchor_mac).

What it does NOT do: it never deletes or edits live rows. Triggers forbid that, and pruning the
live database is a decision for the user. The live chain stays intact.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from integrityguard.network_runtime_evidence import _anchor_mac

ARCHIVED_TABLES = ("captured_flows", "flow_inference_samples")
_GENESIS = "0" * 20
_CHECKPOINT_VERSION = 1


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=10)


def plan_archive(db_path: str | Path, before_utc: str) -> dict:
    """Rows that would be archived for observed_at_utc < before_utc. Read-only, writes nothing."""
    db_path = Path(db_path)
    plan = {}
    with closing(_connect_readonly(db_path)) as db:
        for table in ARCHIVED_TABLES:
            upto = db.execute(
                f"SELECT COALESCE(MAX(seq), 0) FROM {table} WHERE observed_at_utc < ?", (before_utc,)
            ).fetchone()[0]
            rows = db.execute(f"SELECT COUNT(*) FROM {table} WHERE seq <= ?", (upto,)).fetchone()[0]
            plan[table] = {"upto_seq": int(upto), "rows": int(rows)}
    return plan


def _table_schema(db: sqlite3.Connection, table: str) -> str:
    row = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    if row is None:
        raise ValueError(f"table {table} is missing")
    return row[0]


def _chain_is_continuous(rows: list[tuple[str, str]], first_previous: str) -> bool:
    """rows: (previous_hash, record_hash) in seq order."""
    expected = first_previous
    for previous_hash, record_hash in rows:
        if previous_hash != expected:
            return False
        expected = record_hash
    return True


def archive_before(db_path: str | Path, archive_dir: str | Path, before_utc: str) -> dict:
    db_path = Path(db_path)
    archive_dir = Path(archive_dir)
    archive_dir.mkdir(parents=True, exist_ok=True)
    plan = plan_archive(db_path, before_utc)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive_path = archive_dir / f"evidence-before-{stamp}.sqlite"
    checkpoint_path = archive_dir / f"evidence-before-{stamp}.checkpoint.json"

    tables: dict[str, dict] = {}
    with closing(_connect_readonly(db_path)) as live, closing(sqlite3.connect(archive_path)) as archive:
        for table in ARCHIVED_TABLES:
            upto = plan[table]["upto_seq"]
            archive.execute(_table_schema(live, table))
            columns = [c[1] for c in live.execute(f"PRAGMA table_info({table})").fetchall()]
            rows = live.execute(
                f"SELECT {', '.join(columns)} FROM {table} WHERE seq <= ? ORDER BY seq", (upto,)
            ).fetchall()
            placeholders = ", ".join("?" for _ in columns)
            archive.executemany(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})", rows)
            chain = archive.execute(
                f"SELECT previous_hash, record_hash FROM {table} ORDER BY seq").fetchall()
            first_previous = (live.execute(f"SELECT previous_hash FROM {table} ORDER BY seq LIMIT 1").fetchone()
                              or (_GENESIS,))[0]
            if not _chain_is_continuous(chain, first_previous):
                archive.close()
                archive_path.unlink(missing_ok=True)
                raise ValueError(f"{table}: archived rows do not form a continuous hash chain")
            tables[table] = {
                "upto_seq": int(upto),
                "rows": len(chain),
                "first_previous_hash": first_previous,
                "first_record_hash": chain[0][1] if chain else None,
                "last_record_hash": chain[-1][1] if chain else None,
            }
        archive.commit()
    archive_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    body = {
        "version": _CHECKPOINT_VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "before_utc": before_utc,
        "archive_file": archive_path.name,
        "archive_sha256": archive_sha,
        "tables": tables,
    }
    body["checkpoint_mac"] = _anchor_mac(body)
    checkpoint_path.write_text(json.dumps(body, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    return {"archive": str(archive_path), "checkpoint": str(checkpoint_path), "tables": tables}


def verify_checkpoint(checkpoint_path: str | Path) -> bool:
    checkpoint_path = Path(checkpoint_path)
    try:
        data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict) or data.get("version") != _CHECKPOINT_VERSION:
        return False
    body = {k: v for k, v in data.items() if k != "checkpoint_mac"}
    if not hmac.compare_digest(_anchor_mac(body), str(data.get("checkpoint_mac", ""))):
        return False
    archive_path = checkpoint_path.parent / str(data.get("archive_file", ""))
    try:
        if hashlib.sha256(archive_path.read_bytes()).hexdigest() != data.get("archive_sha256"):
            return False
    except OSError:
        return False
    return True
