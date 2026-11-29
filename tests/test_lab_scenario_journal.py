"""Lab scenario journal writer: UTF-8 without BOM, open/close pairs, required fields. No VM, no traffic."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "lab"))
import lab_scenario_journal as sj  # noqa: E402

OPEN = {"scenario_id": "flood-04", "label": "attack:udp_flood_dns_port", "lab_subnet": "172.20.0.0/24",
        "start_utc": "2026-12-01T10:00:00Z", "operator": "pavel", "attacker_mac": "00:15:5d:00:7e:05",
        "attacker_ip": "172.20.0.5", "victim_ip": "172.20.0.10", "tool": "hping3"}


def test_open_then_close_writes_two_lines_without_bom(tmp_path):
    path = tmp_path / "journal.jsonl"
    sj.open_scenario(path, OPEN)
    sj.close_scenario(path, "flood-04", end_utc="2026-12-01T10:01:30Z", pcapng="flood-04.pcapng")
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    lines = [json.loads(l) for l in raw.decode("utf-8").splitlines()]
    assert lines[0]["status"] == "open-before-start"
    assert lines[1]["pcapng"] == "flood-04.pcapng"


def test_close_without_open_is_refused(tmp_path):
    with pytest.raises(sj.JournalError, match="not opened"):
        sj.close_scenario(tmp_path / "j.jsonl", "nope", end_utc="2026-12-01T10:00:00Z", pcapng="x.pcapng")


def test_missing_required_field_is_refused(tmp_path):
    bad = {k: v for k, v in OPEN.items() if k != "lab_subnet"}
    with pytest.raises(sj.JournalError, match="lab_subnet"):
        sj.open_scenario(tmp_path / "j.jsonl", bad)


def test_attack_needs_attacker_mac_and_victim(tmp_path):
    bad = {k: v for k, v in OPEN.items() if k != "attacker_mac"}
    with pytest.raises(sj.JournalError, match="attacker_mac"):
        sj.open_scenario(tmp_path / "j.jsonl", bad)


def test_output_is_accepted_by_label_rule_builder(tmp_path):
    import make_label_rules as mlr
    path = tmp_path / "journal.jsonl"
    sj.open_scenario(path, OPEN)
    sj.close_scenario(path, "flood-04", end_utc="2026-12-01T10:01:30Z", pcapng="flood-04.pcapng")
    rules = mlr.build_rules(mlr.load_log(path), "a" * 64)
    assert len(rules["rules"]) == 1
