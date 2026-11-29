"""Read-only view of the check audit chain: verified read and filters. No GUI."""
from integrityguard import check_audit as ca


def _entry(kind, operator, event_id):
    return {"body": {"kind": kind, "operator": operator, "event_id": event_id}}


def test_filter_by_kind_and_operator_keeps_only_matches():
    rows = [_entry("operator_decision", "ann", "e1"), _entry("operator_decision", "bob", "e2"),
            _entry("other", "ann", "e3")]
    assert [r["body"]["event_id"] for r in ca.filter_entries(rows, kind="operator_decision")] == ["e1", "e2"]
    assert [r["body"]["event_id"] for r in ca.filter_entries(rows, operator="ann")] == ["e1", "e3"]
    assert [r["body"]["event_id"] for r in ca.filter_entries(rows, kind="operator_decision", operator="bob")] == ["e2"]


def test_filter_without_arguments_returns_everything():
    rows = [_entry("operator_decision", "ann", "e1")]
    assert ca.filter_entries(rows) == rows


def test_read_verified_returns_entries_for_a_good_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    ca.append_check(path, {"kind": "operator_decision", "event_id": "e1", "operator": "ann", "decision": "allow"})
    ok, entries = ca.read_verified(path)
    assert ok is True
    assert len(entries) == 1


def test_read_verified_refuses_entries_of_a_broken_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    ca.append_check(path, {"kind": "operator_decision", "event_id": "e1", "operator": "ann", "decision": "allow"})
    path.write_text(path.read_text(encoding="utf-8").replace("allow", "block"), encoding="utf-8")
    ok, entries = ca.read_verified(path)
    assert ok is False
    assert entries == []
