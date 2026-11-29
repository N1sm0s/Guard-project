"""Helpers for the human labeling work. Read-only: they never write a label, evidence or ledger row.

snapshot_facts lists what the snapshot shows. Its notes are indicators to look at, never a verdict.
agreement_report shows, per snapshot, whether the reviewers' votes match, conflict, or are still single.
"""
from __future__ import annotations


_SCAN_PORTS = 20
_SYN_SHARE = 0.5


def snapshot_facts(event: dict) -> dict:
    endpoints, indicators = [], []
    for flow in (event.get("snapshot", {}).get("remote_endpoints") or []):
        if not isinstance(flow, dict) or not flow.get("id"):
            continue
        fid = str(flow["id"])
        states = flow.get("states") or {}
        total = sum(v for v in states.values() if isinstance(v, int)) or 1
        endpoints.append({"id": fid, "remote_ip": flow.get("remote_ip"), "scope": flow.get("remote_scope"),
                          "connection_count": flow.get("connection_count"),
                          "distinct_remote_ports": flow.get("distinct_remote_ports"),
                          "ports_sample": flow.get("remote_ports_sample") or [],
                          "protocols": flow.get("protocols") or [], "states": states})
        if (flow.get("distinct_remote_ports") or 0) >= _SCAN_PORTS:
            indicators.append({"endpoint": fid, "note": f"признак: {flow['distinct_remote_ports']} разных портов "
                                                        "у одного адреса (это не вывод о скане)"})
        syn = sum(v for k, v in states.items() if k.startswith("SYN") and isinstance(v, int))
        if syn / total >= _SYN_SHARE:
            indicators.append({"endpoint": fid, "note": f"признак: {syn} из {total} соединений в SYN_* "
                                                        "(короткие незавершённые попытки; это не вывод о флуде)"})
    return {"event_id": event.get("event_id"), "captured_at_utc": event.get("captured_at_utc"),
            "endpoints": endpoints, "indicators": indicators}


def remaining_work(items: list[dict], reviews, events: list[dict]) -> list[tuple[dict, str]]:
    from .labeling_worklist import worklist_status
    status = worklist_status(items, reviews, events)
    return [(item, status[item["event_id"]]) for item in items if status[item["event_id"]] != "accepted"]


def agreement_report(items: list[dict], reviews) -> list[dict]:
    report = []
    for item in items:
        votes = [v for v in reviews.all_labels_for_event(item["event_id"])
                 if str(v.get("snapshot_sha256", "")).lower() == str(item["snapshot_sha256"]).lower()]
        per_endpoint: dict[str, dict[str, int]] = {}
        for vote in votes:
            per_endpoint.setdefault(vote["flow_id"], {})[vote["reviewer"]] = vote["label"]
        reviewers = {v["reviewer"] for v in votes}
        conflict = any(len(set(by.values())) > 1 for by in per_endpoint.values())
        if not votes:
            status = "none"
        elif conflict:
            status = "disputed"
        elif len(reviewers) == 1:
            status = "single"
        elif all(ep in per_endpoint for ep in item["endpoints"]):
            status = "agree"
        else:
            status = "single"
        report.append({"event_id": item["event_id"], "status": status, "reviewers": sorted(reviewers),
                       "per_endpoint": per_endpoint})
    return report


def queue_rows(items: list[dict], events_by_id: dict, reviews) -> list[dict]:
    """One display row per worklist item: status (unlabeled / partial / accepted) and reviewer agreement."""
    from .labeling_worklist import worklist_status
    events = [events_by_id[i["event_id"]] for i in items if i["event_id"] in events_by_id]
    status = worklist_status(items, reviews, events)
    agreement = {r["event_id"]: r["status"] for r in agreement_report(items, reviews)}
    rows = []
    for item in items:
        event = events_by_id.get(item["event_id"]) or {}
        rows.append({"event_id": item["event_id"], "captured_at_utc": event.get("captured_at_utc") or "",
                     "endpoints": len(item.get("endpoints") or []),
                     "status": status.get(item["event_id"], "unlabeled"),
                     "agreement": agreement.get(item["event_id"], "none")})
    return rows
