"""Label one captured snapshot: one vote per remote endpoint, each backed by the same evidence file.

Every endpoint of the snapshot must be labeled. The ledger (network_label_reviews) decides whether the
votes are accepted: evidence must be an external file, not a model, app or threat-intel assertion, and
a second reviewer's matching vote is needed for agreement. Nothing here blocks or changes traffic.
"""
from __future__ import annotations

from pathlib import Path


def label_snapshot(reviews, event: dict, labels_by_flow: dict, evidence_path: Path, rationale: str) -> dict:
    flows = event.get("snapshot", {}).get("remote_endpoints") or []
    flow_ids = [str(flow["id"]) for flow in flows if isinstance(flow, dict) and flow.get("id")]
    if not flow_ids:
        raise ValueError("snapshot has no remote endpoints to label")
    missing = [fid for fid in flow_ids if fid not in labels_by_flow]
    if missing:
        raise ValueError("label every endpoint of the snapshot; missing: " + ", ".join(missing))
    results = {}
    for fid in flow_ids:
        results[fid] = reviews.propose(event["event_id"], fid, event["snapshot_sha256"],
                                       bool(labels_by_flow[fid]), Path(evidence_path), rationale)
    return results
