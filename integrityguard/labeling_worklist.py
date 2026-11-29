"""Pick snapshots for a human to label. Reads events only: it writes no label, no evidence, no ledger row.

Half the list comes from the audit queue (snapshots the classifier sent for review); half is a random
sample of other events, so both classes can appear. Model decisions are not written into the list, so the
operator labels without seeing the model's answer.
"""
from __future__ import annotations

import random


def build_worklist(queue_event_ids: set, events: list[dict], n_queue: int, n_other: int, seed: int) -> list[dict]:
    usable = [e for e in events
              if isinstance(e.get("snapshot"), dict) and (e["snapshot"].get("remote_endpoints") or [])]
    rng = random.Random(seed)
    in_queue = sorted((e for e in usable if e["event_id"] in queue_event_ids), key=lambda e: e["event_id"])
    others = sorted((e for e in usable if e["event_id"] not in queue_event_ids), key=lambda e: e["event_id"])
    picked = [("queue", e) for e in rng.sample(in_queue, min(n_queue, len(in_queue)))]
    picked += [("sample", e) for e in rng.sample(others, min(n_other, len(others)))]
    items = []
    for source, event in picked:
        endpoints = [str(f["id"]) for f in event["snapshot"]["remote_endpoints"]
                     if isinstance(f, dict) and f.get("id")]
        items.append({"event_id": event["event_id"], "captured_at_utc": event.get("captured_at_utc"),
                      "snapshot_sha256": event.get("snapshot_sha256"), "source": source,
                      "endpoints": endpoints})
    return items


def worklist_status(items: list[dict], reviews, events: list[dict]) -> dict:
    """Per snapshot: 'unlabeled' (no vote), 'partial' (some endpoints voted), or 'accepted' (every endpoint
    has an accepted vote). Read-only: asks the ledger, writes nothing."""
    by_id = {e["event_id"]: e for e in events}
    status = {}
    for item in items:
        event = by_id.get(item["event_id"]) or {}
        votes = [reviews.decision(item["event_id"], fid, item["snapshot_sha256"]).get("accepted")
                 for fid in item["endpoints"]]
        if not any(votes) and not any(reviews.decision(item["event_id"], fid, item["snapshot_sha256"]).get("review_ids")
                                      for fid in item["endpoints"]):
            status[item["event_id"]] = "unlabeled"
        elif all(votes):
            status[item["event_id"]] = "accepted"
        else:
            status[item["event_id"]] = "partial"
    return status
