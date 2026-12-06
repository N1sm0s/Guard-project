"""Window host-pair context features (research, pre-registered: lab-window-pair-aggregation-20261206).

Flows that share a bag (same window, protocol and unordered address pair) get bag-level context:
bag size, number of distinct responder ports, and the mean and max of each kept feature over the bag.
Pure numpy; no capture or model access here.
"""
import numpy as np


def bag_features(kept: np.ndarray, bag_ids, responder_ports) -> np.ndarray:
    """Return an (n, 2 + 2*k) array: [bag_size, bag_distinct_ports, mean_1..k, max_1..k] for each flow.

    kept: (n, k) float matrix of the kept per-flow features.
    bag_ids: length-n sequence of hashable bag keys.
    responder_ports: length-n sequence of responder ports (ints).
    """
    x = np.asarray(kept, dtype=float)
    n, k = x.shape
    groups = {}
    for i, key in enumerate(bag_ids):
        groups.setdefault(key, []).append(i)
    out = np.zeros((n, 2 + 2 * k), dtype=float)
    for members in groups.values():
        rows = x[members]
        mean = rows.mean(axis=0)
        peak = rows.max(axis=0)
        distinct = len({responder_ports[i] for i in members})
        for i in members:
            out[i, 0] = len(members)
            out[i, 1] = distinct
            out[i, 2:2 + k] = mean
            out[i, 2 + k:] = peak
    return out
