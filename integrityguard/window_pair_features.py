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


P1_MAX_RATE = 0.01
THRESHOLD_QUANTILE = 0.9975  # same rule as boost-v1: 99.75th percentile of calibration background


def pair_bag_key(flow, window_index: int) -> tuple:
    """Bag key (window, protocol, unordered endpoint pair) for one aggregated flow dict."""
    a, b = sorted((str(flow["originator_ip"]), str(flow["responder_ip"])))
    return (int(window_index), str(flow["protocol"]), a, b)


def feature_matrix_with_bags(kept: np.ndarray, bag_ids, responder_ports) -> np.ndarray:
    """Base kept features followed by the bag columns from bag_features."""
    kept = np.asarray(kept, dtype=float)
    return np.hstack([kept, bag_features(kept, bag_ids, responder_ports)])


def threshold_for_calibration(scores) -> float:
    return float(np.quantile(np.asarray(scores, dtype=float), THRESHOLD_QUANTILE))


def p1_passes(flagged: int, n: int) -> bool:
    """P1: flagged UDP rate on the evaluation union is at most 1.0% (point rate, registered)."""
    return n > 0 and flagged / n <= P1_MAX_RATE


def p3_passes(new_tcp_flagged: int, baseline_tcp_flagged: int) -> bool:
    """P3: TCP flags of the new model are not higher than the retrained baseline on the same flows."""
    return new_tcp_flagged <= baseline_tcp_flagged


def overall_decision(p1: bool, p3: bool) -> str:
    """Registered decision rule: pass only if P1 and P3 both pass (P2 is descriptive)."""
    return "pass" if (p1 and p3) else "fail"
