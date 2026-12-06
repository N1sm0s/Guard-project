"""MLP on split v2 with FAMILY-BALANCED loss weights. VALIDATION only (Wednesday second half).

Hypothesis: rare attack families (FTP-Patator, SSH-Patator, Heartbleed) are under-weighted in training
because large families dominate the loss. Fix tested here: every attack family gets the same total weight,
benign rows keep weight 1. Architecture, epochs (8), optimiser, seed, threshold rule and split are unchanged
from tools/cicids2017_nn_v2.py.

Training rows are the same as split v2 (Monday, Tuesday, Wednesday first half); eval rows are the
Wednesday second half. Friday (test) and Thursday are not loaded.

Registration: docs/nn-registrations/cicids2017-nn-v2-famweight-20261206.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import torch
from torch import nn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicids2017_baselines as v1  # noqa: E402
import cicids2017_family_holdout_dev as fh  # noqa: E402
import cicids2017_nn_v2 as nn2  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402


def train_family_weighted(x: np.ndarray, y: np.ndarray, families: np.ndarray):
    mean, std = x.mean(axis=0), x.std(axis=0) + 1e-9
    xs = torch.from_numpy(((x - mean) / std).astype(np.float32))
    ys = torch.from_numpy(y.astype(np.float32))
    attack_families = sorted(set(families[y == 1]))
    n_benign = int((y == 0).sum())
    k = len(attack_families)
    weights = np.ones(len(y), dtype=np.float32)
    for fam in attack_families:
        mask = (families == fam) & (y == 1)
        weights[mask] = n_benign / (k * mask.sum())  # each family: total weight = benign total / K
    ws = torch.from_numpy(weights)
    model = nn.Sequential(nn.Linear(xs.shape[1], 128), nn.ReLU(), nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, 1))
    opt = torch.optim.Adam(model.parameters(), lr=nn2.LR)
    bce = nn.BCEWithLogitsLoss(reduction="none")
    g = torch.Generator().manual_seed(nn2.SEED)
    for epoch in range(nn2.EPOCHS):
        perm = torch.randperm(len(xs), generator=g)
        total = 0.0
        for i in range(0, len(xs), nn2.BATCH):
            idx = perm[i:i + nn2.BATCH]
            opt.zero_grad()
            loss = (bce(model(xs[idx]).squeeze(1), ys[idx]) * ws[idx]).mean()
            loss.backward()
            opt.step()
            total += float(loss.item()) * len(idx)
        print(f"epoch {epoch + 1}/{nn2.EPOCHS} loss={total / len(xs):.5f}", flush=True)
    model.eval()

    def score(z: np.ndarray) -> np.ndarray:
        with torch.no_grad():
            t = torch.from_numpy(((z - mean) / std).astype(np.float32))
            return torch.sigmoid(model(t).squeeze(1)).numpy()

    return score


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    nn2.set_seed()
    x, labels, parts = fh.load_all()
    tr = parts == "train_part"
    ev = parts == "eval_part"
    x_tr, lab_tr = x[tr], labels[tr]
    y_tr = (lab_tr != "BENIGN").astype(np.int8)
    score = train_family_weighted(x_tr, y_tr, lab_tr)
    threshold = float(np.quantile(score(x_tr[y_tr == 0]), 0.9975))
    x_ev, lab_ev = x[ev], labels[ev]
    y_ev = (lab_ev != "BENIGN").astype(np.int8)
    s = score(x_ev)
    n_att, n_ben = int(y_ev.sum()), int((y_ev == 0).sum())
    tp = int(((s >= threshold) & (y_ev == 1)).sum())
    fp = int(((s >= threshold) & (y_ev == 0)).sum())
    result = {"model": "mlp_128_64_family_weighted", "threshold": threshold,
              "auc": float(roc_auc_score(y_ev, s)), "attack": n_att, "benign": n_ben, "tp": tp, "fp": fp,
              "recall": tp / max(n_att, 1), "recall_ci95": list(v1.wilson(tp, n_att)),
              "fpr": fp / max(n_ben, 1), "fpr_ci95": list(v1.wilson(fp, n_ben))}
    print(json.dumps(result, ensure_ascii=False), flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.json").write_text(json.dumps({
        "stage": "validation_v2_nn_famweight", "result": result, "test_loaded": False,
        "research_only": True, "promotion_eligible": False}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
