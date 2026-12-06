"""Neural network (MLP, torch) on pre-registered split v2 of CIC-IDS2017, VALIDATION only.

Registration: docs/nn-registrations/cicids2017-nn-v2-20261206.json (script hash recorded there).
Split and features are imported from tools/cicids2017_baselines_v2.py (same data, same profile as baselines).
Friday (test) is NOT loaded here; the test stage needs its own registration and an explicit user decision.

Threshold rule (as for the baselines): 99.75th percentile of TRAINING benign scores.
Standardisation uses training statistics only.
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
import cicids2017_baselines_v2 as v2  # noqa: E402

SEED = 1907
EPOCHS = 8
BATCH = 4096
LR = 1e-3


def set_seed() -> None:
    np.random.seed(SEED)
    torch.manual_seed(SEED)


def train_mlp(x: np.ndarray, y: np.ndarray):
    mean, std = x.mean(axis=0), x.std(axis=0) + 1e-9
    xs = torch.from_numpy(((x - mean) / std).astype(np.float32))
    ys = torch.from_numpy(y.astype(np.float32))
    pos = float(ys.sum().item())
    neg = float(len(ys) - pos)
    model = nn.Sequential(nn.Linear(xs.shape[1], 128), nn.ReLU(), nn.Linear(128, 64), nn.ReLU(), nn.Linear(64, 1))
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor(neg / max(pos, 1.0)))
    opt = torch.optim.Adam(model.parameters(), lr=LR)
    g = torch.Generator().manual_seed(SEED)
    for epoch in range(EPOCHS):
        perm = torch.randperm(len(xs), generator=g)
        total = 0.0
        for i in range(0, len(xs), BATCH):
            idx = perm[i:i + BATCH]
            opt.zero_grad()
            loss = loss_fn(model(xs[idx]).squeeze(1), ys[idx])
            loss.backward()
            opt.step()
            total += float(loss.item()) * len(idx)
        print(f"epoch {epoch + 1}/{EPOCHS} loss={total / len(xs):.5f}", flush=True)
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
    set_seed()
    parts = [v2.load_rows(n) for n in v2.FULL_TRAIN] + [v2.load_rows(v2.WED, 0.0, 0.5)]
    x_tr = np.concatenate([p[0] for p in parts])
    y_tr = np.concatenate([p[1] for p in parts])
    x_ev, y_ev = v2.load_rows(v2.WED, 0.5, 1.0)
    score = train_mlp(x_tr, y_tr)
    threshold = float(np.quantile(score(x_tr[y_tr == 0]), 0.9975))
    s = score(x_ev)
    n_att, n_ben = int((y_ev == 1).sum()), int((y_ev == 0).sum())
    tp = int(((s >= threshold) & (y_ev == 1)).sum())
    fp = int(((s >= threshold) & (y_ev == 0)).sum())
    from sklearn.metrics import roc_auc_score
    result = {"model": "mlp_128_64", "threshold": threshold, "auc": float(roc_auc_score(y_ev, s)),
              "attack": n_att, "benign": n_ben, "tp": tp, "fp": fp,
              "recall": tp / max(n_att, 1), "recall_ci95": list(v1.wilson(tp, n_att)),
              "fpr": fp / max(n_ben, 1), "fpr_ci95": list(v1.wilson(fp, n_ben))}
    print(json.dumps(result, ensure_ascii=False), flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.json").write_text(json.dumps({
        "split": "v2", "stage": "validation_v2_nn", "result": result, "test_loaded": False,
        "research_only": True, "promotion_eligible": False, "seed": SEED, "epochs": EPOCHS,
        "batch": BATCH, "lr": LR}, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
