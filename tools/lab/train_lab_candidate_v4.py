"""Train lab candidate v4 (research-only; not loaded by the application). Background from the port-reuse fix.

Differences from v3: background shards are rebuilt with the fixed aggregator (-fix ids); the explicit lists below
replace the run-time directory scan, so the training set is fixed by this file (registered before the run).

Same data rules and check as v1 (train_lab_candidate.py). Difference: training is done here with a per-epoch
progress file (outputs/lab/candidates/v3-progress.json). Training arithmetic matches loco_ctu13_diagnostic.train_model.

Training data: all lab attack shards (flood, scan, SSH auth attempts) and all lab background shards
except the calibration shard (real-benign-10) and the test shard (sess-benign-08).
Threshold: 99.75th percentile of calibration-background scores (not in training).
Check: sess-benign-08 false-positive rate. Attack recall on training families is reported only as
training fit, not as generalization. Output: checkpoint + manifest under outputs/lab/candidates.

Usage: python tools/lab/train_lab_candidate.py --registration <json> --out <dir>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import time

import numpy as np
import torch
from torch import nn

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import loco_ctu13_diagnostic as loco  # noqa: E402

SHARDS = ROOT / "outputs" / "lab" / "shards"
CALIBRATION = "real-benign-10-fix"
TEST_BENIGN = "sess-benign-08"
TEST_BENIGN_SET = ["sess-benign-08", "real-benign-09-fix"]  # held out from training and threshold
HELD_OUT_LAB = ["real-benign-13b-full", "real-benign-14-ssh-w600-fix"]  # not in training; reported as informational
BACKGROUND_TRAIN = ["real-benign-11-fix", "real-benign-12-fix", "seg-198a18204f88", "seg-40a44af44b2e", "seg-8ad2c9f42a58",
                    "seg-a3dce53a790d", "seg-a79696bafe07", "seg-bbd742974136", "seg-c148e0bdb98f", "seg-d354cafc19b9",
                    "seg-d83f49591e1a", "seg-f2f205f2ac00", "sess-benign-06", "sess-benign-07", "sess-benign-07b"]
# Superseded (merged-port flows): real-benign-09, real-benign-10, real-benign-11, real-benign-12, real-benign-14-ssh, real-benign-14-ssh-w600.
ATTACK_SHARDS = ["sess-udp-03", "seg-68b743878383", "seg-96dc621453ef", "real-flood-02", "real-flood-03",
                 "real-scan-01", "real-scan-02", "real-scan-03", "real-scan-04", "real-ssh-01", "real-ssh-02",
                 "real-scan-01-r2", "real-scan-02-r2", "real-scan-03-r2"]  # r2 = 06.12.2026 scan re-run (journal windows)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(source_id: str):
    with np.load(SHARDS / f"{source_id}.npz") as data:
        return data["x"][:, loco.KEEP], data["y"].astype(np.int64)


def background_shards() -> list[str]:
    return list(BACKGROUND_TRAIN)


def train_with_progress(x, y, epochs, out_dir: Path):
    """Same arithmetic as loco.train_model, plus a progress file written after every epoch."""
    median = np.median(x, axis=0)
    q25, q75 = np.percentile(x, [25, 75], axis=0)
    scale = np.maximum(q75 - q25, 1e-6)
    xs = np.clip((x - median) / scale, -10.0, 10.0).astype(np.float32)
    torch.manual_seed(loco.SEED)
    model = loco.tv.MLP(xs.shape[1], hidden_width=64).to("cpu")
    counts = np.bincount(y, minlength=2).astype(np.float64)
    weights = torch.tensor(len(y) / (2.0 * np.maximum(counts, 1.0)), dtype=torch.float32)
    optimiser = torch.optim.Adam(model.parameters(), lr=1e-4)
    loss_fn = nn.CrossEntropyLoss(weight=weights)
    rng = np.random.default_rng(loco.SEED)
    xt = torch.from_numpy(xs)
    yt = torch.from_numpy(y).long()
    progress = out_dir / "v4-progress.json"
    t0 = time.time()
    for epoch in range(1, epochs + 1):
        model.train()
        order = torch.from_numpy(rng.permutation(len(xs)))
        total = 0.0
        for start in range(0, len(order), 2048):
            batch = order[start:start + 2048]
            optimiser.zero_grad()
            loss = loss_fn(model(xt[batch]), yt[batch])
            loss.backward()
            optimiser.step()
            total += float(loss) * len(batch)
        elapsed = time.time() - t0
        rec = {"epoch": epoch, "epochs": epochs, "mean_loss": total / len(xs),
               "elapsed_s": round(elapsed, 1), "eta_s": round(elapsed / epoch * (epochs - epoch), 1),
               "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        out_dir.mkdir(parents=True, exist_ok=True)
        progress.write_text(json.dumps(rec, indent=2), encoding="utf-8")
        print(json.dumps(rec), flush=True)
    return model, median, scale


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registration", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    reg = json.loads(args.registration.read_text(encoding="utf-8"))
    if reg.get("status") != "preregistered_development_only":
        raise SystemExit("registration is not pre-registered")
    if sha256_file(Path(__file__)) != reg["script_sha256"]:
        raise SystemExit("script differs from the registered version")

    torch.set_num_threads(4)
    bg = background_shards()
    xs, ys = [], []
    for sid in ATTACK_SHARDS + bg:
        x, y = load(sid)
        xs.append(x); ys.append(y)
    x_tr = np.concatenate(xs); y_tr = np.concatenate(ys)

    args.out.mkdir(parents=True, exist_ok=True)
    model, median, scale = train_with_progress(x_tr, y_tr, 20, args.out)
    x_cal, _ = load(CALIBRATION)
    s_cal = loco.score(model, median, scale, x_cal, "cpu")
    threshold = float(np.quantile(s_cal, 1 - 0.0025))

    test_scores = []
    for sid in TEST_BENIGN_SET:
        x_te, _ = load(sid)
        test_scores.append(loco.score(model, median, scale, x_te, "cpu"))
    s_te = np.concatenate(test_scores)
    fp = int((s_te >= threshold).sum()); n_ben = len(s_te)

    per_family = {}
    for sid in ATTACK_SHARDS:
        x, y = load(sid)
        s = loco.score(model, median, scale, x, "cpu")
        per_family[sid] = {"flows": len(s), "fit_recall": float((s >= threshold).mean())}

    held = {}
    for sid in HELD_OUT_LAB:
        x_h, _ = load(sid)
        s_h = loco.score(model, median, scale, x_h, "cpu")
        held[sid] = {"flows": len(s_h), "flagged": int((s_h >= threshold).sum())}

    args.out.mkdir(parents=True, exist_ok=True)
    ckpt = args.out / "lab-mlp-candidate-v4.pt"
    torch.save({"state_dict": model.state_dict(), "median": median.tolist(), "scale": scale.tolist(),
                "threshold": threshold, "kept_indices": loco.KEEP, "hidden_width": 64,
                "research_only": True, "promotion_eligible": False, "enforcement_applied": False}, ckpt)
    manifest = {"kind": "lab_candidate_manifest", "research_only": True, "promotion_eligible": False,
                "enforcement_applied": False, "registration_sha256": sha256_file(args.registration),
                "script_sha256": sha256_file(Path(__file__)), "checkpoint": ckpt.name,
                "checkpoint_sha256": sha256_file(ckpt), "threshold": threshold,
                "training_attack_shards": ATTACK_SHARDS, "training_background_shards": bg,
                "calibration_shard": CALIBRATION, "check_shards": TEST_BENIGN_SET,
                "check_background_flows": n_ben, "check_background_flagged": fp,
                "check_background_fpr": fp / max(n_ben, 1), "check_background_fpr_ci95_upper": loco.wilson(fp, n_ben)[1],
                "training_fit_by_shard": per_family, "held_out_lab_informational": held,
                "limitations": ["lab data only; one stand; artificial attacks", "check background is held out from training and threshold",
                                "training-fit recall is not generalization", "not loaded by the application"]}
    (args.out / "lab-mlp-candidate-v4-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("threshold", "check_background_flagged", "check_background_fpr",
                                               "check_background_fpr_ci95_upper")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
