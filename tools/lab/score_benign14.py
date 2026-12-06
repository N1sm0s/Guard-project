"""Score the benign-14 SSH background shard with lab candidates v1, v2, v3 (research only, no threshold change).

Each model uses its own threshold from its checkpoint. Output: outputs/lab/candidates/heldout-benign14-ssh-20261206.json
Registration: docs/nn-registrations/lab-benign14-ssh-background-20261206.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import compare_lab_candidates as cmp  # noqa: E402
import loco_ctu13_diagnostic as loco  # noqa: E402

SID = sys.argv[1] if len(sys.argv) > 1 else "real-benign-14-ssh"
CANDIDATES = ROOT / "outputs" / "lab" / "candidates"


def main() -> int:
    models = {
        "v1": CANDIDATES / "lab-mlp-candidate-v1.pt",
        "v2": CANDIDATES / "v2" / "lab-mlp-candidate-v2.pt",
        "v3": CANDIDATES / "v3" / "lab-mlp-candidate-v3.pt",
    }
    out = {"shard": SID, "research_only": True, "promotion_eligible": False, "models": {}}
    for name, path in models.items():
        model, med, sc, thr = cmp.load_model(path)
        s = cmp.scores(model, med, sc, SID)
        fp = int((s >= thr).sum())
        n = len(s)
        out["models"][name] = {"threshold": thr, "flows": n, "false_positives": fp,
                               "fpr": fp / n, "fpr_ci95_upper": loco.wilson(fp, n)[1],
                               "score_min": float(np.min(s)), "score_median": float(np.median(s)), "score_max": float(np.max(s))}
        print(name, fp, "of", n, "flagged", flush=True)
    out_path = CANDIDATES / f"heldout-{SID}-20261206.json"
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print("written", out_path, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
