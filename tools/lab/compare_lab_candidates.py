"""Compare lab candidates v1 and v2 on the same evaluation data (research only).

Same benign check (sess-benign-08) and same attack shards for both models. Each model uses its own
registered threshold; a common threshold (v1's) is also reported. Attacks are marked seen/unseen per model:
v1 was not trained on the three 06.12.2026 re-run scan shards, v2 was.
Registration: docs/nn-registrations/lab-candidates-compare-20261206.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "tools" / "lab")]
import loco_ctu13_diagnostic as loco  # noqa: E402
import train_lab_candidate_v2 as v2mod  # noqa: E402

SHARDS = ROOT / "outputs" / "lab" / "shards"
CANDIDATES = ROOT / "outputs" / "lab" / "candidates"
CHECK = "sess-benign-08"
V1_ATTACKS = ["sess-udp-03", "seg-68b743878383", "seg-96dc621453ef", "real-flood-02", "real-flood-03",
              "real-scan-01", "real-scan-02", "real-scan-03", "real-scan-04", "real-ssh-01", "real-ssh-02"]
EVAL_ATTACKS = v2mod.ATTACK_SHARDS  # identical attack set for both models
R2 = {"real-scan-01-r2", "real-scan-02-r2", "real-scan-03-r2"}


def load_model(path: Path):
    ck = torch.load(path, map_location="cpu", weights_only=False)
    model = loco.tv.MLP(len(ck["kept_indices"]), hidden_width=ck["hidden_width"])
    model.load_state_dict(ck["state_dict"])
    model.eval()
    return model, np.array(ck["median"], dtype=np.float32), np.array(ck["scale"], dtype=np.float32), float(ck["threshold"])


def scores(model, median, scale, sid: str) -> np.ndarray:
    x, _ = v2mod.load(sid)
    return loco.score(model, median, scale, x, "cpu")


def main() -> int:
    m1 = load_model(CANDIDATES / "lab-mlp-candidate-v1.pt")
    m2 = load_model(CANDIDATES / "v2" / "lab-mlp-candidate-v2.pt")
    out = {}
    for name, (model, med, sc, thr) in {"v1": m1, "v2": m2}.items():
        bg = scores(model, med, sc, CHECK)
        fp_own = int((bg >= thr).sum()); n = len(bg)
        fp_common = int((bg >= m1[3]).sum())
        per = {}
        for sid in EVAL_ATTACKS:
            s = scores(model, med, sc, sid)
            per[sid] = {"flows": len(s), "seen_in_training": sid in (V1_ATTACKS if name == "v1" else EVAL_ATTACKS),
                        "recall_own": float((s >= thr).mean()), "recall_common": float((s >= m1[3]).mean())}
        unseen = [sid for sid in EVAL_ATTACKS if not per[sid]["seen_in_training"]]
        tot = sum(per[s]["flows"] for s in EVAL_ATTACKS)
        hit_own = sum(per[s]["recall_own"] * per[s]["flows"] for s in EVAL_ATTACKS)
        hit_common = sum(per[s]["recall_common"] * per[s]["flows"] for s in EVAL_ATTACKS)
        out[name] = {"threshold_own": thr, "check_flows": n,
                     "check_fp_own": fp_own, "check_fpr_own": fp_own / n, "check_fpr_own_ci95_upper": loco.wilson(fp_own, n)[1],
                     "check_fp_common": fp_common, "check_fpr_common": fp_common / n,
                     "attack_recall_all_own": hit_own / tot, "attack_recall_all_common": hit_common / tot,
                     "attack_flows_all": tot, "unseen_attack_shards": unseen, "per_shard": per}
    out["threshold_common"] = m1[3]
    out["research_only"] = True
    out["promotion_eligible"] = False
    out_path = CANDIDATES / "compare-v1-v2-20261206.json"
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    for k in ("v1", "v2"):
        r = out[k]
        print(k, "FPR own", round(r["check_fpr_own"] * 100, 2), "% (ci95 up", round(r["check_fpr_own_ci95_upper"] * 100, 2),
              "%) | FPR common", round(r["check_fpr_common"] * 100, 2), "% | attack recall own", round(r["attack_recall_all_own"] * 100, 2),
              "% common", round(r["attack_recall_all_common"] * 100, 2), "%", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
