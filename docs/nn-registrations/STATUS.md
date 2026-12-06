# Registrations: status table (as of 2026-12-06)

One row per registration file in this folder. The **Status in file** column is copied verbatim from the JSON `status` field. The **Known state** column is what the session journal and the run logs show; it is only filled where it was checked during the 06.12.2026 session. Where the two differ, the file is out of date and should be corrected by an appended note, not by editing history.

Criteria and decisions are in each file. Nothing here promotes a model. Friday test: not run, by user decision.

| Registration | Status in file | Known state (checked 06.12.2026) |
|---|---|---|
| adoption-q995-dev-20261206 | development_adoption_only | Adopts q = 0.995 threshold for development only |
| cicids2017-baselines-validation-20261203 | preregistered_before_run | not re-checked |
| cicids2017-dev-analysis-20261206 | preregistered_before_run | not re-checked |
| cicids2017-family-holdout-dev-20261206 | preregistered_before_run | not re-checked |
| cicids2017-family-holdout-famweight-dev-20261206 | preregistered_before_run | not re-checked |
| cicids2017-family-holdout-nn-dev-20261206 | preregistered_before_run | not re-checked |
| cicids2017-nn-v2-20261206 | preregistered_before_run | not re-checked |
| cicids2017-nn-v2-25ep-20261206 | preregistered_before_run | not re-checked |
| cicids2017-nn-v2-famweight-20261206 | preregistered_before_run | not re-checked |
| cicids2017-split-20261203 | preregistered_before_any_run | not re-checked |
| cicids2017-split-v2-20261203 | preregistered_before_run | not re-checked |
| combined-cic-unsw-20261206 | preregistered_before_run | not re-checked |
| combined-cic-unsw-no-iat-20261206 | preregistered_before_run | not re-checked |
| fresh-host-short-capture-resource-check-20261206 | preregistered_before_run | not re-checked |
| lab-benign13b-background-20261206 | ingested_and_scored | 480 benign UDP flows, 0 attack; UDP false positives 120/480 (see lab-boost-candidate result) |
| lab-benign14-ssh-background-20261206 | ingested_and_scored_informational | 22 killed SSH attempts excluded (journal rule) |
| lab-benign15-http-background-20261206 | ingested_and_scored_informational | HTTP background, informational |
| lab-benign16-mixed-background-20261206 | ingested_scored_clean_informational | UDP false positives 899/914; decision on the 22 killed attempts recorded in file |
| lab-boost-candidate-20261206 | run_informational | Boosting candidate, threshold 0.04260282784952268; committed b0dd793 |
| lab-boost-no-bytes-per-pkt-20261206 | run_informational | Ablation; UDP unchanged; manifest name mislabelled (noted in file) |
| lab-boost-no-port53-20261206 | run_informational | Ablation; result identical to base (commit a1c042a) |
| lab-boost-udp-balance-20261206 | run_informational | UDP attack cap 3248; UDP 914/914, test 3/778 (commit eaafde9) |
| lab-candidates-compare-20261206 | preregistered_before_run | not re-checked |
| lab-mlp-candidate-v2-20261206 | preregistered_development_only | development only |
| lab-mlp-candidate-v3-20261206 | preregistered_development_only | development only |
| lab-mlp-candidate-v4-20261206 | preregistered_development_only | development only; checkpoint recorded in file |
| lab-script-fixes-20261206 | fixed copies, not run | `_fixed` capture scripts (commit 9983f82); originals unchanged |
| lab-udp-heldout-background-20261206 | run1_failed_v2_registered_not_run | Run 1 invalid (responder not started, stopped manually). Run v2 was executed 15:27:55Z; the status text is stale on this point |
| lab-udp-heldout-scoring-20261206 | run_informational | Held-out UDP v2: 0/398 flagged, Wilson upper 0.96%; 398 flows = 396 single + 2 with port reuse |
| lab-udp-port-size-separation-20261206 | preregistered_capture_script_ready_not_run | **Run in progress** (started 16:18:41Z, expected end about 16:50Z). Status in file is stale until the run is scored |
| threshold-grid-gb-20261206 | preregistered_before_run | not re-checked |
| transfer-cic-to-unsw-20261206 | preregistered_before_run | not re-checked |
| unsw-only-indomain-20261206 | preregistered_before_run | not re-checked |

## Stale or open items

- **lab-udp-port-size-separation-20261206**: status in file says "not run"; the run is in progress. Update after scoring, by appended note.
- **lab-udp-heldout-background-20261206**: status text still describes v2 as "registered, not run"; v2 has run and is scored in lab-udp-heldout-scoring-20261206.
- The CIC and threshold-grid files were not re-checked in this session; their status is what the file says.
- Capture scripts that do not stop their own responder: `lab_udp_sep_elevated.ps1` (running, unchanged) and `lab_udp_heldout_v2_elevated.ps1`. The new `lab_udp_sep_v2_elevated.ps1` (sha256 F9B106B1EF01159AC41D25D5B2DFC001AC6E7371F76F85DA3D008D5C6D61C639) adds the responder stop; it is not registered or run yet.


## Update 2026-12-06: udp53 size finding (corrected)
- The earlier same-set result (lab-udp53-same-set-20261206) and the v2 size/ablation run (lab-udp53-v2-size-ablation-20261206) are INVALID: the fold included the held-out udp53 shards in training. Outputs moved to *-INVALID-training-bug.
- Corrected rerun on the identical shard set (lab-udp53-same-set-rerun-20261206): removing size features drops udp53 recall to 0.000 on v1 AND on v2. The size dependence is not caused by frame copies.
- Size-only model (M2): v1 recall 1.000, v2 recall 0.615 (both still pass the registered C1 and C2 criteria). Copy removal changes the size-only recall; to be checked.
- The earlier conclusion 'depends on training families' is withdrawn: it came from the bug.

## Update 2026-12-06: training composition
- lab-training-composition-20261206 run on v2: udp53 held-out recall depends on the flood family (flood-03). Without flood the recall is 0.000; without scan it stays 0.615. T5 (no attacks) is invalid as a reference.

## Update 2026-12-06: composition without size
- lab-training-composition-nosize-20261206: without size features udp53 held-out recall is 0.000 in T1, T2 and T3. The udp53 detection relies on size features; the flood dependence is part of that signal. No composition detects udp53 without size in this lab data.
