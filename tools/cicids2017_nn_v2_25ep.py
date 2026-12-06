"""Test whether the MLP on split v2 is under-trained: same model, data and threshold rule as
tools/cicids2017_nn_v2.py, but 25 epochs instead of 8. VALIDATION only (Wednesday second half).

Implemented as a wrapper so the registered script (cicids2017_nn_v2.py) stays unchanged.
Friday (test) and Thursday are not loaded.

Registration: docs/nn-registrations/cicids2017-nn-v2-25ep-20261206.json
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cicids2017_nn_v2 as nn2  # noqa: E402

EPOCHS_LONG = 25

if __name__ == "__main__":
    nn2.EPOCHS = EPOCHS_LONG
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        Path(__file__).resolve().parents[1] / "outputs" / "cicids2017" / "validation-v2-nn-25ep")
    sys.exit(nn2.main(["--out", str(out)]))
