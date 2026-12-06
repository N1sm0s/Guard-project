"""Combined CIC + UNSW check with the three IAT features removed (9 shared features).

Reason: in UNSW the three IAT features are the same value per row (dur / (packets - 1)), so they add
mapping noise rather than information. This variant keeps the first nine shared features and otherwise runs
tools/combined_cic_unsw.py unchanged (same split, same control, same threshold rule, same models).
Removed columns: Flow IAT Mean, Fwd IAT Mean, Bwd IAT Mean.
Friday (test) and Thursday are not used.

Registration: docs/nn-registrations/combined-cic-unsw-no-iat-20261206.json
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import combined_cic_unsw as cu  # noqa: E402
import transfer_cic_to_unsw as t  # noqa: E402

KEEP = 9  # first nine columns of CIC_FEATURES: the three IAT features are the last three


_orig_cic_rows = t.cic_rows
_orig_unsw_rows = t.unsw_rows


def _cic9(name, start, end):
    x, y = _orig_cic_rows(name, start, end)
    return x[:, :KEEP], y


def _unsw9():
    x, y, c = _orig_unsw_rows()
    return x[:, :KEEP], y, c


if __name__ == "__main__":
    t.cic_rows = _cic9
    t.unsw_rows = _unsw9
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        ROOT / "outputs" / "cicids2017" / "combined-cic-unsw-no-iat")
    sys.exit(cu.main([str(out)]))
