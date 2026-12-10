"""Detection vs forged-region size for the deployed model (p2e), from scores already on disk.

    python report_v2/measured/region_size.py      -> report_v2/measured/region_size_p2e.json

Joins outputs_bench/p2e_full/scores.npz (bench split, same case order as tw.bench.load_cases with the extras below)
with the forgery masks in D:/tw_data/bench/bench, then reports the share caught at the per-class 1 % and 5 %
false-alarm thresholds by mask area. Read-only: scores nothing, trains nothing.
"""
import json, os, sys

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from tw.bench import load_cases  # noqa: E402

EXTRAS = ["genfill_lama_rgb", "genfill_lama_all", "genfill_sd_rgb", "genfill_sd_all", "small_classical",
          "genfill_lama_all_small"]                      # the order used for outputs_bench/p2e_full (tools/kaggle_p2e.py)
BINS = [(1, 16), (16, 36), (36, 64), (64, 144), (144, 256), (256, 576), (576, 4097)]   # pixels; ~side 4,6,8,12,16,24 px


def main():
    Z = np.load(os.path.join(ROOT, "outputs_bench/p2e_full/scores.npz"))
    M = load_cases("bench", EXTRAS)
    assert len(M["label"]) == len(Z["score"]) and (M["attack"] == Z["attack"]).all(), "case order does not match"
    n = len(M["label"])
    area = np.unpackbits(M["mask"], axis=1)[:, :4096].reshape(n, -1).sum(1)
    s, t1, t5 = Z["score"], Z["t1"], Z["t5"]
    forged = (M["kind"] == "main") & (M["label"] == 1)
    out = {"model": "p2e", "source": "outputs_bench/p2e_full/scores.npz + bench masks", "bins": []}
    for lo, hi in BINS:
        sel = forged & (area >= lo) & (area < hi)
        if not sel.any():
            continue
        out["bins"].append({"area_px": [lo, hi - 1], "approx_side_px": [round(lo ** .5, 1), round((hi - 1) ** .5, 1)],
                            "cases": int(sel.sum()), "caught_at_fpr5": round(float(np.mean(s[sel] > t5[sel])), 4),
                            "caught_at_fpr1": round(float(np.mean(s[sel] > t1[sel])), 4)})
    # smallest bin from which >= 90 % / 80 % are caught at the 5 % threshold, and stays there
    for target in (0.8, 0.9):
        ok = [b["caught_at_fpr5"] >= target for b in out["bins"]]
        first = next((i for i in range(len(ok)) if all(ok[i:])), None)
        out[f"smallest_area_caught_{int(target * 100)}pct_at_fpr5"] = None if first is None else out["bins"][first]["area_px"]
    json.dump(out, open(os.path.join(os.path.dirname(__file__), "region_size_p2e.json"), "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
