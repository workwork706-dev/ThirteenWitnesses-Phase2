"""Per-tile forensic analysis time, two detectors interleaved in ONE process on the same 40 tiles (5 rounds),
so background load hits both equally.  python report_v2/measured/speed_paired.py p2c p2e -> speed_paired.json
"""
import json, os, statistics, sys, time

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT); os.chdir(ROOT)
from tw import service as SV            # noqa: E402
from tw.splits import all_tiles, splits  # noqa: E402
ms = sys.argv[1:] or ["p2c", "p2e"]
X, _, _ = all_tiles(); tiles = [np.ascontiguousarray(X[g]).astype(np.float32) for g in splits()["bench"][:40]]
D = {m: SV.load_detector(f"outputs_{m}/detector.pkl") for m in ms}
for m in ms: D[m].analyse(tiles[0])                          # warm-up
T = {m: [] for m in ms}
for rnd in range(5):
    for w in tiles:
        for m in (ms if rnd % 2 == 0 else ms[::-1]):
            t = time.perf_counter(); D[m].analyse(w); T[m].append((time.perf_counter() - t) * 1e3)
res = {m: {"n": len(T[m]), "ms_median": round(statistics.median(T[m]), 1), "ms_p95": round(float(np.percentile(T[m], 95)), 1)}
       for m in ms}
res["ratio_median"] = round(res[ms[1]]["ms_median"] / res[ms[0]]["ms_median"], 3)
json.dump(res, open(os.path.join(ROOT, "report_v2/measured/speed_paired.json"), "w"), indent=1)
print(json.dumps(res))
