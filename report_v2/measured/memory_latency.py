"""In-process forensic path: memory and per-tile analysis time for one detector (not the service).
    python report_v2/measured/memory_latency.py p2e  -> report_v2/measured/memory_latency_p2e.json
Run on an otherwise idle laptop.
"""
import json, os, platform, statistics, sys, time

import numpy as np
import psutil

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT); os.chdir(ROOT)
m = sys.argv[1] if len(sys.argv) > 1 else "p2e"
proc = psutil.Process()
base = proc.memory_info().rss / 2**20
from tw import service as SV            # noqa: E402
from tw.splits import all_tiles, splits  # noqa: E402
X, _, _ = all_tiles(); idx = splits()["bench"][:41]
tiles = [np.ascontiguousarray(X[g]).astype(np.float32) for g in idx]
pre = proc.memory_info().rss / 2**20
path = f"outputs_{m}/detector.pkl"
t0 = time.perf_counter(); det = SV.load_detector(path); load = time.perf_counter() - t0
after = proc.memory_info().rss / 2**20; peak = after; ms = []
for k, w in enumerate(tiles):
    t = time.perf_counter(); det.analyse(w); dt = (time.perf_counter() - t) * 1e3
    if k: ms.append(dt)
    peak = max(peak, proc.memory_info().rss / 2**20)
res = {"what": f"in-process forensic path, {path}, 40 benchmark tiles, single process (not the service)",
       "python_baseline_rss_mb": round(base, 1), "model_load_delta_mb": round(after - pre, 1),
       "rss_after_model_load_mb": round(after, 1), "peak_rss_mb": round(peak, 1), "model_load_s": round(load, 2),
       "analyse_ms_median": round(statistics.median(ms), 1), "analyse_ms_p95": round(float(np.percentile(ms, 95)), 1),
       "model_file_kb": round(os.path.getsize(path) / 1024), "cpu": platform.processor(), "logical_cpus": os.cpu_count()}
json.dump(res, open(os.path.join(ROOT, f"report_v2/measured/memory_latency_{m}.json"), "w"), indent=1)
print(json.dumps(res))
