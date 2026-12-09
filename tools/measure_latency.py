"""Service latency as a user sees it: start the app in-process, verify N real tiles, write the timings.

    python tools/measure_latency.py --model p2c [--n 30]      -> outputs_<model>/service_latency.json
Run it on an otherwise idle laptop; the number goes into the report.
"""
import argparse, io, json, os, platform, statistics, sys, tempfile, time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fastapi.testclient import TestClient  # noqa: E402

from tw import provenance as P  # noqa: E402
from tw import service as SV    # noqa: E402
from tw.splits import all_tiles, splits  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("--model", default="p2c"); ap.add_argument("--n", type=int, default=30)
a = ap.parse_args()
det_path = f"outputs_{a.model}/detector.pkl"
t0 = time.perf_counter()
det = SV.load_detector(det_path)
load_s = time.perf_counter() - t0
wd = tempfile.mkdtemp(prefix="tw_lat_")
SV.CFG.update(detector=det_path, det=det, keydir=os.path.join(wd, "k"), anchor=P.TrustAnchor(os.path.join(wd, "k")),
              ledger_path=None, ledger=None)
c = TestClient(SV.build_app())
X, _, _ = all_tiles()
idx = splits()["bench"][: a.n + 1]
ms = []
for k, gi in enumerate(idx):
    b = io.BytesIO(); np.save(b, np.asarray(X[gi]))
    t = time.perf_counter()
    r = c.post("/verify", files={"tile": ("t.npy", b.getvalue())})
    assert r.status_code == 200
    if k:                                   # first request is the warm-up
        ms.append((time.perf_counter() - t) * 1e3)
res = {"model": det_path, "n": len(ms), "model_load_s": round(load_s, 2), "verify_ms_median": statistics.median(ms),
       "verify_ms_p95": float(np.percentile(ms, 95)), "verify_ms_max": max(ms),
       "cpu": platform.processor(), "threads": os.cpu_count()}
json.dump(res, open(f"outputs_{a.model}/service_latency.json", "w"), indent=1)
print(json.dumps(res))
