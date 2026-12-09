"""Score ONE extra case file with a detector, without re-scoring the whole benchmark, and report it against the
clean tiles already scored in outputs_bench/<model>_full/scores.npz (same detector, same thresholds policy).

    python tools/score_extra.py --model p2e --extra genfill_sd_all_small
        -> outputs_bench/<model>_<extra>/scores.npz + summary.json
"""
import argparse, json, os, pickle, sys, time
from concurrent.futures import ProcessPoolExecutor

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tw import bench as B          # noqa: E402
from tw import work as W           # noqa: E402
from tw.cli import load_detector   # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--model", required=True); ap.add_argument("--extra", required=True)
    ap.add_argument("--split", default="bench")
    a = ap.parse_args()
    det = load_detector(f"outputs_{a.model}/detector.pkl")
    d = B.bench_dir(a.split)
    M = dict(np.load(os.path.join(d, f"{a.extra}_meta.npz"))); n = len(M["label"])
    f = os.path.join(d, f"{a.extra}_X.npy")
    out = np.zeros((n, 5)); t0 = time.time()
    state = pickle.dumps({"LO": None, "HI": None, "det": det, "bench_x": f})
    with ProcessPoolExecutor(B.WORKERS, initializer=W.init, initargs=(state,)) as ex:
        for k, r in enumerate(ex.map(B._score_job, list(range(n)), chunksize=16)):
            s, _hit, t1, t5, cp, _ms = r
            out[k] = (s, t1, t5, cp, _ms)
    s, t1, t5 = out[:, 0], out[:, 1], out[:, 2]
    Z = np.load(f"outputs_bench/{a.model}_full/scores.npz")
    cl = (Z["kind"] == "main") & (Z["label"] == 0)
    res = {"model": a.model, "extra": a.extra, "cases": n, "seconds": round(time.time() - t0),
           "auc_vs_clean": B._auc(Z["score"][cl], s),
           "caught_fpr5": float(np.mean(s > t5)), "caught_fpr1": float(np.mean(s > t1)),
           "clean_reference": f"outputs_bench/{a.model}_full/scores.npz (400 clean main tiles)"}
    od = f"outputs_bench/{a.model}_{a.extra}"; os.makedirs(od, exist_ok=True)
    np.savez(os.path.join(od, "scores.npz"), score=s, t1=t1, t5=t5, cls_pred=out[:, 3].astype(int),
             attack=M["attack"], src=M["src"], label=M["label"])
    json.dump(res, open(os.path.join(od, "summary.json"), "w"), indent=1)
    print(json.dumps(res))
