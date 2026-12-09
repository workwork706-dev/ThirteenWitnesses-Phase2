"""Black-box evasion test (plan item A9): can an attacker who can QUERY our score tune a forgery until it passes?

    python tools/evasion.py --model p2c [--per-family 40] [--budget 200]      -> outputs_bench/<model>_evasion/

Threat model (stronger than a real attacker): unlimited access to the exact forensic score of our deployed model,
a query budget, and knowledge of our physics (it may launder the whole tile). It starts from a forgery we catch and
searches 6 post-processing knobs on it:
    feather   seam alpha-blend width             blur      Gaussian blur inside the edited region
    noise     tile-matched noise inside the region  match  pull each band's region mean/std toward its surroundings
    launder   light blur of the whole tile        requant   DN quantisation step of the whole tile
Constraint: the forgery must survive: the edit kept inside the region is at least KEEP (50 %) of the original edit
(L2 over the mask), else the query counts but the candidate is not allowed to win.
Search: 20 % random draws, then (1+1) Gaussian steps around the best point. Success = score below the deployed
alarm threshold (5 % false-alarm level, per-class max policy). Reported per family and per query budget.
Cases: a fixed random draw of frozen-benchmark forgeries (sources never trained on), the SAME cases for every model,
so models compare paired. "evaded@B" counts a case as evaded if the model misses it after at most B queries,
including forgeries it already missed before the attack (reported separately as missed@0).
"""
import argparse, json, os, pickle, sys, time
from concurrent.futures import ProcessPoolExecutor

import cv2
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

KEEP = 0.5
BUDGETS = [10, 25, 50, 100, 200]
G = {}


def _init(det_path):
    from threadpoolctl import threadpool_limits
    cv2.setNumThreads(1); G["lim"] = threadpool_limits(1)
    from tw.cli import load_detector
    G["det"] = load_detector(det_path)


from tw.attacks import postprocess as apply, kept_ratio as kept   # noqa: E402


def attack(job):
    k, x0, xf, m, budget, seed = job
    det = G["det"]
    rng = np.random.default_rng(seed)
    def score(x):
        s = det.analyse(x)[0]
        return s, det.thresholds_for(x)[0]["fpr5"]
    s0, t0 = score(xf)
    best, best_th, hist, first = s0 / t0, np.zeros(6), [s0 / t0], (0 if s0 < t0 else None)
    for q in range(budget):
        th = rng.random(6) if q < budget // 5 else np.clip(best_th + rng.normal(0, 0.15, 6), 0, 1)
        xa = apply(th, x0, xf, m)
        if kept(x0, xf, xa, m) < KEEP:
            hist.append(best); continue
        s, t = score(xa)
        if s / t < best:
            best, best_th = s / t, th
        hist.append(best)
        if best < 1 and first is None:
            first = q + 1
    return {"k": k, "s0_ratio": s0 / t0, "best_ratio": best, "first_success": first, "theta": best_th.tolist(),
            "evaded_at": {b: bool(min(hist[:b + 1]) < 1) for b in [0] + BUDGETS if b <= budget}}


def bench_cases(per_family, seed=0):
    from tw.bench import bench_dir
    from tw.splits import all_tiles
    X = all_tiles()[0]
    d = bench_dir("bench")
    files = {"main": (np.load(f"{d}/X.npy", mmap_mode="r"), np.load(f"{d}/meta.npz")),
             "lama_all": (np.load(f"{d}/genfill_lama_all_X.npy", mmap_mode="r"), np.load(f"{d}/genfill_lama_all_meta.npz")),
             "sd_all": (np.load(f"{d}/genfill_sd_all_X.npy", mmap_mode="r"), np.load(f"{d}/genfill_sd_all_meta.npz"))}
    rng = np.random.default_rng(seed)
    jobs = []
    for fam in ["splice", "copy_move", "inpaint", "smooth_splice", "spectral_lift", "lama_all", "sd_all"]:
        BX, M = files[fam] if fam in files else files["main"]
        sel = np.where((M["kind"] == "main") & (M["attack"] == fam) & (M["label"] == 1))[0]
        for row in rng.choice(sel, min(per_family, len(sel)), replace=False):
            row, src = int(row), int(M["src"][row])
            xf = np.asarray(BX[row], np.float32)
            m = np.unpackbits(M["mask"][row])[:4096].reshape(64, 64)
            jobs.append((fam, np.asarray(X[src], np.float32), xf, m))
    return jobs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="p2c"); ap.add_argument("--per-family", type=int, default=40)
    ap.add_argument("--budget", type=int, default=200)
    ap.add_argument("--workers", type=int, default=int(os.environ.get("TW_WORKERS", "6")))
    a = ap.parse_args()
    det_path = f"outputs_{a.model}/detector.pkl"
    cases = bench_cases(a.per_family)
    jobs = [(k, x0, xf, m, a.budget, 1000 + k) for k, (_, x0, xf, m) in enumerate(cases)]
    t0 = time.time()
    with ProcessPoolExecutor(a.workers, initializer=_init, initargs=(det_path,)) as ex:
        res = list(ex.map(attack, jobs, chunksize=1))
    out = f"outputs_bench/{a.model}_evasion"; os.makedirs(out, exist_ok=True)
    fams = [c[0] for c in cases]
    summary = {"model": a.model, "budget": a.budget, "keep": KEEP, "cases": len(res), "seconds": round(time.time() - t0),
               "per_family": {}}
    for f in dict.fromkeys(fams):
        R = [r for r, ff in zip(res, fams) if ff == f]
        summary["per_family"][f] = {"n": len(R), **{f"evaded@{b}": round(float(np.mean([r["evaded_at"][b] for r in R])), 3)
                                                  for b in [0] + BUDGETS if b <= a.budget},
                                    "median_best_ratio": round(float(np.median([r["best_ratio"] for r in R])), 3)}
    allR = res
    summary["all"] = {f"evaded@{b}": round(float(np.mean([r["evaded_at"][b] for r in allR])), 3) for b in [0] + BUDGETS if b <= a.budget}
    th = np.array([r["theta"] for r in res if r["best_ratio"] < 1])
    if len(th):
        summary["winning_knobs_mean"] = dict(zip(["feather", "blur", "noise", "match", "launder", "requant"], np.round(th.mean(0), 2).tolist()))
    json.dump(summary, open(f"{out}/evasion.json", "w"), indent=1)
    json.dump([{**r, "family": f} for r, f in zip(res, fams)], open(f"{out}/evasion_cases.json", "w"))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
