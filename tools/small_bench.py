"""Small-forgery test set (plan item A7) on the 400 benchmark sources, plus a determinism check.

    python tools/small_bench.py check            # re-forge a sample of frozen benchmark cases, must match bit for bit
    python tools/small_bench.py build            # -> D:/tw_data/bench/bench/small_classical_X.npy + _meta.npz
    python tools/small_bench.py build final      # same on the sealed final split (needs TW_OPEN_FINAL=yes)

Every classical family is re-run with its region size scaled to 25-60 % (edits roughly 3 to 19 px across instead of
12 to 32). Same attacker-side ranges and regression as the frozen benchmark (tw.bench.build, seed 7), different
seeds, so the cases are new. Score it as an extra family:
    python -m tw.bench score --split bench --detector D --out O --extra small_classical genfill_lama_small
"""
import json, os, pickle, sys, time
from concurrent.futures import ProcessPoolExecutor

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tw import attacks as A                                   # noqa: E402
from tw import work as W                                      # noqa: E402
from tw.bench import ALL, LA, WORKERS, _forge_job, bench_dir, value_range   # noqa: E402
from tw.splits import all_tiles, splits                       # noqa: E402


def frozen_jobs(split="bench", n_launder=80, seed=7):
    """Replays tw.bench.build's job list and attacker state exactly."""
    X, y, _ = all_tiles(); S = splits()
    src, atk = S[split], S["attacker"]
    rng = np.random.default_rng(seed)
    LO, HI = value_range(atk, X, rng)
    lift = A.SpectralLift(np.stack([np.asarray(X[i], np.float32) for i in rng.choice(atk, 600, replace=False)]), rng)
    jobs = []
    for n, gi in enumerate(src):
        for a in ["clean"] + ALL:
            jobs.append((int(gi), a, int(rng.choice(atk)), int(rng.integers(2**31)), None))
        if n < n_launder:
            fa = LA[n % len(LA)]
            dn, sd = int(rng.choice(atk)), int(rng.integers(2**31))
            for op, levels in A.LAUNDER.items():
                for lv in levels:
                    jobs.append((int(gi), "clean", 0, 0, (op, lv)))
                    jobs.append((int(gi), fa, dn, sd, (op, lv)))
    return jobs, {"LO": LO, "HI": HI, "lift": lift}, src, atk, y


def check(n=120):
    jobs, state, *_ = frozen_jobs()
    BX = np.load(os.path.join(bench_dir("bench"), "X.npy"), mmap_mode="r")
    idx = np.random.default_rng(1).choice(len(jobs), n, replace=False)
    W.init(pickle.dumps(state))
    bad = [int(k) for k in idx if not np.array_equal(_forge_job(jobs[k])[0], BX[k])]
    print(json.dumps({"checked": n, "mismatches": len(bad), "first": bad[:5]}))
    return not bad


def build(split="bench", seed=31):
    if split == "final" and os.environ.get("TW_OPEN_FINAL") != "yes":
        sys.exit("the final split is sealed")
    _, state, src, atk, y = frozen_jobs(split)
    rng = np.random.default_rng(seed)
    jobs, meta = [], []
    for gi in src:
        for a in ALL:
            jobs.append((int(gi), a + "~s", int(rng.choice(atk)), int(rng.integers(2**31)), None))
            meta.append((a + "_small", int(gi)))
    d = bench_dir(split)
    BX = np.lib.format.open_memmap(os.path.join(d, "small_classical_X.part.npy"), "w+", np.uint16, (len(jobs), 13, 64, 64))
    masks = np.zeros((len(jobs), 512), np.uint8)
    t0 = time.time()
    with ProcessPoolExecutor(WORKERS, initializer=W.init, initargs=(pickle.dumps(state),)) as ex:
        for k, (x, m) in enumerate(ex.map(_forge_job, jobs, chunksize=16)):
            BX[k] = x; masks[k] = m
    BX.flush(); del BX
    os.replace(os.path.join(d, "small_classical_X.part.npy"), os.path.join(d, "small_classical_X.npy"))
    att, g = map(np.array, zip(*meta)); n = len(jobs)
    area = np.unpackbits(masks, axis=1)[:, :4096].sum(1)
    np.savez(os.path.join(d, "small_classical_meta.npz"), kind=np.array(["main"] * n), attack=att, label=np.ones(n, int),
             src=g.astype(int), cls=y[g.astype(int)], op=np.array([""] * n), level=np.zeros(n), mask=masks)
    print(json.dumps({"cases": n, "seconds": round(time.time() - t0), "mask_px_median": int(np.median(area)),
                      "mask_px_p10_p90": [int(np.percentile(area, 10)), int(np.percentile(area, 90))],
                      "empty_masks": int((area == 0).sum())}))


if __name__ == "__main__":
    {"check": check, "build": build}[sys.argv[1]](*sys.argv[2:3])
