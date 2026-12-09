"""Phase 2 data splits over ALL 21,600 EuroSAT-MS tiles of the Hugging Face mirror.

The mirror's shards are sorted by land-cover class (each holds 2-4 of the 10 classes), so splitting by shard
would leave classes out. Every split below is drawn per class from one global index.

Global index = concatenation of shards in this order: train, train1, train2, train3, test, test1
(so the Phase 1 "pool" = test + test1 starts at 16,200, in the same order Phase 1 used).

Splits (disjoint, seeded, written once to D:/tw_data/splits_p2.npz and never regenerated):
  bench   : the 400 Phase 1 test sources (pool permutation, seed 0), kept to compare old and new models
  final   : 10 % of each class, sealed: opened ONCE after the feature freeze (tools/final_test.py)
  attacker: 100 per class: donors and the spectral-lift regression; the defender never trains on them
  calib   : 200 per class clean tiles for conformal thresholds (global and per class)
  train   : everything else
"""
import os
import numpy as np

from .data import CLASSES, DATA_DIR, tiles

ORDER = ["train", "train1", "train2", "train3", "test", "test1"]
ALL_X = os.path.join(DATA_DIR, "all_X.npy")
ALL_META = os.path.join(DATA_DIR, "all_meta.npz")
SPLITS = os.path.join(DATA_DIR, "splits_p2.npz")


def all_tiles():
    """Memory-mapped X [21600,13,64,64] uint16, y, filenames, in global index order."""
    if not (os.path.exists(ALL_X) and os.path.exists(ALL_META)):
        parts = [tiles(s) for s in ORDER]
        n = sum(len(p[1]) for p in parts)
        out = np.lib.format.open_memmap(ALL_X + ".part.npy", "w+", np.uint16, (n, 13, 64, 64))
        k = 0
        for X, _, _ in parts:
            for a in range(0, len(X), 500):
                b = min(a + 500, len(X)); out[k + a:k + b] = X[a:b]
            k += len(X)
        out.flush(); del out
        os.replace(ALL_X + ".part.npy", ALL_X)
        np.savez(ALL_META, y=np.concatenate([p[1] for p in parts]), f=np.concatenate([p[2] for p in parts]))
    m = np.load(ALL_META)
    return np.load(ALL_X, mmap_mode="r"), m["y"], m["f"]


def phase1_bench():
    """Global indices of the 400 Phase 1 test sources (tw.run_eval defaults: seed 0, 250/250/200/400)."""
    off = sum(len(tiles(s)[1]) for s in ORDER[:4])
    order = np.random.default_rng(0).permutation(sum(len(tiles(s)[1]) for s in ORDER[4:]))
    return np.sort(order[700:1100] + off)


def splits():
    if os.path.exists(SPLITS):
        d = np.load(SPLITS)
        return {k: d[k] for k in d.files}
    _, y, _ = all_tiles()
    rng = np.random.default_rng(2026)
    bench = phase1_bench()
    used = np.zeros(len(y), bool); used[bench] = True
    S = {"bench": bench, "final": [], "attacker": [], "calib": [], "train": []}
    for c in range(len(CLASSES)):
        idx = rng.permutation(np.where((y == c) & ~used)[0])
        nf = int(round(0.10 * (y == c).sum()))
        S["final"].append(idx[:nf]); S["attacker"].append(idx[nf:nf + 100])
        S["calib"].append(idx[nf + 100:nf + 300]); S["train"].append(idx[nf + 300:])
    for k in ("final", "attacker", "calib", "train"):
        S[k] = np.sort(np.concatenate(S[k]))
    allv = np.concatenate(list(S.values()))
    assert len(allv) == len(np.unique(allv)) == len(y), "splits overlap or miss tiles"
    np.savez(SPLITS, **S)
    return S


if __name__ == "__main__":
    S = splits()
    _, y, _ = all_tiles()
    print("split     n      per class")
    for k, v in S.items():
        print(f"{k:<9}{len(v):>6}  {np.bincount(y[v], minlength=10).tolist()}")
