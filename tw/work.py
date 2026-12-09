"""Shared worker state for parallel forging / feature extraction (Windows spawn-safe).

The main process pickles a small state dict (physics model, detector, value ranges, spectral-lift regression)
and every worker opens the tile file memory-mapped, so tiles are never copied between processes.
"""
import os
import pickle

import numpy as np

from . import attacks as A

S = {}


def init(state_bytes):
    # one thread per worker: spawned children re-import the main module (and sklearn's OpenMP) before this runs,
    # so an environment variable set here is too late; threadpoolctl limits the already-loaded pools.
    import cv2
    from threadpoolctl import threadpool_limits
    cv2.setNumThreads(1)
    S["_limits"] = threadpool_limits(1)
    S.update(pickle.loads(state_bytes))
    from .splits import all_tiles
    S["X"] = all_tiles()[0]
    if S.get("bench_x"):
        S["BX"] = np.load(S["bench_x"], mmap_mode="r")
    for name, (xp, mp) in S.get("gen", {}).items():          # pre-generated forgeries (tw.genfill / Kaggle SD)
        S[f"gen:{name}"] = (np.load(xp, mmap_mode="r"), np.unpackbits(np.load(mp)["mask"], axis=1)[:, :4096].reshape(-1, 64, 64))


def as_dn(x, ref, LO, HI):
    """Forger saves a plausible L1C product: integer DN within each band's natural range, widened to the
    reference tile's range so untouched pixels never change (same rule as Phase 1 tw.run_eval.as_dn)."""
    lo = np.minimum(LO, ref.min((1, 2), keepdims=True))
    hi = np.maximum(HI, ref.max((1, 2), keepdims=True))
    return np.clip(np.round(x), lo, hi).astype(np.float32)


def _evade(x0, xf, m, seed):
    """Random adaptive post-processing (tw.attacks.postprocess) that keeps at least half of the edit."""
    er = np.random.default_rng([seed, 8])
    for _ in range(10):
        xa = A.postprocess(er.random(6), x0, xf, m)
        if A.kept_ratio(x0, xf, xa, m) >= 0.5:
            return xa
    return xf


def forge(gi, attack, donor, seed, launder=None, lift=None):
    """-> (float32 [13,64,64] integer-valued DN, mask uint8 [64,64]). Deterministic in its arguments."""
    X, LO, HI = S["X"], S["LO"], S["HI"]
    rng = np.random.default_rng(seed)
    x = np.asarray(X[gi], np.float32)
    m = np.zeros((64, 64), np.uint8)
    if attack.startswith("pre:"):                      # donor = row in the pre-generated file
        name, *flags = attack[4:].split("~")
        GX, GM = S["gen:" + name]
        xf, m = np.asarray(GX[donor], np.float32), GM[donor].astype(np.uint8)
        x = as_dn(_evade(x, xf, m, seed), x, LO, HI) if "e" in flags and m.sum() > 0 else xf
    elif attack == "clean~p":                          # authentic tile through the forger's WHOLE-TILE knobs only
        z = np.zeros((64, 64), np.uint8)               # (launder + requant; region knobs are no-ops without a region)
        x = as_dn(A.postprocess(np.random.default_rng([seed, 9]).random(6), x, x, z), x, LO, HI)
    elif attack != "clean":
        name, *flags = attack.split("~")          # "~s": small-region variant, "~e": evasion post-processing
        small = "s" in flags
        fn = (lift or S["lift"]) if name == "spectral_lift" else A.FUNCS[name]
        A.SCALE = float(np.random.default_rng([seed, 7]).uniform(0.25, 0.6)) if small else 1.0
        try:
            xf, m = fn(x, rng, donor=np.asarray(X[donor], np.float32))
        finally:
            A.SCALE = 1.0
        if "e" in flags and m.sum() > 0:
            xf = _evade(x, xf, m, seed)
        x = as_dn(xf, x, LO, HI)
    if launder is not None:
        op, lv = launder
        x = as_dn(A.launder(x, op, lv), x, LO, HI)
    return x, m.astype(np.uint8)
