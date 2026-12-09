"""Fusion: witness maps -> pixel heatmap (where) -> tile score (whether)."""
import numpy as np
import cv2
from sklearn.ensemble import HistGradientBoostingClassifier

from .witnesses import MAP_NAMES, maps

N_PIX_FEATS = 3 * len(MAP_NAMES)


def pixel_features(M):
    """M: dict of maps -> [4096, F] per-pixel features (raw, smoothed, tile-relative)."""
    cols = []
    for k in MAP_NAMES:
        m = M[k]
        cols += [m, cv2.blur(m, (9, 9)), m / (np.median(m) + 1e-6)]
    return np.stack(cols, -1).reshape(-1, len(cols)).astype(np.float32)


def tile_features(M, heat, names=MAP_NAMES):
    f = []
    for k in names:
        p = np.percentile(M[k], [50, 95, 99, 100])
        f += list(p) + [p[2] / (p[0] + 1e-6)]
    h = np.sort(heat.ravel())
    f += [h[-1], h[-82:].mean(), (h > 0.5).mean()]
    return np.array(f, np.float32)


def cover_features(x):
    """Land-cover cues for the per-class thresholds: per-band mean, spread, and 10 m texture."""
    x = np.asarray(x, np.float32) / 1e4
    P = x.reshape(13, -1)
    tex = [float(np.abs(np.diff(x[b], axis=0)).mean() + np.abs(np.diff(x[b], axis=1)).mean()) for b in (1, 2, 3, 7)]
    return np.concatenate([P.mean(1), P.std(1), np.percentile(P, [10, 90], axis=1).ravel(), tex]).astype(np.float32)


def tile_feature_names():
    n = [f"{k}:{s}" for k in MAP_NAMES for s in ("p50", "p95", "p99", "max", "ratio")]
    return n + ["heat:max", "heat:top2", "heat:area"]


class Detector:
    def __init__(self, phys):
        self.phys = phys

    def fit_pixel(self, M_list, masks, rng, per_tile=96):
        Xs, ys = [], []
        for M, m in zip(M_list, masks):
            F, lab = pixel_features(M), m.ravel()
            pos, neg = np.where(lab == 1)[0], np.where(lab == 0)[0]
            sel = np.concatenate([rng.choice(pos, min(len(pos), per_tile // 2), replace=False) if len(pos) else [],
                                  rng.choice(neg, per_tile // 2 if len(pos) else per_tile // 4, replace=False)]).astype(int)
            Xs.append(F[sel]); ys.append(lab[sel])
        self.pix = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31,
                                                  random_state=0).fit(np.concatenate(Xs), np.concatenate(ys))
        return self

    def fit_pixel_xy(self, F, lab, **kw):
        """Same pixel model as fit_pixel, from per-pixel feature rows already sampled (parallel training)."""
        p = dict(max_iter=200, learning_rate=0.1, max_leaf_nodes=31, random_state=0); p.update(kw)
        self.pix = HistGradientBoostingClassifier(**p).fit(F, lab)
        return self

    def thresholds_for(self, x, policy=None):
        """Alarm thresholds for tile x. Policies (tools/threshold_policy.py compares them on the benchmark):
        "max" (default): max(class threshold, global): a class may raise its bar, never lower it, so the global
                 false-alarm bound still holds and blurred / recompressed tiles misread as a low-threshold class
                 cannot fall under a lower bar;
        "class": the predicted land-cover class's own threshold (Mondrian conformal);
        "global": one threshold for every tile."""
        policy = policy or getattr(self, "threshold_policy", "max")
        by = getattr(self, "threshold_by_class", None)
        if policy == "global" or not by or getattr(self, "cover", None) is None:
            return self.threshold, None
        c = int(self.cover.predict(cover_features(x)[None])[0])
        t = by.get(c, self.threshold)
        if policy == "max":
            t = {k: max(t[k], self.threshold[k]) for k in self.threshold}
        return t, c

    def heatmap(self, M):
        return self.pix.predict_proba(pixel_features(M))[:, 1].reshape(64, 64).astype(np.float32)

    def fit_tile(self, T, y):
        self.tile = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, max_leaf_nodes=15,
                                                   l2_regularization=1.0, random_state=0).fit(T, y)
        return self

    def analyse(self, x):
        """Full forensic path for one tile (DN float array [13,64,64]) -> (score, heatmap, maps)."""
        M = maps(x, self.phys)
        heat = self.heatmap(M)
        score = float(self.tile.predict_proba(tile_features(M, heat)[None])[0, 1])
        return score, heat, M
