"""The witnesses. Each turns a 13-band tile into one or more 64x64 evidence maps (higher = more suspicious).

physics     : each band predicted from the other 12 (fit on clean pixels); a forged spectrum leaves a residual.
resolution  : 20 m / 60 m bands are upsampled and physically cannot hold a 10 m-sharp edge (grid witness).
atmosphere  : B1/B9/B10 image the air; ground texture leaking into them is a forger's blind spot.
noise       : sensor noise level must be stationary across the tile; splices/fills break it.
clone       : 13-band patch self-similarity (copy-move).
spectral    : spectrum far from the tile's own population (foreign material).
"""
import numpy as np
import cv2

from .data import IDX, RES_M, RGB

C10 = [i for i, r in enumerate(RES_M) if r == 10]
C20 = [i for i, r in enumerate(RES_M) if r == 20]
C60 = [i for i, r in enumerate(RES_M) if r == 60]
ATMO = [IDX["B1"], IDX["B9"], IDX["B10"]]
LAP = np.array([[0, 1, 0], [1, -4, 1], [0, 1, 0]], np.float32)


def _feats(P):
    """Per-pixel features from a (k, n) band matrix: linear + log + squares."""
    return np.vstack([np.ones((1, P.shape[1]), P.dtype), P, np.log1p(np.maximum(P, 0) * 10), P * P])


class Physics:
    """Leave-one-band-out regression: band b ~ f(other 12 bands). Fit on clean pixels only."""

    def fit(self, X_clean, rng, n=300000):
        pix = X_clean.transpose(1, 0, 2, 3).reshape(13, -1)
        P = pix[:, rng.choice(pix.shape[1], min(n, pix.shape[1]), replace=False)].astype(np.float64) / 1e4
        self.W, self.sd = [], np.zeros(13)
        for b in range(13):
            others = np.delete(P, b, 0)
            A = _feats(others)
            w = np.linalg.solve(A @ A.T + 1e-6 * np.eye(A.shape[0]), A @ P[b])
            r = P[b] - w @ A
            self.W.append(w.astype(np.float32)); self.sd[b] = 1.4826 * np.median(np.abs(r - np.median(r))) + 1e-6
        return self

    def residual(self, x):
        P = x.reshape(13, -1)
        Z = np.empty_like(P)
        for b in range(13):
            Z[b] = (P[b] - self.W[b] @ _feats(np.delete(P, b, 0))) / self.sd[b]
        return np.abs(Z).reshape(13, 64, 64)


def _lap(a):
    return np.abs(cv2.filter2D(a, -1, LAP, borderType=cv2.BORDER_REFLECT))


def _box(a, k=5):
    return cv2.blur(a, (k, k), borderType=cv2.BORDER_REFLECT)


def _norm(a):
    s = np.median(a) + 1e-6
    return a / s


def maps(x, phys):
    """x: float32 [13,64,64] in Sentinel-2 L1C digital numbers. Returns dict of float32 [64,64] maps."""
    x = x.astype(np.float32) / 1e4
    out = {}
    # physics witness
    Z = phys.residual(x)
    out["phys_max"] = Z.max(0)
    out["phys_rgb"] = Z[RGB].mean(0)
    out["phys_coarse"] = Z[C20 + C60].mean(0)
    # resolution (grid) witness: HF energy in coarse bands vs fine bands, both scale-normalised per band
    hf = np.stack([_lap(x[b]) / (np.std(x[b]) + 1e-4) for b in range(13)])
    fine = _box(hf[C10].mean(0)) + 0.02
    out["res60"] = _box(hf[C60].mean(0)) / fine
    out["res20"] = _box(hf[C20].mean(0)) / fine
    out["res60_abs"] = _box(np.stack([_lap(x[b]) for b in C60]).mean(0)) * 1e3
    out["res20_abs"] = _box(np.stack([_lap(x[b]) for b in C20]).mean(0)) * 1e3
    # atmosphere witness: ground-texture leakage (local correlation of HF of air bands with HF of red band)
    g = cv2.filter2D(x[IDX["B4"]], -1, LAP); g -= g.mean()
    corr = 0
    for b in ATMO:
        a = cv2.filter2D(x[b], -1, LAP); a -= a.mean()
        corr = corr + _box(a * g, 7) / np.sqrt(_box(a * a, 7) * _box(g * g, 7) + 1e-10)
    out["atmo_leak"] = np.abs(corr / len(ATMO))
    # noise-level witness: local noise vs tile median noise, on 10 m bands
    nz = np.stack([_box(np.abs(x[b] - cv2.medianBlur(x[b], 3)), 7) for b in C10]).mean(0)
    out["noise_dev"] = np.abs(np.log((nz + 1e-5) / (np.median(nz) + 1e-5)))
    # clone witness: nearest non-local 5x5x13 patch
    out["clone"] = _clone(x)
    # spectral outlier vs tile population
    P = x.reshape(13, -1).T
    mu, cov = np.median(P, 0), np.cov(P.T) + 1e-6 * np.eye(13)
    d = P - mu
    out["spec_out"] = np.sqrt(np.einsum("ij,jk,ik->i", d, np.linalg.inv(cov), d)).reshape(64, 64)
    return out


_K, _N, _MIN_OFF = 5, 60, 6
_R = np.random.default_rng(7).standard_normal((13 * _K * _K, 24)).astype(np.float32) / np.sqrt(24)
_yy, _xx = np.divmod(np.arange(_N * _N), _N)
_NEAR = np.where((np.abs(_yy[:, None] - _yy[None, :]) < _MIN_OFF) & (np.abs(_xx[:, None] - _xx[None, :]) < _MIN_OFF),
                 np.float32(1e9), np.float32(0))
_QIDX = ((_yy % 2 == 0) & (_xx % 2 == 0)).nonzero()[0]


def _clone(x, k=_K):
    pad = k // 2
    xs = (x - x.mean((1, 2), keepdims=True)) / (x.std((1, 2), keepdims=True) + 1e-6)
    v = np.lib.stride_tricks.sliding_window_view(xs, (k, k), axis=(1, 2))  # 13, 60, 60, k, k
    n = v.shape[1]
    D = v.transpose(1, 2, 0, 3, 4).reshape(n * n, -1)
    D = D - D.mean(1, keepdims=True)
    Q = D @ _R  # random projection of the 13x5x5 patch (Johnson-Lindenstrauss)
    sq = (Q * Q).sum(1)
    qi = _QIDX  # queries on a stride-2 grid, matched against every patch
    dist = sq[None, :] - 2 * Q[qi] @ Q.T + _NEAR[qi]
    nn = np.sqrt(np.maximum(dist.min(1) + sq[qi], 0))
    energy = np.sqrt(sq[qi]) + 1e-3
    s = np.clip(1 - nn / energy, 0, 1) * np.minimum(energy / np.median(energy), 1)  # 1 = duplicate of a textured patch
    s = cv2.resize(s.reshape(n // 2, n // 2).astype(np.float32), (n, n), interpolation=cv2.INTER_NEAREST)
    return np.pad(s, pad, mode="edge")


MAP_NAMES = ["phys_max", "phys_rgb", "phys_coarse", "res60", "res20", "res60_abs", "res20_abs",
             "atmo_leak", "noise_dev", "clone", "spec_out"]
GROUPS = {"physics": ["phys_max", "phys_rgb", "phys_coarse"],
          "resolution": ["res60", "res20", "res60_abs", "res20_abs"],
          "atmosphere": ["atmo_leak"], "noise": ["noise_dev"], "clone": ["clone"], "spectral": ["spec_out"]}
