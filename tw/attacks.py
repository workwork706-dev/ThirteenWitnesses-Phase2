"""Seeded forgery generator on 13-band tiles. Every attack returns (forged float32 [13,64,64], mask uint8 [64,64]).

Standard scenario (brief, Track 3): resampled/spliced, copy-move, generated/inpainted.
Naive forger: RGB-only edit. Adaptive forger (knows our physics): spectral lift, feathered grid-aligned splice.
Laundering ops are applied on top of any tile (clean or forged) to measure evasion and false alarms.
"""
import numpy as np
import cv2

from .data import RGB

H = W = 64
SCALE = 1.0   # region-size multiplier; 1.0 for the frozen benchmark, < 1 only for small-forgery training / tests


def _sz(lo, hi):
    return max(3, int(round(lo * SCALE))), max(4, int(round(hi * SCALE)))


def _box(rng, lo=12, hi=32, align=1):
    lo, hi = _sz(lo, hi)
    h, w = (int(rng.integers(lo, hi + 1)) // align * align for _ in range(2))
    h, w = max(h, align), max(w, align)
    y = int(rng.integers(0, (H - h) // align + 1)) * align
    x = int(rng.integers(0, (W - w) // align + 1)) * align
    return y, x, h, w


def _blob_mask(rng, lo=12, hi=32):
    """Irregular mask (ellipse + jitter) for inpainting / generation."""
    m = np.zeros((H, W), np.uint8)
    lo, hi = _sz(lo, hi)
    cy, cx = rng.integers(16, 48, 2) if SCALE >= 1 else rng.integers(6, 58, 2)
    ay, ax = rng.integers(lo // 2, hi // 2 + 1, 2)
    cv2.ellipse(m, (int(cx), int(cy)), (int(ax), int(ay)), float(rng.uniform(0, 180)), 0, 360, 1, -1)
    return m


def splice(x, rng, donor, **_):
    y0, x0, h, w = _box(rng)
    sy, sx = rng.integers(0, H - h + 1), rng.integers(0, W - w + 1)
    out = x.copy(); out[:, y0:y0 + h, x0:x0 + w] = donor[:, sy:sy + h, sx:sx + w]
    m = np.zeros((H, W), np.uint8); m[y0:y0 + h, x0:x0 + w] = 1
    return out, m


def copy_move(x, rng, **_):
    y0, x0, h, w = _box(rng, 10, 24)
    for _ in range(50):
        ty, tx = rng.integers(0, H - h + 1), rng.integers(0, W - w + 1)
        if abs(ty - y0) >= h or abs(tx - x0) >= w:
            break
    patch = x[:, y0:y0 + h, x0:x0 + w]
    if rng.random() < 0.3:
        patch = patch[:, :, ::-1]
    out = x.copy(); out[:, ty:ty + h, tx:tx + w] = patch
    m = np.zeros((H, W), np.uint8); m[ty:ty + h, tx:tx + w] = 1
    return out, m


def resample_splice(x, rng, donor, **_):
    """Donor region rescaled + rotated (resampling trace), then pasted."""
    y0, x0, h, w = _box(rng)
    s, ang = rng.uniform(0.6, 1.6), rng.uniform(-30, 30)
    M = cv2.getRotationMatrix2D((W / 2, H / 2), ang, s)
    warped = np.stack([cv2.warpAffine(b, M, (W, H), flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REFLECT) for b in donor])
    sy, sx = rng.integers(0, H - h + 1), rng.integers(0, W - w + 1)
    out = x.copy(); out[:, y0:y0 + h, x0:x0 + w] = warped[:, sy:sy + h, sx:sx + w]
    m = np.zeros((H, W), np.uint8); m[y0:y0 + h, x0:x0 + w] = 1
    return out, m


def _inpaint(x, m, method):
    out = x.copy()
    for b in range(x.shape[0]):
        band = x[b]; lo, hi = band.min(), band.max() + 1e-6
        u8 = ((band - lo) / (hi - lo) * 255).astype(np.uint8)
        f = cv2.inpaint(u8, m, 5, method).astype(np.float32) / 255 * (hi - lo) + lo
        out[b] = np.where(m > 0, f, band)
    return out


def inpaint(x, rng, **_):
    m = _blob_mask(rng)
    return _inpaint(x, m, cv2.INPAINT_TELEA if rng.random() < 0.5 else cv2.INPAINT_NS), m


def generate(x, rng, **_):
    """Generative fill stand-in: plausible low-frequency structure + texture with the tile's own noise level per band."""
    m = _blob_mask(rng)
    base = _inpaint(x, m, cv2.INPAINT_NS)
    out = base.copy()
    tex = cv2.GaussianBlur(rng.standard_normal((H, W)).astype(np.float32), (0, 0), 1.0)
    tex /= tex.std() + 1e-6
    for b in range(x.shape[0]):
        hp = x[b] - cv2.GaussianBlur(x[b], (0, 0), 1.5)
        out[b] = np.where(m > 0, base[b] + tex * hp[m == 0].std(), base[b])
    return out, m


def rgb_only(x, rng, donor, **_):
    """Naive forger: edits the visible bands only."""
    f, m = splice(x, rng, donor)
    out = x.copy(); out[RGB] = f[RGB]
    return out, m


class SpectralLift:
    """Adaptive forger: edits RGB, then *predicts* the other 10 bands from RGB with a regression trained on real data."""

    def __init__(self, X_clean, rng):
        pix = X_clean.transpose(1, 0, 2, 3).reshape(13, -1)
        sel = rng.choice(pix.shape[1], 200000, replace=False)
        P = pix[:, sel].astype(np.float64) / 1e4
        A = self._feats(P[RGB])
        self.W = np.linalg.lstsq(A.T, P.T, rcond=None)[0]

    @staticmethod
    def _feats(rgb):
        r, g, b = rgb
        return np.stack([np.ones_like(r), r, g, b, r * r, g * g, b * b, r * g, r * b, g * b])

    def __call__(self, x, rng, donor, **_):
        f, m = splice(x, rng, donor)
        rgb = f[RGB].reshape(3, -1).astype(np.float64) / 1e4
        pred = (self._feats(rgb).T @ self.W).T.reshape(13, H, W) * 1e4
        out = x.copy()
        for b in range(13):
            if b in RGB:
                out[b] = f[b]
            else:
                out[b] = np.where(m > 0, pred[b], x[b])
        return out.astype(np.float32), m


def smooth_splice(x, rng, donor, **_):
    """Adaptive forger: 60 m grid-aligned splice with a feathered (alpha-blended) seam to hide sharp edges."""
    y0, x0, h, w = _box(rng, 12, 30, align=6)
    sy, sx = (int(rng.integers(0, (H - h) // 6 + 1)) * 6, int(rng.integers(0, (W - w) // 6 + 1)) * 6)
    hard = np.zeros((H, W), np.float32); hard[y0:y0 + h, x0:x0 + w] = 1
    alpha = cv2.GaussianBlur(hard, (0, 0), 2.0)
    src = x.copy(); src[:, y0:y0 + h, x0:x0 + w] = donor[:, sy:sy + h, sx:sx + w]
    out = x * (1 - alpha) + src * alpha
    return out.astype(np.float32), (alpha > 0.5).astype(np.uint8)


def varied_mask(rng):
    """Mask mix for generative-fill training and the small-forgery test: small / medium blobs, several small
    blobs, or a thick stroke (a road or a field edge redrawn)."""
    m = np.zeros((H, W), np.uint8)
    k = rng.random()
    if k < 0.40:                                           # one small blob, 4-12 px across
        cy, cx = rng.integers(6, 58, 2); ay, ax = rng.integers(2, 7, 2)
        cv2.ellipse(m, (int(cx), int(cy)), (int(ax), int(ay)), float(rng.uniform(0, 180)), 0, 360, 1, -1)
    elif k < 0.65:                                         # the benchmark's medium blob
        m = _blob_mask(rng)
    elif k < 0.85:                                         # 2-4 small blobs
        for _ in range(int(rng.integers(2, 5))):
            cy, cx = rng.integers(5, 59, 2); ay, ax = rng.integers(2, 6, 2)
            cv2.ellipse(m, (int(cx), int(cy)), (int(ax), int(ay)), float(rng.uniform(0, 180)), 0, 360, 1, -1)
    else:                                                  # thick stroke
        pts = rng.integers(4, 60, (int(rng.integers(2, 4)), 2)).astype(np.int32)
        cv2.polylines(m, [pts.reshape(-1, 1, 2)], False, 1, int(rng.integers(3, 8)))
    if m.sum() < 6:                                        # never an empty / trivial mask
        cv2.circle(m, (32, 32), 3, 1, -1)
    return m


def small_mask(rng):
    """Held-out small-forgery test: one or two blobs 4-12 px across."""
    m = np.zeros((H, W), np.uint8)
    for _ in range(1 if rng.random() < 0.7 else 2):
        cy, cx = rng.integers(6, 58, 2); ay, ax = rng.integers(2, 7, 2)
        cv2.ellipse(m, (int(cx), int(cy)), (int(ax), int(ay)), float(rng.uniform(0, 180)), 0, 360, 1, -1)
    return m


# ---- evasion post-processing
def postprocess(theta, x0, xf, m):
    """Adaptive forger's post-processing (evasion test tools/evasion.py, adversarial training "~e").
    theta in [0,1]^6: feather, blur, noise, match, launder, requant -> post-processed forgery (float32 DN)."""
    fe, bl, no, ma, la, rq = theta
    m = m.astype(np.float32)
    out = xf.astype(np.float32).copy()
    if bl > 0.02:
        b = np.stack([cv2.GaussianBlur(c, (0, 0), 0.1 + 1.4 * bl) for c in out])
        out = np.where(m[None] > 0, b, out)
    if ma > 0.02:
        ring = (cv2.dilate(m, np.ones((7, 7), np.uint8)) > 0) & (m == 0)
        if ring.sum() > 8 and m.sum() > 4:
            for c in range(13):
                r, f = x0[c][ring], out[c][m > 0]
                tgt_mu, tgt_sd = r.mean(), r.std() + 1e-3
                mu, sd = f.mean(), f.std() + 1e-3
                new = (f - mu) / sd * (sd + ma * (tgt_sd - sd)) + mu + ma * (tgt_mu - mu)
                out[c][m > 0] = new
    if no > 0.02:
        rng = np.random.default_rng(int(no * 1e6))
        for c in range(13):
            hp = x0[c] - cv2.GaussianBlur(x0[c], (0, 0), 1.5)
            out[c] = np.where(m > 0, out[c] + rng.standard_normal(m.shape).astype(np.float32) * hp.std() * 1.5 * no, out[c])
    if fe > 0.02:
        a = cv2.GaussianBlur(m, (0, 0), 0.3 + 2.7 * fe)
        a = np.where(m > 0, np.minimum(1, a * 2), a)                # soft seam, region core kept
        out = x0 * (1 - a[None]) + out * a[None]
    if la > 0.05:
        out = np.stack([cv2.GaussianBlur(c, (0, 0), 0.8 * la) for c in out])
    q = 1 + int(round(31 * rq))
    if q > 1:
        out = np.round(out / q) * q
    return np.clip(np.round(out), 0, 30000).astype(np.float32)


def kept_ratio(x0, xf, xa, m):
    d0 = np.sqrt(((xf - x0)[:, m > 0] ** 2).sum()) + 1e-6
    # edit kept = projection of the adversarial change onto the original edit, over the region
    return float(((xa - x0)[:, m > 0] * (xf - x0)[:, m > 0]).sum() / d0 ** 2)


# ---- laundering (post-processing) ----
def launder(x, op, strength):
    if op == "blur":
        return np.stack([cv2.GaussianBlur(b, (0, 0), strength) for b in x])
    if op == "noise":
        rng = np.random.default_rng(int(x.sum()) % 2**32)
        return x + rng.standard_normal(x.shape).astype(np.float32) * strength * x.std(axis=(1, 2), keepdims=True)
    if op == "requant":
        return np.round(x / strength) * strength
    if op == "resample":
        return np.stack([cv2.resize(cv2.resize(b, None, fx=strength, fy=strength, interpolation=cv2.INTER_AREA),
                                    (W, H), interpolation=cv2.INTER_LINEAR) for b in x])
    raise ValueError(op)


LAUNDER = {"blur": [0.5, 0.8, 1.2], "noise": [0.02, 0.05, 0.1], "requant": [16, 64, 128], "resample": [0.9, 0.75, 0.5]}

TRAIN_ATTACKS = ["splice", "copy_move", "inpaint", "rgb_only"]
HELDOUT_ATTACKS = ["resample_splice", "generate", "spectral_lift", "smooth_splice"]
FUNCS = {"splice": splice, "copy_move": copy_move, "resample_splice": resample_splice, "inpaint": inpaint,
         "generate": generate, "rgb_only": rgb_only, "smooth_splice": smooth_splice}
