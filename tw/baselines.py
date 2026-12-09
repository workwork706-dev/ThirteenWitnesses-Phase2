"""Baselines the jury will expect: ELA on RGB (Forensically), isolation forest on band statistics (PyOD-style),
and an RGB-only forensic learner (same booster, but only the cues an RGB detector can see)."""
import numpy as np
import cv2

from .data import RGB

LAP = np.array([[0, 1, 0], [1, -4, 1], [0, 1, 0]], np.float32)


def to_rgb8(x):
    rgb = x[RGB].transpose(1, 2, 0)
    lo, hi = np.percentile(rgb, 1), np.percentile(rgb, 99) + 1
    return np.clip((rgb - lo) / (hi - lo) * 255, 0, 255).astype(np.uint8)


def ela_map(x, q=90):
    im = to_rgb8(x)
    ok, buf = cv2.imencode(".jpg", im, [cv2.IMWRITE_JPEG_QUALITY, q])
    re = cv2.imdecode(buf, cv2.IMREAD_COLOR)
    return np.abs(im.astype(np.float32) - re).mean(-1)


def ela_score(x):
    return float(np.percentile(cv2.blur(ela_map(x), (5, 5)), 99))


def band_stats(x):
    P = x.reshape(13, -1)
    return np.concatenate([P.mean(1), P.std(1)])


def rgb_features(x):
    """RGB-only forensic cues: high-pass (SRM-like) energy, local noise inconsistency, ELA, RGB self-similarity."""
    im = to_rgb8(x).astype(np.float32)
    g = im.mean(-1)
    hp = np.abs(cv2.filter2D(g, -1, LAP))
    nz = cv2.blur(np.abs(g - cv2.medianBlur(g.astype(np.uint8), 3)), (7, 7))
    nd = np.abs(np.log((nz + 1e-3) / (np.median(nz) + 1e-3)))
    el = cv2.blur(ela_map(x), (5, 5))
    f = []
    for m in (cv2.blur(hp, (5, 5)), nd, el):
        p = np.percentile(m, [50, 95, 99, 100]); f += list(p) + [p[2] / (p[0] + 1e-6)]
    return np.array(f, np.float32)
