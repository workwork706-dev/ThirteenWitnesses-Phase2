"""Input adapter (Phase 2, task A1): any file a jury may hand over -> a typed result or a NAMED rejection.

read(path) never raises anything except Rejected(code, detail). It returns Loaded with
  kind = "ms13": x is (13, H, W), bands in tw.data.BANDS order, original dtype kept (hashing needs the exact DN)
  kind = "rgb" : x is (H, W, 3) in R, G, B order, uint8 or uint16
The file type is decided by its first bytes, not by its extension.

Rejection codes: NOT_FOUND, NOT_A_FILE, EMPTY_FILE, TOO_LARGE, UNKNOWN_FORMAT, DECODE_FAILED,
                 UNSUPPORTED_BANDS, TOO_MANY_PIXELS
"""
import os
from dataclasses import dataclass, field

import numpy as np

MAX_BYTES = 256 << 20     # refuse to parse anything bigger (decompression-bomb / memory guard)
MAX_SIDE = 4096
TILE = 64


class Rejected(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


@dataclass
class Loaded:
    kind: str
    x: np.ndarray
    path: str
    fmt: str
    notes: list = field(default_factory=list)


_EXT = {"npy": (".npy",), "tiff": (".tif", ".tiff"), "png": (".png",), "jpeg": (".jpg", ".jpeg")}


def sniff(head):
    if head.startswith(b"\x93NUMPY"):
        return "npy"
    if head[:4] in (b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+"):
        return "tiff"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    return None


def _layout(a, notes):
    """Decide what an array is from its shape: 13 bands, or 3/4 colour channels."""
    a = np.asarray(a)
    if a.ndim == 4 and a.shape[0] == 1:
        a = a[0]
    if a.ndim == 2:
        raise Rejected("UNSUPPORTED_BANDS", "1 band (greyscale); need 13 bands or RGB")
    if a.ndim != 3:
        raise Rejected("UNSUPPORTED_BANDS", f"array has {a.ndim} dimensions")
    if a.shape[0] == 13:
        return "ms13", a
    if a.shape[-1] == 13:
        return "ms13", np.transpose(a, (2, 0, 1))
    if a.shape[-1] in (3, 4):
        rgb = a
    elif a.shape[0] in (3, 4):
        rgb = np.transpose(a, (1, 2, 0))
    else:
        n = min(a.shape[0], a.shape[-1])
        raise Rejected("UNSUPPORTED_BANDS", f"{n} bands; need 13 (Sentinel-2 L1C) or 3 (RGB)")
    if rgb.shape[-1] == 4:
        notes.append("ALPHA_DROPPED")
        rgb = rgb[..., :3]
    return "rgb", rgb


def read(path):
    path = os.fspath(path)
    if not os.path.exists(path):
        raise Rejected("NOT_FOUND", path)
    if not os.path.isfile(path):
        raise Rejected("NOT_A_FILE", path)
    size = os.path.getsize(path)
    if size == 0:
        raise Rejected("EMPTY_FILE")
    if size > MAX_BYTES:
        raise Rejected("TOO_LARGE", f"{size} bytes > {MAX_BYTES}")
    with open(path, "rb") as fh:
        fmt = sniff(fh.read(16))
    if fmt is None:
        raise Rejected("UNKNOWN_FORMAT", "not .npy, TIFF, PNG or JPEG (decided by file content)")
    notes = []
    if not path.lower().endswith(_EXT[fmt]):
        notes.append(f"EXT_MISMATCH(content is {fmt})")
    try:
        if fmt == "npy":
            a = np.load(path, allow_pickle=False)
        elif fmt == "tiff":
            import tifffile
            a = tifffile.imread(path)
        else:
            import cv2
            a = cv2.imdecode(np.fromfile(path, np.uint8), cv2.IMREAD_UNCHANGED)
            if a is None:
                raise ValueError("image could not be decoded")
            if a.ndim == 3:  # OpenCV returns B, G, R(, A)
                a = a[..., [2, 1, 0] + ([3] if a.shape[-1] == 4 else [])]
    except Rejected:
        raise
    except Exception as e:  # corrupt / truncated / pickled payloads end here, by name
        raise Rejected("DECODE_FAILED", f"{type(e).__name__}: {str(e)[:120]}")
    if not isinstance(a, np.ndarray) or a.dtype == object or a.size == 0:
        raise Rejected("DECODE_FAILED", "no numeric pixel array in file")
    kind, x = _layout(a, notes)
    h, w = (x.shape[1], x.shape[2]) if kind == "ms13" else (x.shape[0], x.shape[1])
    if max(h, w) > MAX_SIDE:
        raise Rejected("TOO_MANY_PIXELS", f"{h}x{w} > {MAX_SIDE}")
    if kind == "ms13" and x.dtype == np.uint8:
        notes.append("LOW_BIT_DEPTH(8-bit 13-band; trained on 16-bit DN)")
    if fmt == "jpeg":
        notes.append("LOSSY_SOURCE(jpeg)")
    return Loaded(kind, np.ascontiguousarray(x), path, fmt, notes)


def windows(h, w, size=TILE):
    """Top-left corners of size x size windows covering an h x w image. The last row/column is aligned to
    the edge (it overlaps its neighbour) so every pixel is covered. Empty if the image is smaller than size."""
    if h < size or w < size:
        return []
    rows = list(range(0, h - size + 1, size))
    cols = list(range(0, w - size + 1, size))
    if rows[-1] != h - size:
        rows.append(h - size)
    if cols[-1] != w - size:
        cols.append(w - size)
    return [(r, c) for r in rows for c in cols]
