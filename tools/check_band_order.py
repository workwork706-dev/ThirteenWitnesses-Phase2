"""Empirical check of the band order in the cached EuroSAT-MS tiles.

Two orders circulate for EuroSAT-MS:
  A (ours, tw.data.BANDS): B1 B2 B3 B4 B5 B6 B7 B8 B8A B9 B10 B11 B12
  B (B8A last):            B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 B8A
They differ at indices 8..12. Two physical facts separate them without any metadata:
  - B10 (cirrus, 1375 nm) is almost dark at ground level: by far the lowest mean DN of all bands.
  - 60 m bands (B1, B9, B10) were upsampled 6x, 20 m bands 2x: sharpness (Laplacian energy relative
    to local contrast) is lowest for 60 m bands.
Usage: python tools/check_band_order.py [split] [n]
"""
import sys
import numpy as np
import cv2

sys.path.insert(0, ".")
from tw.data import load, BANDS  # noqa: E402

split = sys.argv[1] if len(sys.argv) > 1 else "test"
n = int(sys.argv[2]) if len(sys.argv) > 2 else 400
X, y, _ = load(split, limit=n)
X = X.astype(np.float32)
lap = np.array([[0, 1, 0], [1, -4, 1], [0, 1, 0]], np.float32)

mean = X.mean((0, 2, 3))
sharp = []
for b in range(13):
    hf = np.mean([np.abs(cv2.filter2D(t[b], -1, lap)).mean() for t in X])
    lf = np.mean([t[b].std() + 1e-6 for t in X])
    sharp.append(hf / lf)

print(f"split={split} tiles={len(X)}")
print("idx  ours   meanDN   sharpness(HF/std)")
for b in range(13):
    print(f"{b:>3}  {BANDS[b]:<4} {mean[b]:8.1f}   {sharp[b]:.3f}")

# B10 is so dark that its Laplacian is sensor noise, so its "sharpness" is meaningless: find it by mean DN only,
# then find the other 60 m band (B9) as the blurriest of the remaining indices 8..12.
dark = int(np.argmin(mean))
rest = [b for b in range(8, 13) if b != dark]
b9 = min(rest, key=lambda b: sharp[b])
print(f"\ndarkest band (B10) at index {dark}   (B8A-after-B8 order: 10, B8A-last order: 9)")
print(f"blurriest remaining band (B9) at index {b9}   (B8A-after-B8 order: 9, B8A-last order: 8)")
found = "B8A LAST" if (dark, b9) == (9, 8) else "B8A AFTER B8" if (dark, b9) == (10, 9) else "UNCLEAR"
want = "B8A LAST" if BANDS[-1] == "B8A" else "B8A AFTER B8"
print(f"pixels say: {found}   tw.data.BANDS says: {want}   ->", "OK" if found == want else "MISMATCH")
sys.exit(0 if found == want else 1)
