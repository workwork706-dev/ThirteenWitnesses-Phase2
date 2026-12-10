"""Turn a Sentinel-2 L1C download into the input our detector expects: 13 bands, our band order, L1C DN, 10 m grid.

    python tools/s2_prepare.py <input> <out.npy> [--order safe|tw] [--offset 1000] [--crop ROW COL SIZE]

<input> is one of
  - a multi-band file (.tif / .npy) with all 13 bands, shape (13, H, W) or (H, W, 13);
  - a folder or .zip of single-band TIFFs whose names contain B01 ... B12 and B8A (e.g. a Copernicus Browser
    "analytical" download with all 13 raw bands, every band exported at the same 10 m resolution).
What it fixes:
  - band order: Copernicus products list B8A right after B8 ("safe" order); we expect B8A LAST ("tw" order:
    B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 B8A, the EuroSAT-MS order the model was trained on). Multi-band files are
    assumed to be in "safe" order unless --order tw is given; single-band files are ordered by their names.
  - units: float reflectance (values below ~2) is multiplied by 10,000 to get DN;
  - offset: L1C products with processing baseline 04.00 or later (from 25 Jan 2022) add 1,000 to every DN
    (RADIO_ADD_OFFSET = -1000 in the product metadata). Pass --offset 1000 to remove it. Many browser exports
    already remove it ("harmonized" values); check the product before you subtract.
It refuses 12-band input (L2A has no B10) and anything that is not 13 bands. The detector windows any image from
64x64 up to 4096x4096 px, so a whole cut-out can be submitted; --crop makes a smaller one.
"""
import argparse, io, os, re, sys, zipfile

import numpy as np

TW = ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12", "B8A"]
SAFE = ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B8A", "B9", "B10", "B11", "B12"]


def _band_name(fname):
    m = re.search(r"B(8A|0?[1-9]|1[0-2])(?![0-9A-Za-z])", os.path.basename(fname).upper())
    if not m:
        return None
    g = m.group(1)
    return "B8A" if g == "8A" else f"B{int(g)}"


def _read_array(name, data):
    if name.lower().endswith(".npy"):
        return np.load(io.BytesIO(data), allow_pickle=False)
    import tifffile
    return tifffile.imread(io.BytesIO(data))


def load(path, order):
    if os.path.isdir(path) or zipfile.is_zipfile(path):
        if os.path.isdir(path):
            items = [(f, open(os.path.join(path, f), "rb").read()) for f in sorted(os.listdir(path))]
        else:
            z = zipfile.ZipFile(path); items = [(f, z.read(f)) for f in z.namelist() if not f.endswith("/")]
        bands = {}
        for f, data in items:
            b = _band_name(f)
            if b and f.lower().endswith((".tif", ".tiff")):
                bands[b] = np.squeeze(_read_array(f, data))
        missing = [b for b in TW if b not in bands]
        if missing:
            sys.exit(f"missing bands {missing}: found {sorted(bands)}. L2A products have no B10; use L1C.")
        return np.stack([bands[b] for b in TW]).astype(np.float64)
    a = np.squeeze(_read_array(path, open(path, "rb").read()))
    if a.ndim != 3 or 13 not in (a.shape[0], a.shape[-1]):
        n = a.shape[0] if a.ndim == 3 and a.shape[0] < a.shape[-1] else (a.shape[-1] if a.ndim == 3 else 1)
        sys.exit(f"{n} bands: need all 13 L1C bands (L2A has 12, no B10; RGB exports have 3)")
    if a.shape[0] != 13:
        a = np.transpose(a, (2, 0, 1))
    if order == "safe":
        a = a[[SAFE.index(b) for b in TW]]
    return a.astype(np.float64)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input"); ap.add_argument("out")
    ap.add_argument("--order", choices=["safe", "tw"], default="safe",
                    help="band order of a multi-band input (default safe: B8A after B8)")
    ap.add_argument("--offset", type=float, default=0, help="DN offset to subtract (1000 for baseline >= 04.00)")
    ap.add_argument("--crop", type=int, nargs=3, metavar=("ROW", "COL", "SIZE"))
    a = ap.parse_args()
    x = load(a.input, a.order)
    if np.nanmax(x) <= 2.0:                                 # reflectance 0..1 -> DN
        x = x * 10000.0
    x = x - a.offset
    if a.crop:
        r, c, s = a.crop; x = x[:, r:r + s, c:c + s]
    if min(x.shape[1:]) < 64:
        sys.exit(f"image is {x.shape[1]}x{x.shape[2]}: needs at least 64x64 px at 10 m")
    if max(x.shape[1:]) > 4096:
        sys.exit(f"image is {x.shape[1]}x{x.shape[2]}: max 4096 px a side; use --crop")
    neg = float((x < 0).mean())
    x = np.clip(np.round(x), 0, 65535).astype(np.uint16)
    np.save(a.out, x)
    med = {b: int(np.median(x[i])) for i, b in enumerate(TW)}
    print(f"wrote {a.out}: 13 x {x.shape[1]} x {x.shape[2]} uint16, band order {' '.join(TW)}")
    print("median DN per band:", med)
    if neg > 0.01:
        print(f"WARNING: {neg:.0%} of values went below 0 after the offset: was --offset needed?")
    if med["B10"] >= 900 and a.offset == 0:          # B10 (cirrus) sees almost no ground: near 0 DN without offset
        print(f"WARNING: B10 median is {med['B10']} DN; it is near 0 in clear air. This looks like a post-2022 L1C "
              "product with the +1000 offset still in: re-run with --offset 1000")


if __name__ == "__main__":
    main()
