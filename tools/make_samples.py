"""Build samples/: ready-to-upload test files with known ground truth, and the verdict each one actually gets.

    python tools/make_samples.py [--detector outputs_p2e/detector.pkl]

Source tiles are real Sentinel-2 L1C tiles from the frozen benchmark split (EuroSAT-MS, never trained on), taken from
demo_edge/tiles.npz (built by `python -m tw.edge provision`), together with their Stable Diffusion all-band fill.
The signed samples use a throwaway key "sample-signer": only its PUBLIC key is written (samples/trust/), the private
key is discarded. Every file is then run through the real pipeline (tw.batch) and the verdicts are written to
samples/expected.csv, so the table in samples/README.md is measured, not assumed.
"""
import argparse, csv, json, os, shutil, sys, tempfile

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tw import batch as B, provenance as P, edge as E          # noqa: E402
from tw.cli import load_detector                                 # noqa: E402
from tw.data import BANDS                                        # noqa: E402

OUT = os.path.join(ROOT, "samples")
SAFE = ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B8A", "B9", "B10", "B11", "B12"]   # Copernicus product order


def png(x, path):
    import cv2
    cv2.imwrite(path, E._rgb(x.astype(np.float32), 64))          # true colour, 64x64, 8-bit


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--detector", default="outputs_p2e/detector.pkl")
    a = ap.parse_args()
    z = np.load(os.path.join(E.DEMO, "tiles.npz"))
    k = 0                                                       # first demo tile (AnnualCrop / crop land)
    x = z["tiles"][k].astype(np.uint16); sd = z["sd_fill"][k].astype(np.uint16)
    cls = str(z["cls"][k])
    r, c, s = E.FLOOD_BOX
    spliced = x.copy(); spliced[:, r:r + s, c:c + s] = z["flood"][:, r:r + s, c:c + s]

    os.makedirs(os.path.join(OUT, "trust"), exist_ok=True)
    for f in os.listdir(OUT):                                   # replace generated files, keep samples/README.md
        if f[:2].isdigit() or f == "expected.csv":
            os.remove(os.path.join(OUT, f))
    wd = tempfile.mkdtemp(prefix="tw_samples_")
    try:
        pw = "sample-only"
        anchor = P.TrustAnchor(os.path.join(wd, "keys")); anchor.keygen(pw, "sample-signer")
        shutil.copy(os.path.join(wd, "keys", "trust_list.json"), os.path.join(OUT, "trust", "trust_list.json"))
        claim = {"source": "Sentinel-2 L1C", "acquired": "2017-07-14", "tile_id": "sample-01", "processing": []}
        env = P.sign(x, claim, anchor, "sample-signer", pw)
    finally:
        shutil.rmtree(wd, ignore_errors=True)                   # the private key is thrown away

    import tifffile
    files = {}

    def save_npy(name, arr, manifest=None, truth=""):
        np.save(os.path.join(OUT, name), arr)
        if manifest is not None:
            json.dump(manifest, open(os.path.join(OUT, name + ".manifest.json"), "w"), indent=1)   # batch-mode convention
        files[name] = truth

    save_npy("01_genuine_signed.npy", x, env, "genuine tile, with its manifest")
    save_npy("02_spliced_after_signing.npy", spliced, env,
             "lake water pasted into 26x26 px after signing; the original manifest kept")
    save_npy("03_ai_fill_unsigned.npy", sd, None, "part of the tile repainted by Stable Diffusion in all 13 bands, no manifest")
    save_npy("04_spliced_unsigned.npy", spliced, None, "same splice, no manifest: forensics alone must catch it")
    save_npy("05_genuine_unsigned.npy", x, None, "genuine tile, no manifest")
    tifffile.imwrite(os.path.join(OUT, "06_genuine_13band.tif"), x, photometric="minisblack", planarconfig="separate")
    files["06_genuine_13band.tif"] = "genuine tile as a 13-band GeoTIFF-style TIFF, no manifest"
    png(x, os.path.join(OUT, "07_genuine_rgb.png")); files["07_genuine_rgb.png"] = "genuine tile, true-colour PNG (3 bands only)"
    png(sd, os.path.join(OUT, "08_ai_fill_rgb.png")); files["08_ai_fill_rgb.png"] = "the Stable Diffusion fill, true-colour PNG"
    save_npy("09_wrong_band_order.npy", x[[BANDS.index(b) for b in SAFE]], None,
             "genuine tile with B8A after B8 (Copernicus product order) instead of last: a preparation mistake")
    save_npy("10_l1c_offset_1000.npy", (x.astype(np.int32) + 1000).astype(np.uint16), None,
             "genuine tile with the +1000 DN offset of L1C products processed since Jan 2022 left in")
    save_npy("11_twelve_bands_L2A.npy", np.delete(x, BANDS.index("B10"), 0), None,
             "12 bands, as in an L2A product (no B10): not supported")

    # run the real pipeline on every file (ledger off, so 01 is not seen as a replay of itself)
    det = load_detector(a.detector)
    trust = P.TrustAnchor(os.path.join(OUT, "trust"))
    rows = []
    for name in sorted(files):
        path = os.path.join(OUT, name)
        m = path + ".manifest.json"
        row = B.analyse_file(path, det, trust, None, manifest_path=m if os.path.exists(m) else os.path.join(OUT, "none"))
        rows.append({"file": name, "ground_truth": files[name], "verdict": row.get("verdict"),
                     "seal": row.get("seal"), "reasons": row.get("seal_reasons") or row.get("reject_code") or "",
                     "score": row.get("score", ""), "threshold_5pct": row.get("thr_fpr5", ""), "action": row.get("action", ""),
                     "notes": row.get("notes", "")})
    with open(os.path.join(OUT, "expected.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    for r_ in rows:
        print(f"{r_['file']:<30} {str(r_['verdict']):<13} {str(r_['seal']):<12} {str(r_['score'])[:6]:<7} {r_['reasons']}")
    print("class of the source tile:", cls)


if __name__ == "__main__":
    main()
