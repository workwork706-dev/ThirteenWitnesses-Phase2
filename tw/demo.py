"""Replayable seal x forensics demo: python -m tw.demo [--out outputs/demo]

An authentic AnnualCrop tile is signed at the source; six submissions then go to the verifier.
Reads only a handful of tiles from the dataset cache (streams the uncompressed .npy member of the npz).
"""
import argparse, base64, io, os, pickle, shutil, sys, time, zipfile
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from . import attacks as A
from . import provenance as P
from .data import CLASSES, DATA_DIR
from .figures import rgb_composite

PASS = "demo-passphrase"
COLORS = {"VERIFIED": "#009E73", "PROCESSED": "#56B4E9", "SUSPECT": "#E69F00", "TAMPERED": "#D55E00",
          "REJECTED": "#CC79A7", "UNVERIFIED": "#999999"}


def read_tiles(labels_wanted, path=os.path.join(DATA_DIR, "test_cache.npz")):
    """Return {label: [tiles]} for the requested (label, count) pairs without loading the full array."""
    z = zipfile.ZipFile(path)
    y = np.load(io.BytesIO(z.read("y.npy")))
    idx = sorted(i for lab, k in labels_wanted.items() for i in np.where(y == lab)[0][:k])
    out = {lab: [] for lab in labels_wanted}
    with z.open("X.npy") as fh:
        ver = np.lib.format.read_magic(fh)
        shape, _, dtype = (np.lib.format.read_array_header_1_0 if ver == (1, 0) else np.lib.format.read_array_header_2_0)(fh)
        per = int(np.prod(shape[1:])) * dtype.itemsize
        pos = 0
        for i in idx:
            fh.read((i - pos) * per)   # skip (stream; cheap on an uncompressed member)
            out[int(y[i])].append(np.frombuffer(fh.read(per), dtype).reshape(shape[1:]).copy())
            pos = i + 1
    return out


def png_b64(fig):
    b = io.BytesIO(); fig.savefig(b, format="png", metadata={"Software": None}, bbox_inches="tight"); plt.close(fig)
    return base64.b64encode(b.getvalue()).decode()


def panel(x, heat, blocks):
    fig, axs = plt.subplots(1, 3, figsize=(7.2, 2.6))
    rgb = rgb_composite(x)
    axs[0].imshow(rgb); axs[0].set_title("RGB (B4,B3,B2)", fontsize=9)
    if heat is not None:
        axs[1].imshow(heat, cmap="magma", vmin=0, vmax=1); axs[1].set_title("forensic heatmap", fontsize=9)
    else:
        axs[1].text(0.5, 0.5, "forensics\nnot available", ha="center", va="center"); axs[1].set_title("forensic heatmap", fontsize=9)
    axs[2].imshow(rgb)
    if blocks is not None:
        bm = np.kron(np.array(blocks, float), np.ones((P.BLOCK, P.BLOCK)))
        axs[2].imshow(np.ma.masked_where(bm == 0, bm), cmap="autumn", alpha=0.55, vmin=0, vmax=1)
        axs[2].set_title(f"seal block map ({int(np.sum(blocks))} blocks broken)", fontsize=9)
    else:
        axs[2].set_title("seal block map (n/a)", fontsize=9)
    for a in axs:
        a.set_xticks([]); a.set_yticks([])
    return png_b64(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="outputs/demo")
    ap.add_argument("--detector", default="outputs/detector.pkl")
    ap.add_argument("--keys", default="D:/tw_cache/demo_keys")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--requant", type=int, default=2, help="legit reprocessing step (DN) for scenario 6")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rng = np.random.default_rng(a.seed)

    det = None
    if os.path.exists(a.detector):
        det = pickle.load(open(a.detector, "rb"))
    thr = det.threshold if det is not None else {"fpr1": np.inf, "fpr5": np.inf}

    T = read_tiles({0: 4, 4: 1})   # 4 AnnualCrop tiles, 1 Industrial (bare/built) fallback donor
    crop, donor, what = T[0], T[4][0].astype(np.float32), "bare/built land into the field to fake crop loss"
    lake = os.path.join(DATA_DIR, "test1_cache.npz")
    if os.path.exists(lake):       # SeaLake (label 9) lives in the second shard: paste real water = fake flood
        donor, what = read_tiles({9: 1}, lake)[9][0].astype(np.float32), "real lake water into the field to fake a flood"

    shutil.rmtree(a.keys, ignore_errors=True)
    anchor = P.TrustAnchor(a.keys)
    kid = anchor.keygen(PASS)
    ledger = P.Ledger(os.path.join(a.keys, "ledger.jsonl"))

    def claim(tid, date, steps=("L1C", "EuroSAT-MS 64x64 crop")):
        return {"source": "Sentinel-2 L1C (EuroSAT-MS)", "acquired": date, "tile_id": tid,
                "class_claimed": CLASSES[0], "processing": list(steps)}

    def seal(x, c):
        sc = det.analyse(x.astype(np.float32))[0] if det is not None else None
        return P.sign(x.astype(np.uint16), c, anchor, kid, PASS, forensic_score=sc)

    def forge_splice(x):
        f, m = A.splice(x.astype(np.float32), rng, donor=donor)
        return np.clip(np.round(f), 0, P.MAX_DN).astype(np.uint16), m

    # --- source side: sign authentic tiles at capture
    env0 = seal(crop[0], claim("T0-field-A", "2026-06-14"))
    env1 = seal(crop[1], claim("T1-field-B", "2026-06-14"))
    env3 = seal(crop[3], claim("T3-field-D", "2026-06-14"))

    S = []
    f1, _ = forge_splice(crop[1])
    f2, _ = forge_splice(crop[2])
    S.append(("1. Authentic signed tile", "The untouched, signed crop tile is submitted.", crop[0], env0))
    S.append(("2. Edited after signing", f"Fraudster pastes {what}; keeps the old manifest.", f1, env1))
    S.append(("3. Manifest stripped", "Same forgery submitted without any manifest (unsigned).", f1, None))
    S.append(("4. Insider forges before signing", "Forgery made inside the pipeline, then legitimately signed.", f2,
              seal(f2, claim("T2-field-C", "2026-06-14"))))
    S.append(("5. Replay with a new date", "Last season's valid tile re-signed with a new acquisition date.", crop[0],
              seal(crop[0], claim("T0-field-A", "2026-08-30"))))
    S.append(("6. Legitimate reprocessing", f"Tile requantized ({a.requant} DN step) by a downstream processor.",
              A.launder(crop[1].astype(np.float32), "requant", a.requant).astype(np.uint16), env1))
    S.append(("7. Borderline authentic tile", f"The detector's weakest clean tile, requantized ({a.requant} DN). Reprocessed "
              "tiles face the stricter 5 % threshold: if forensics disagree with the seal the tile goes to an analyst "
              "(never an automatic denial); otherwise it is released.",
              A.launder(crop[3].astype(np.float32), "requant", a.requant).astype(np.uint16), env3))

    rows, html_cards = [], []
    for title, story, x, env in S:
        t0 = time.perf_counter()
        sr = P.verify_seal(x, env, anchor, ledger)
        t1 = time.perf_counter()
        if det is not None:
            score, heat, _ = det.analyse(x.astype(np.float32))
        else:
            score, heat = -1.0, None
        t2 = time.perf_counter()
        v, action = P.verdict(sr, score, thr)
        if det is None:
            action += " [forensics skipped: detector.pkl missing]"
        ms = ((t1 - t0) * 1e3, (t2 - t1) * 1e3)
        rows.append((title, sr["status"], ",".join(sr["reasons"]) or "-", "-" if det is None else f"{score:.3f}", v, ms))
        img = panel(x, heat, sr["tampered_blocks"])
        html_cards.append(f"""<section class="card"><div class="head"><h2>{title}</h2>
<span class="badge" style="background:{COLORS.get(v, '#999')}">{v}</span></div><p>{story}</p>
<table><tr><th>seal</th><td>{sr['status']}</td><th>reasons</th><td>{', '.join(sr['reasons']) or '-'}</td></tr>
<tr><th>forensic score</th><td>{'n/a' if det is None else f'{score:.3f}'}</td><th>bands changed</th><td>{', '.join(sr['bands_changed']) or '-'}</td></tr>
<tr><th>action</th><td colspan="3">{action}</td></tr>
<tr><th>timing</th><td colspan="3">seal {ms[0]:.0f} ms, forensics {ms[1]:.0f} ms</td></tr></table>
<img src="data:image/png;base64,{img}" alt="{title}"></section>""")

    hdr = f"{'scenario':34s} {'seal':10s} {'reasons':38s} {'score':>6s}  {'VERDICT':10s} seal/forensics ms"
    print(hdr); print("-" * len(hdr))
    for t, s, r, sc, v, ms in rows:
        print(f"{t:34s} {s:10s} {r[:38]:38s} {sc:>6s}  {v:10s} {ms[0]:.0f}/{ms[1]:.0f}")
    thr_txt = "n/a" if det is None else f"fpr1={thr['fpr1']:.3f}, fpr5={thr['fpr5']:.3f}"
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Crop Fraud Demo</title><style>
:root{{--bg:#fafafa;--fg:#1b1b1b;--card:#fff;--mut:#666;--line:#e3e3e3}}
@media (prefers-color-scheme:dark){{:root{{--bg:#16181c;--fg:#e8e8e8;--card:#1f2228;--mut:#aaa;--line:#333}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}}
main{{max-width:900px;margin:auto;padding:24px 16px}} h1{{margin:0 0 4px}} .sub{{color:var(--mut)}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:16px 0}}
.head{{display:flex;justify-content:space-between;align-items:center;gap:12px}} h2{{font-size:18px;margin:0}}
.badge{{color:#fff;font-weight:700;padding:4px 12px;border-radius:999px;letter-spacing:.04em}}
table{{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}} th{{text-align:left;color:var(--mut);font-weight:500;padding:3px 8px 3px 0}}
td{{padding:3px 12px 3px 0}} img{{max-width:100%;background:#fff;border-radius:6px}}
</style></head><body><main><h1>Seal &times; forensics</h1>
<p class="sub">An authentic Sentinel-2 13-band crop tile (EuroSAT-MS, class {CLASSES[0]}) is signed at the source with an
Ed25519 manifest (per-band hashes, 8&times;8 Merkle blocks, robust fingerprint). The verifier checks the seal, checks a
hash-chained replay ledger and always runs the 13-witness forensic detector. Thresholds: {thr_txt}.</p>
{''.join(html_cards)}</main></body></html>"""
    p = os.path.join(a.out, "index.html")
    open(p, "w", encoding="utf-8").write(html)
    print("wrote", p, "" if det is not None else "(forensics skipped: no detector.pkl)")


if __name__ == "__main__":
    main()
