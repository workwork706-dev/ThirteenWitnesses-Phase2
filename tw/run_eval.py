"""One command for every Phase 1 number: python -m tw.run_eval  (see README for sizes/flags)."""
import argparse, json, os, pickle, time
import numpy as np
import psutil
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import roc_auc_score

from . import attacks as A
from .baselines import band_stats, ela_score, rgb_features
from .data import CLASSES, load
from .fusion import Detector, tile_feature_names, tile_features
from .witnesses import GROUPS, Physics, maps

ap = argparse.ArgumentParser()
ap.add_argument("--n-pix", type=int, default=300, help="train sources for the pixel model")
ap.add_argument("--n-tile", type=int, default=300, help="train sources for the tile model")
ap.add_argument("--n-val", type=int, default=200)
ap.add_argument("--n-test", type=int, default=400)
ap.add_argument("--n-launder", type=int, default=100)
ap.add_argument("--out", default="outputs")
ap.add_argument("--seed", type=int, default=0)
args = ap.parse_args()
os.makedirs(args.out, exist_ok=True)
rng = np.random.default_rng(args.seed)
T0 = time.time()

def log(*a):
    print(f"[{time.time() - T0:6.0f}s]", *a, flush=True)

# ---------------- data & splits (by source tile; a source and all its forgeries stay in one split) -------------
X, y, fn = load("pool")
order = rng.permutation(len(y))
need = [args.n_pix, args.n_tile, args.n_val, args.n_test]
idx = np.split(order[:sum(need)], np.cumsum(need)[:-1])
I_PIX, I_TILE, I_VAL, I_TEST = idx
log("pool", X.shape, "classes", [CLASSES[c] for c in np.unique(y)], "split sizes", [len(i) for i in idx])
Xf = lambda i: X[i].astype(np.float32)

# attacker's own data: a different HF shard (never seen by the defender)
Xatk, _, fatk = load("train", limit=600, seed=1)
assert not set(fatk) & set(fn), "attacker data overlaps the defender pool"
spectral_lift = A.SpectralLift(Xatk.astype(np.float32), rng)
del Xatk
FUN = dict(A.FUNCS); FUN["spectral_lift"] = spectral_lift
ALL_ATTACKS = A.TRAIN_ATTACKS + A.HELDOUT_ATTACKS
HELDOUT = A.HELDOUT_ATTACKS

phys = Physics().fit(X[I_PIX].astype(np.float32), rng)
det = Detector(phys)


_pp = X[I_PIX].transpose(1, 0, 2, 3).reshape(13, -1)
LO = np.percentile(_pp, 0.1, axis=1)[:, None, None]
HI = np.percentile(_pp, 99.9, axis=1)[:, None, None]
del _pp


def forge(i, attack, pool):
    j = i
    while j == i:
        j = pool[rng.integers(len(pool))]
    src = Xf(i)
    xf, m = FUN[attack](src, rng, donor=Xf(j))
    return as_dn(xf, src), m


def as_dn(x, ref):
    """A real forger saves a plausible L1C product: integer DN within each band's natural range, widened to the
    reference tile's own range so untouched pixels never change (no float/out-of-range artefacts to exploit)."""
    lo = np.minimum(LO, ref.min((1, 2), keepdims=True))
    hi = np.maximum(HI, ref.max((1, 2), keepdims=True))
    return np.clip(np.round(x), lo, hi).astype(np.float32)

# ---------------- stage 1: pixel model ----------------
Ms, masks = [], []
for i in I_PIX:
    Ms.append(maps(Xf(i), phys)); masks.append(np.zeros((64, 64), np.uint8))
    for a in A.TRAIN_ATTACKS:
        xf, m = forge(i, a, I_PIX); Ms.append(maps(xf, phys)); masks.append(m)
log("pixel-train maps", len(Ms))
det.fit_pixel(Ms, masks, rng)
del Ms, masks
log("pixel model fitted")

# ---------------- stage 2: tile model ----------------
def tile_row(x):
    M = maps(x, phys); h = det.heatmap(M)
    return tile_features(M, h), h, M

Ttr, ytr, Rtr, Btr = [], [], [], []
for i in I_TILE:
    x = Xf(i)
    f, _, _ = tile_row(x); Ttr.append(f); ytr.append(0); Rtr.append(rgb_features(x)); Btr.append(band_stats(x))
    for a in A.TRAIN_ATTACKS:
        xf, _ = forge(i, a, I_TILE)
        f, _, _ = tile_row(xf); Ttr.append(f); ytr.append(1); Rtr.append(rgb_features(xf)); Btr.append(band_stats(xf))
Ttr, ytr, Rtr, Btr = map(np.array, (Ttr, ytr, Rtr, Btr))
det.fit_tile(Ttr, ytr)
log("tile model fitted on", len(ytr))

# ---------------- stage 3: calibration on validation clean tiles ----------------
val_clean = np.array([det.tile.predict_proba(tile_row(Xf(i))[0][None])[0, 1] for i in I_VAL])
def conformal(s, alpha):
    """Split-conformal threshold: the ceil((n+1)(1-alpha))-th smallest clean score -> P(false alarm) <= alpha."""
    s = np.sort(s); k = int(np.ceil((len(s) + 1) * (1 - alpha)))
    return float(s[min(k, len(s)) - 1])


THR = {"fpr1": conformal(val_clean, 0.01), "fpr5": conformal(val_clean, 0.05)}
det.threshold = THR
log("thresholds", THR)

# ---------------- stage 4: test (standard + held-out + adaptive) ----------------
rows = []
examples = {}
for n, i in enumerate(I_TEST):
    x = Xf(i)
    cases = [("clean", x, np.zeros((64, 64), np.uint8))]
    for a in ALL_ATTACKS:
        xf, m = forge(i, a, I_TEST); cases.append((a, xf, m))
    for a, xx, m in cases:
        f, h, M = tile_row(xx)
        s = float(det.tile.predict_proba(f[None])[0, 1])
        pred = h > 0.5
        inter, union = (pred & (m > 0)).sum(), (pred | (m > 0)).sum()
        rows.append(dict(attack=a, cls=int(y[i]), score=s, ela=ela_score(xx), feats=f, rgb=rgb_features(xx),
                         bstats=band_stats(xx),
                         iou=float(inter / union) if m.any() else None,
                         f1=float(2 * inter / (pred.sum() + m.sum())) if m.any() else None))
        if n < 2 and a in ("clean", "splice", "copy_move", "inpaint", "generate", "spectral_lift"):
            examples[f"{n}_{a}"] = dict(x=xx, m=m, h=h, M={k: M[k] for k in ("phys_max", "res20", "atmo_leak", "clone", "noise_dev")})
    if n % 50 == 0:
        log("test", n)
log("test done", len(rows))

# ---------------- stage 5: laundering / evasion curves ----------------
laund = []
LA = ["splice", "copy_move", "inpaint", "generate"]
for n, i in enumerate(I_TEST[:args.n_launder]):
    x = Xf(i)
    a = LA[n % len(LA)]
    xf, m = forge(i, a, I_TEST)
    for op, levels in A.LAUNDER.items():
        for lv in levels:
            for lab, xx in ((0, x), (1, xf)):
                f, _, _ = tile_row(as_dn(A.launder(xx, op, lv), xx))
                laund.append(dict(op=op, level=lv, label=lab, attack=a if lab else "clean",
                                  score=float(det.tile.predict_proba(f[None])[0, 1])))
log("laundering done", len(laund))

# ---------------- metrics ----------------
def auc(neg, pos):
    return float(roc_auc_score([0] * len(neg) + [1] * len(pos), list(neg) + list(pos)))

S = {r["attack"]: [] for r in rows}
for r in rows: S[r["attack"]].append(r)
clean = [r["score"] for r in S["clean"]]
res = {"thresholds": THR, "n_test_sources": len(I_TEST), "classes": [CLASSES[c] for c in np.unique(y)],
       "per_attack": {}, "fpr_clean": {k: float(np.mean(np.array(clean) > v)) for k, v in THR.items()}}
for a in ALL_ATTACKS:
    sc = [r["score"] for r in S[a]]
    res["per_attack"][a] = dict(
        split="train-type" if a in A.TRAIN_ATTACKS else "HELD-OUT",
        auc=auc(clean, sc), tpr_at_fpr1=float(np.mean(np.array(sc) > THR["fpr1"])),
        tpr_at_fpr5=float(np.mean(np.array(sc) > THR["fpr5"])),
        pixel_iou=float(np.mean([r["iou"] for r in S[a]])), pixel_f1=float(np.mean([r["f1"] for r in S[a]])),
        ela_auc=auc([r["ela"] for r in S["clean"]], [r["ela"] for r in S[a]]))
std = ["splice", "resample_splice", "copy_move", "inpaint", "generate"]
allf = [r["score"] for r in rows if r["attack"] != "clean"]
res["overall_auc"] = auc(clean, allf)
res["standard_scenario_auc"] = auc(clean, [r["score"] for r in rows if r["attack"] in std])
res["heldout_auc"] = auc(clean, [r["score"] for r in rows if r["attack"] in A.HELDOUT_ATTACKS + ["spectral_lift"]])

# per-class false alarms (does a land-cover type get punished?)
res["fpr5_per_class"] = {CLASSES[c]: float(np.mean([r["score"] > THR["fpr5"] for r in S["clean"] if r["cls"] == c]))
                         for c in np.unique(y)}

# laundering table
L = {}
for op, levels in A.LAUNDER.items():
    for lv in levels:
        sub = [d for d in laund if d["op"] == op and d["level"] == lv]
        neg = [d["score"] for d in sub if d["label"] == 0]; pos = [d["score"] for d in sub if d["label"] == 1]
        L[f"{op}@{lv}"] = dict(auc=auc(neg, pos), fpr_at_fpr5_thr=float(np.mean(np.array(neg) > THR["fpr5"])),
                               tpr_at_fpr5_thr=float(np.mean(np.array(pos) > THR["fpr5"])))
res["laundering"] = L

# ablation: retrain the tile model without each witness (heat features dropped everywhere so the comparison is fair)
names = tile_feature_names()
Tte = np.array([r["feats"] for r in rows]); yte = np.array([r["attack"] != "clean" for r in rows], int)
ho = np.array([r["attack"] in A.HELDOUT_ATTACKS + ["spectral_lift"] or r["attack"] == "clean" for r in rows])

def abl(cols):
    m = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, max_leaf_nodes=15, l2_regularization=1.0, random_state=0)
    m.fit(Ttr[:, cols], ytr); p = m.predict_proba(Tte[:, cols])[:, 1]
    return dict(auc_all=float(roc_auc_score(yte, p)), auc_heldout=float(roc_auc_score(yte[ho], p[ho])))

base_cols = [j for j, n in enumerate(names) if not n.startswith("heat")]
res["ablation"] = {"all witnesses (no heatmap feats)": abl(base_cols)}
for g, ks in GROUPS.items():
    res["ablation"][f"without {g}"] = abl([j for j in base_cols if names[j].split(":")[0] not in ks])
    res["ablation"][f"only {g}"] = abl([j for j in base_cols if names[j].split(":")[0] in ks])
res["ablation"]["full (with heatmap feats)"] = dict(auc_all=float(roc_auc_score(yte, [r["score"] for r in rows])),
                                                     auc_heldout=float(roc_auc_score(yte[ho], np.array([r["score"] for r in rows])[ho])))

# baselines
Rte = np.array([r["rgb"] for r in rows]); Bte = np.array([r["bstats"] for r in rows])
rgbm = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, max_leaf_nodes=15, l2_regularization=1.0,
                                      random_state=0).fit(Rtr, ytr)
prgb = rgbm.predict_proba(Rte)[:, 1]
iso = IsolationForest(n_estimators=200, random_state=0).fit(Btr[ytr == 0])
piso = -iso.score_samples(Bte)
pela = np.array([r["ela"] for r in rows])
ours = np.array([r["score"] for r in rows])
res["baselines"] = {}
for name, p in [("ELA on RGB (Forensically-style)", pela), ("IsolationForest on band stats (PyOD-style)", piso),
                ("RGB-only forensic learner (same booster)", prgb), ("Thirteen Witnesses (ours)", ours)]:
    per = {a: float(roc_auc_score(np.r_[np.zeros(len(S["clean"])), np.ones(len(S[a]))],
                                  np.r_[p[[r["attack"] == "clean" for r in rows]], p[[r["attack"] == a for r in rows]]]))
           for a in ALL_ATTACKS}
    res["baselines"][name] = dict(auc_all=float(roc_auc_score(yte, p)), auc_heldout=float(roc_auc_score(yte[ho], p[ho])), per_attack=per)

# ---------------- cost: latency, memory, model size ----------------
proc = psutil.Process()
tt = []
for i in I_TEST[:100]:
    x = Xf(i); t = time.perf_counter(); det.analyse(x); tt.append((time.perf_counter() - t) * 1000)
det_bytes = pickle.dumps(det)
res["cost"] = dict(latency_ms_mean=float(np.mean(tt)), latency_ms_p95=float(np.percentile(tt, 95)),
                   rss_mb=proc.memory_info().rss / 2**20, model_kb=len(det_bytes) / 1024,
                   cpu=os.environ.get("PROCESSOR_IDENTIFIER", ""), threads=os.cpu_count())
with open(os.path.join(args.out, "detector.pkl"), "wb") as fh:
    fh.write(det_bytes)
# bootstrap 95 % CIs, resampling test *source tiles* (a source and its forgeries move together)
src = np.repeat(np.arange(len(I_TEST)), 1 + len(ALL_ATTACKS))
is_ho = np.array([r["attack"] in HELDOUT for r in rows]); is_cl = yte == 0
brng, boots = np.random.default_rng(1), {"overall_auc": [], "heldout_auc": [], "fpr5": [], "fpr1": []}
for _ in range(300):
    pick = np.concatenate([np.where(src == s)[0] for s in brng.integers(0, len(I_TEST), len(I_TEST))])
    yy, pp = yte[pick], ours[pick]
    boots["overall_auc"].append(roc_auc_score(yy, pp))
    h = is_ho[pick] | is_cl[pick]; boots["heldout_auc"].append(roc_auc_score(yy[h], pp[h]))
    for k in ("fpr5", "fpr1"):
        boots[k].append(np.mean(pp[yy == 0] > THR[k]))
res["ci95"] = {k: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for k, v in boots.items()}
res["runtime_s"] = time.time() - T0
json.dump(res, open(os.path.join(args.out, "results.json"), "w"), indent=1)
pickle.dump(dict(rows=[{k: v for k, v in r.items() if k not in ("feats", "rgb", "bstats")} for r in rows],
                 laund=laund, examples=examples), open(os.path.join(args.out, "raw.pkl"), "wb"))
log("saved", os.path.join(args.out, "results.json"))
print(json.dumps({k: res[k] for k in ("overall_auc", "standard_scenario_auc", "heldout_auc", "fpr_clean", "cost")}, indent=1))
