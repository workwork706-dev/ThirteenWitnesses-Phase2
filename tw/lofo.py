"""Leave-one-FAMILY-out: retrain the tile model without a whole attack family, test on that family.
Uses witness-map statistics only (no heatmap features: the pixel model saw the training families), so no attack
knowledge leaks in. Same source-tile split as run_eval (seed 0). Writes outputs/lofo.json."""
import argparse, json
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score

from . import attacks as A
from .data import load
from .fusion import tile_feature_names, tile_features
from .witnesses import Physics, maps

FAMILIES = {"splice family (splice, resample, smooth, spectral-lift, RGB-only)":
                ["splice", "resample_splice", "smooth_splice", "spectral_lift", "rgb_only"],
            "copy-move": ["copy_move"],
            "inpaint / generate": ["inpaint", "generate"]}
ATT = sum(FAMILIES.values(), [])

ap = argparse.ArgumentParser()
ap.add_argument("--n-train", type=int, default=200)
ap.add_argument("--n-test", type=int, default=200)
args = ap.parse_args()
rng = np.random.default_rng(0)
X, y, fn = load("pool")
order = rng.permutation(len(y))                       # identical to run_eval's split
I_PIX, I_TR, I_TE = order[:250], order[250:250 + args.n_train], order[700:700 + args.n_test]
Xatk, _, _ = load("train", limit=600, seed=1)
FUN = dict(A.FUNCS); FUN["spectral_lift"] = A.SpectralLift(Xatk.astype(np.float32), rng)
del Xatk
phys = Physics().fit(X[I_PIX].astype(np.float32), rng)
pp = X[I_PIX].transpose(1, 0, 2, 3).reshape(13, -1)
LO, HI = np.percentile(pp, 0.1, axis=1)[:, None, None], np.percentile(pp, 99.9, axis=1)[:, None, None]
del pp
cols = [j for j, n in enumerate(tile_feature_names()) if not n.startswith("heat")]
zero_heat = np.zeros((64, 64), np.float32)


def feats(x):
    return tile_features(maps(x, phys), zero_heat)[cols]


def build(I):
    F, lab = [], []
    for i in I:
        src = X[i].astype(np.float32)
        F.append(feats(src)); lab.append("clean")
        for a in ATT:
            j = i
            while j == i:
                j = I[rng.integers(len(I))]
            xf, _ = FUN[a](src, rng, donor=X[j].astype(np.float32))
            lo, hi = np.minimum(LO, src.min((1, 2), keepdims=True)), np.maximum(HI, src.max((1, 2), keepdims=True))
            F.append(feats(np.clip(np.round(xf), lo, hi).astype(np.float32))); lab.append(a)
    return np.array(F), np.array(lab)


Ftr, Ltr = build(I_TR)
Fte, Lte = build(I_TE)
out = {}
for fam, members in FAMILIES.items():
    keep = ~np.isin(Ltr, members)
    m = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, max_leaf_nodes=15, l2_regularization=1.0,
                                       random_state=0).fit(Ftr[keep], Ltr[keep] != "clean")
    p = m.predict_proba(Fte)[:, 1]
    clean = p[Lte == "clean"]; thr = np.quantile(clean, 0.95)
    out[fam] = {a: {"auc": float(roc_auc_score(np.r_[np.zeros(len(clean)), np.ones((Lte == a).sum())],
                                               np.r_[clean, p[Lte == a]])),
                    "tpr_at_5pct_fpr": float(np.mean(p[Lte == a] > thr))} for a in members}
    print(fam, {a: round(v["auc"], 3) for a, v in out[fam].items()}, flush=True)
json.dump({"n_train_sources": len(I_TR), "n_test_sources": len(I_TE), "families": out},
          open("outputs/lofo.json", "w"), indent=1)
print("wrote outputs/lofo.json")
