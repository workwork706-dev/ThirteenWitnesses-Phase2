"""Compare threshold policies from saved benchmark scores (no re-scoring).

    python tools/threshold_policy.py p2b        -> prints the table, writes outputs_bench/<m>/policy.json

global : one conformal threshold for every tile
class  : the threshold of the predicted land-cover class (Mondrian)
max    : max(class, global): a class may raise its threshold, never lower it below the global one
"""
import json, os, sys

import numpy as np

m = sys.argv[1]
bdir = sys.argv[2] if len(sys.argv) > 2 else m        # benchmark folder (default: classical cases only)
tr = json.load(open(f"outputs_{m}/train.json"))
G = tr["threshold"]
S = np.load(f"outputs_bench/{bdir}/scores.npz")
s, kind, lab, att, op, lv = S["score"], S["kind"], S["label"], S["attack"], S["op"], S["level"]
# rebuild each policy from the thresholds stored at training and the predicted class saved with the scores,
# so the comparison does not depend on which policy the scoring run used
names = ["AnnualCrop", "Forest", "HerbaceousVegetation", "Highway", "Industrial", "Pasture", "PermanentCrop",
         "Residential", "River", "SeaLake"]
by = {names.index(k): v["fpr5"] for k, v in tr["threshold_by_class"].items()}
t5c = np.array([by.get(int(c), G["fpr5"]) for c in S["cls_pred"]])
pol = {"global": np.full_like(t5c, G["fpr5"]), "class": t5c, "max": np.maximum(t5c, G["fpr5"])}
main, la = kind == "main", kind == "launder"
cl = main & (lab == 0)
res = {}
for name, t in pol.items():
    r = {"fpr5_clean": float(np.mean(s[cl] > t[cl])),
         "tpr5_forged": float(np.mean(s[main & (lab == 1)] > t[main & (lab == 1)])),
         "fpr5_laundered_clean": float(np.mean(s[la & (lab == 0)] > t[la & (lab == 0)])),
         "tpr5_laundered_forged": float(np.mean(s[la & (lab == 1)] > t[la & (lab == 1)])),
         "fpr5_clean_max_class": float(max(np.mean(s[cl & (S["cls"] == c)] > t[cl & (S["cls"] == c)]) for c in np.unique(S["cls"][cl]))),
         "worst_laundering_fpr": max((float(np.mean(s[la & (lab == 0) & (op == o) & (lv == l)] > t[la & (lab == 0) & (op == o) & (lv == l)])), f"{o}@{l:g}")
                                     for o, l in {(o, l) for o, l in zip(op[la], lv[la])})}
    res[name] = r
json.dump(res, open(f"outputs_bench/{bdir}/policy.json", "w"), indent=1)
print(f"{'policy':<8}{'FA clean':>10}{'worst class':>13}{'caught':>9}{'FA laundered':>14}{'worst laundering':>24}{'caught laund.':>15}")
for k, r in res.items():
    w = r["worst_laundering_fpr"]
    print(f"{k:<8}{r['fpr5_clean']:>10.1%}{r['fpr5_clean_max_class']:>13.1%}{r['tpr5_forged']:>9.1%}"
          f"{r['fpr5_laundered_clean']:>14.1%}{w[0]:>15.1%} {w[1]:<8}{r['tpr5_laundered_forged']:>15.1%}")
