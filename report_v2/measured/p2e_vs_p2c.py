"""p2c vs p2e on identical frozen-benchmark cases (Kaggle run outputs_bench/{p2c,p2e}_full/scores.npz).
Same definitions as tw/bench.py::metrics, deployed per-class "max" thresholds (t1/t5 columns), bootstrap over sources.
Paired McNemar (exact binomial) on detections at the 5 % threshold.
    python report_v2/measured/p2e_vs_p2c.py  -> report_v2/measured/p2e_vs_p2c.json
"""
import json, os, sys

import numpy as np
from scipy.stats import binomtest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from tw.bench import _auc, STANDARD   # noqa: E402

CLASSICAL = ["splice", "copy_move", "inpaint", "rgb_only", "resample_splice", "generate", "spectral_lift", "smooth_splice"]


def load(m):
    return dict(np.load(os.path.join(ROOT, f"outputs_bench/{m}_full/scores.npz")))


def summary(z):
    s, t1, t5, a, k, lab, src = z["score"], z["t1"], z["t5"], z["attack"], z["kind"], z["label"], z["src"]
    main = k == "main"
    cl = main & (lab == 0)
    classical = main & (lab == 1) & np.isin(a, CLASSICAL)
    r = {"overall_auc_8_classical": _auc(s[cl], s[classical]),
         "standard_auc": _auc(s[cl], s[classical & np.isin(a, STANDARD)]),
         "far_fpr5": float(np.mean(s[cl] > t5[cl])), "far_fpr1": float(np.mean(s[cl] > t1[cl])),
         "caught_fpr5": {x: float(np.mean(s[main & (a == x)] > t5[main & (a == x)])) for x in np.unique(a[main & (lab == 1)])},
         "caught_fpr1": {x: float(np.mean(s[main & (a == x)] > t1[main & (a == x)])) for x in np.unique(a[main & (lab == 1)])},
         "auc": {x: _auc(s[cl], s[main & (a == x)]) for x in np.unique(a[main & (lab == 1)])}}
    small = main & (lab == 1) & np.char.endswith(a, "_small")
    r["small_all_caught_fpr5"] = float(np.mean(s[small] > t5[small]))
    r["small_classical_caught_fpr5"] = float(np.mean(s[small & ~np.char.startswith(a, "lama")] > t5[small & ~np.char.startswith(a, "lama")]))
    la = k == "launder"
    r["launder_clean_far"] = {o: float(np.mean(s[la & (z["op"] == o) & (lab == 0)] > t5[la & (z["op"] == o) & (lab == 0)]))
                              for o in np.unique(z["op"][la])}
    r["launder_forged_caught"] = {o: float(np.mean(s[la & (z["op"] == o) & (lab == 1)] > t5[la & (z["op"] == o) & (lab == 1)]))
                                  for o in np.unique(z["op"][la])}
    # bootstrap over sources: 8-classical AUC and clean FAR (same seed/resamples as tw/bench.py)
    sel = cl | classical
    srcs = np.unique(src[sel]); brng = np.random.default_rng(1)
    by = {g: np.where(sel & (src == g))[0] for g in srcs}
    b_auc, b_f5 = [], []
    for _ in range(300):
        pick = np.concatenate([by[g] for g in brng.choice(srcs, len(srcs))])
        l = lab[pick]
        b_auc.append(_auc(s[pick][l == 0], s[pick][l == 1])); b_f5.append(np.mean(s[pick][l == 0] > t5[pick][l == 0]))
    r["ci95"] = {"overall_auc_8_classical": [float(np.percentile(b_auc, 2.5)), float(np.percentile(b_auc, 97.5))],
                 "far_fpr5": [float(np.percentile(b_f5, 2.5)), float(np.percentile(b_f5, 97.5))]}
    return r


def paired(A, B):
    fa, fb = A["score"] > A["t5"], B["score"] > B["t5"]
    a, k, lab, op = A["attack"], A["kind"], A["label"], A["op"]
    main = k == "main"
    groups = {"clean (false alarms)": main & (lab == 0),
              "8 classical, normal size": main & (lab == 1) & np.isin(a, CLASSICAL),
              "small (all 9 small sets)": main & (lab == 1) & np.char.endswith(a, "_small"),
              "AI fills, normal size": main & (lab == 1) & np.isin(a, ["lama_all", "sd_all", "lama_rgb", "sd_rgb"]),
              "lama_all_small": main & (a == "lama_all_small"),
              **{f"laundered clean: {o}": (k == "launder") & (op == o) & (lab == 0) for o in ["blur", "noise", "requant", "resample"]},
              **{f"laundered forged: {o}": (k == "launder") & (op == o) & (lab == 1) for o in ["blur", "noise", "requant", "resample"]}}
    out = {}
    for name, sel in groups.items():
        n01, n10 = int((~fa[sel] & fb[sel]).sum()), int((fa[sel] & ~fb[sel]).sum())
        out[name] = {"n": int(sel.sum()), "p2c": float(fa[sel].mean()), "p2e": float(fb[sel].mean()),
                     "only_p2e": n01, "only_p2c": n10, "p": float(binomtest(n01, n01 + n10).pvalue) if n01 + n10 else 1.0}
    return out


if __name__ == "__main__":
    A, B = load("p2c"), load("p2e")
    assert all((A[c] == B[c]).all() for c in ("attack", "kind", "label", "src", "op", "level")), "cases differ"
    res = {"source": "outputs_bench/{p2c,p2e}_full/scores.npz (Kaggle run, outputs_p2e/run.log)",
           "p2c": summary(A), "p2e": summary(B), "paired_fpr5": paired(A, B)}
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "p2e_vs_p2c.json")
    json.dump(res, open(out, "w"), indent=1)
    for m in ("p2c", "p2e"):
        r = res[m]
        print(m, "AUC8 %.4f (%.4f-%.4f)  std %.4f  FAR5 %.4f (%.4f-%.4f) FAR1 %.4f  lama_all %.3f sd_all %.3f  small %.3f" % (
            r["overall_auc_8_classical"], *r["ci95"]["overall_auc_8_classical"], r["standard_auc"], r["far_fpr5"],
            *r["ci95"]["far_fpr5"], r["far_fpr1"], r["caught_fpr5"]["lama_all"], r["caught_fpr5"]["sd_all"], r["small_all_caught_fpr5"]))
    print(out)
