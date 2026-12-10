"""The sealed final split (2,161 sources, opened once on 9 Dec 2026 after the freeze) against the bench split, model p2e.
Same definitions as p2e_vs_p2c.py::summary (deployed per-class thresholds, bootstrap over sources).

    TW_OPEN_FINAL=yes python -m tw.bench build --split final
    TW_OPEN_FINAL=yes python tools/small_bench.py build final
    TW_OPEN_FINAL=yes python -m tw.genfill --split final --family lama_all     (and lama_rgb)
    python -m tw.bench score --split final --detector outputs_p2e/detector.pkl --out outputs_bench/p2e_final \
           --extra genfill_lama_rgb genfill_lama_all small_classical
    python report_v2/measured/final_split.py      -> report_v2/measured/final_split_p2e.json

Stable Diffusion fills and the small LaMa set were not generated on the final split, so the comparison is restricted
to the families both splits share.
"""
import json, os, sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from p2e_vs_p2c import ROOT, summary   # noqa: E402

SHARED_EXTRA = ["lama_rgb", "lama_all"]


def restrict(z):
    """Keep clean, the 8 classical families, laundering, small classical and the LaMa fills."""
    a = z["attack"]
    keep = ~np.isin(a, ["sd_rgb", "sd_all", "lama_all_small"])
    return {k: v[keep] for k, v in z.items()}


def main():
    B = restrict(dict(np.load(os.path.join(ROOT, "outputs_bench/p2e_full/scores.npz"))))
    F = restrict(dict(np.load(os.path.join(ROOT, "outputs_bench/p2e_final/scores.npz"))))
    assert set(np.unique(B["attack"])) == set(np.unique(F["attack"])), "family sets differ"
    out = {"model": "p2e", "opened": "2026-12-09, once, after the freeze",
           "sources": {"bench": int(len(np.unique(B["src"]))), "final": int(len(np.unique(F["src"])))},
           "cases": {"bench": int(len(B["score"])), "final": int(len(F["score"]))},
           "bench": summary(B), "final": summary(F)}
    for name, Z in (("bench", B), ("final", F)):
        s, t5, a, k, lab = Z["score"], Z["t5"], Z["attack"], Z["kind"], Z["label"]
        cl = (k == "main") & (lab == 0)
        fam = {}
        from tw.data import CLASSES
        for c in np.unique(Z["cls"][cl]):
            sel = cl & (Z["cls"] == c)
            fam[CLASSES[c]] = {"n": int(sel.sum()), "far_fpr5": float(np.mean(s[sel] > t5[sel]))}
        out[name]["far_fpr5_per_class"] = fam
    json.dump(out, open(os.path.join(HERE, "final_split_p2e.json"), "w"), indent=1)
    keys = ["overall_auc_8_classical", "standard_auc", "far_fpr5", "far_fpr1", "small_classical_caught_fpr5"]
    for k_ in keys:
        print(f"{k_:32s} bench {out['bench'][k_]:.4f}   final {out['final'][k_]:.4f}")
    print("ci95 8-classical AUC", out["bench"]["ci95"], out["final"]["ci95"])
    for f in sorted(out["final"]["caught_fpr5"]):
        print(f"{f:26s} bench {out['bench']['caught_fpr5'][f]:.3f}  final {out['final']['caught_fpr5'][f]:.3f}"
              f"   AUC {out['bench']['auc'][f]:.4f} / {out['final']['auc'][f]:.4f}")
    print("launder caught", {o: (round(out['bench']['launder_forged_caught'][o], 3), round(v, 3)) for o, v in out['final']['launder_forged_caught'].items()})
    print("launder clean FAR", {o: (round(out['bench']['launder_clean_far'][o], 3), round(v, 3)) for o, v in out['final']['launder_clean_far'].items()})
    print("per class FAR final", {c: (v["n"], round(v["far_fpr5"], 3)) for c, v in out["final"]["far_fpr5_per_class"].items()})


if __name__ == "__main__":
    main()
