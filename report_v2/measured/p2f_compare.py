"""p2f against p2e and p2c on identical frozen-benchmark cases (outputs_bench/{p2c,p2e,p2f}_full/scores.npz).
Same definitions as p2e_vs_p2c.py (deployed per-class "max" thresholds, bootstrap over sources, exact McNemar at 5 %).
    python report_v2/measured/p2f_compare.py  -> report_v2/measured/p2f_compare.json
"""
import json, os, sys

import numpy as np
from scipy.stats import binomtest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from p2e_vs_p2c import load, summary, CLASSICAL   # noqa: E402


def paired(A, B, na, nb):
    fa, fb = A["score"] > A["t5"], B["score"] > B["t5"]
    fa1, fb1 = A["score"] > A["t1"], B["score"] > B["t1"]
    a, k, lab, op = A["attack"], A["kind"], A["label"], A["op"]
    main = k == "main"
    groups = {"clean (false alarms)": main & (lab == 0),
              "8 classical, normal size": main & (lab == 1) & np.isin(a, CLASSICAL),
              "small (all 9 small sets)": main & (lab == 1) & np.char.endswith(a, "_small"),
              "AI fills, normal size": main & (lab == 1) & np.isin(a, ["lama_all", "sd_all", "lama_rgb", "sd_rgb"]),
              "lama_all": main & (a == "lama_all"), "sd_all": main & (a == "sd_all"),
              "lama_all_small": main & (a == "lama_all_small"),
              "laundered clean (all ops)": (k == "launder") & (lab == 0),
              "laundered forged (all ops)": (k == "launder") & (lab == 1),
              **{f"laundered clean: {o}": (k == "launder") & (op == o) & (lab == 0) for o in ["blur", "noise", "requant", "resample"]},
              **{f"laundered forged: {o}": (k == "launder") & (op == o) & (lab == 1) for o in ["blur", "noise", "requant", "resample"]}}
    out = {}
    for name, sel in groups.items():
        n01, n10 = int((~fa[sel] & fb[sel]).sum()), int((fa[sel] & ~fb[sel]).sum())
        out[name] = {"n": int(sel.sum()), na: float(fa[sel].mean()), nb: float(fb[sel].mean()),
                     f"{na}_at_1pct": float(fa1[sel].mean()), f"{nb}_at_1pct": float(fb1[sel].mean()),
                     f"only_{nb}": n01, f"only_{na}": n10,
                     "p": float(binomtest(n01, n01 + n10).pvalue) if n01 + n10 else 1.0}
    return out


if __name__ == "__main__":
    Z = {m: load(m) for m in ("p2c", "p2e", "p2f")}
    for m in ("p2c", "p2e"):
        assert all((Z[m][c] == Z["p2f"][c]).all() for c in ("attack", "kind", "label", "src", "op", "level")), "cases differ"
    res = {"source": "outputs_bench/{p2c,p2e,p2f}_full/scores.npz; p2f trained locally (outputs_p2f_local.log)",
           "p2f": summary(Z["p2f"]),
           "paired_p2e_vs_p2f": paired(Z["p2e"], Z["p2f"], "p2e", "p2f"),
           "paired_p2c_vs_p2f": paired(Z["p2c"], Z["p2f"], "p2c", "p2f")}
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "p2f_compare.json")
    json.dump(res, open(out, "w"), indent=1)
    r = res["p2f"]
    print("p2f AUC8 %.4f (%.4f-%.4f)  std %.4f  FAR5 %.4f (%.4f-%.4f) FAR1 %.4f  lama_all %.3f sd_all %.3f  small %.3f" % (
        r["overall_auc_8_classical"], *r["ci95"]["overall_auc_8_classical"], r["standard_auc"], r["far_fpr5"],
        *r["ci95"]["far_fpr5"], r["far_fpr1"], r["caught_fpr5"]["lama_all"], r["caught_fpr5"]["sd_all"], r["small_all_caught_fpr5"]))
    for pair in ("paired_p2e_vs_p2f", "paired_p2c_vs_p2f"):
        print(pair)
        for g, v in res[pair].items():
            print("  %-28s" % g, {k: (round(x, 4) if isinstance(x, float) else x) for k, x in v.items()})
    for x in sorted(r["caught_fpr5"]):
        if x.endswith("_small"):
            print("  small", x, round(r["caught_fpr5"][x], 4), round(r["auc"][x], 4))
    print("  launder clean", {k: round(v, 4) for k, v in r["launder_clean_far"].items()})
    print("  launder forged", {k: round(v, 4) for k, v in r["launder_forged_caught"].items()})
    print(out)
