"""Side-by-side table of two tw.bench results.   python tools/compare_bench.py outputs_bench/p2a outputs_bench/p2b"""
import json, os, sys

A, B = (json.load(open(os.path.join(d, "bench.json"))) for d in sys.argv[1:3])
na, nb = (os.path.basename(d.rstrip("/\\")) for d in sys.argv[1:3])


def row(n, x, y):
    print(f"{n:<36}{x:>13}{y:>13}")


f = lambda v: f"{v:.4f}"
ga, gb = A["global"], B["global"]
row("metric", na, nb)
for k in ("overall_auc", "standard_auc"):
    row(k, f(ga[k]), f(gb[k]))
for k in ("fpr1", "fpr5"):
    row("false alarms " + k, f(ga["fpr_clean"][k]), f(gb["fpr_clean"][k]))
row("overall AUC 95% CI", "%.3f-%.3f" % tuple(ga["ci95"]["overall_auc"]), "%.3f-%.3f" % tuple(gb["ci95"]["overall_auc"]))
print("per attack: AUC / TPR at 5% threshold")
for at in sorted(set(ga["per_attack"]) | set(gb["per_attack"])):
    x, y = ga["per_attack"].get(at), gb["per_attack"].get(at)
    row("  " + at, f"{x['auc']:.3f}/{x['tpr_at_fpr5']:.2f}" if x else "-", f"{y['auc']:.3f}/{y['tpr_at_fpr5']:.2f}" if y else "-")
print("false alarms per class (5% threshold)")
for c in ga["fpr5_per_class"]:
    row("  " + c, f(ga["fpr5_per_class"][c]), f(gb["fpr5_per_class"][c]))
print("laundering: false alarms / detection at 5% threshold")
for k in ga["laundering"]:
    x, y = ga["laundering"][k], gb["laundering"][k]
    row("  " + k, f"{x['fpr_at_fpr5_thr']:.2f}/{x['tpr_at_fpr5_thr']:.2f}", f"{y['fpr_at_fpr5_thr']:.2f}/{y['tpr_at_fpr5_thr']:.2f}")
for name, R in ((na, A), (nb, B)):
    if "per_class_thresholds" in R:
        p = R["per_class_thresholds"]
        print(f"\n{name} with per-class thresholds (land-cover accuracy {R['cover_accuracy_clean']:.3f}):")
        print("  false alarms", {k: round(v, 4) for k, v in p["fpr_clean"].items()}, " overall AUC", round(p["overall_auc"], 4))
        print("  per class fpr5", {k[:8]: round(v, 3) for k, v in p["fpr5_per_class"].items()})
        print("  TPR at 5%", {k: round(v["tpr_at_fpr5"], 2) for k, v in p["per_attack"].items()})
row("\nlatency ms (mean, 6 busy workers)", f"{A['latency_ms_mean']:.0f}", f"{B['latency_ms_mean']:.0f}")
