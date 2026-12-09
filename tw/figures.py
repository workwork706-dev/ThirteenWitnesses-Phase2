"""Figures + markdown tables from run_eval outputs: python -m tw.figures [--out outputs]"""
import argparse, json, os, pickle
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import roc_curve

from .data import RGB

# Okabe-Ito colorblind-safe palette
OI = ["#0072B2", "#E69F00", "#009E73", "#D55E00", "#CC79A7", "#56B4E9", "#F0E442", "#000000"]
plt.rcParams.update({"font.size": 11, "axes.titlesize": 12, "axes.labelsize": 11, "legend.fontsize": 9,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.alpha": 0.3,
                     "figure.dpi": 110, "savefig.dpi": 160, "savefig.bbox": "tight"})
META = {"Software": None}
OURS = "Thirteen Witnesses (ours)"


def save(fig, path):
    fig.savefig(path, metadata=META)
    plt.close(fig)
    print("wrote", path)


def rgb_composite(x):
    """B4,B3,B2 with a 2-98 percentile stretch."""
    c = x[RGB].astype(np.float32)
    lo, hi = np.percentile(c, 2), np.percentile(c, 98)
    return np.clip((c - lo) / (hi - lo + 1e-6), 0, 1).transpose(1, 2, 0)


def fig_roc(res, raw, out):
    clean = [r["score"] for r in raw["rows"] if r["attack"] == "clean"]
    fig, ax = plt.subplots(figsize=(6, 5.2))
    for k, (a, pa) in enumerate(res["per_attack"].items()):
        sc = [r["score"] for r in raw["rows"] if r["attack"] == a]
        fpr, tpr, _ = roc_curve([0] * len(clean) + [1] * len(sc), clean + sc)
        ho = pa["split"] == "HELD-OUT"
        ax.plot(fpr, tpr, color=OI[k % len(OI)], ls="--" if ho else "-", lw=1.8,
                label=f"{a}{' (held-out)' if ho else ''}  AUC={pa['auc']:.3f}")
    ax.plot([0, 1], [0, 1], color="0.6", lw=0.8, ls=":")
    for t, v in res["fpr_clean"].items():
        ax.axvline(v, color="0.4", lw=0.7, ls=":")
    ax.set(xlabel="False positive rate (clean tiles)", ylabel="True positive rate", xlim=(0, 1), ylim=(0, 1.01),
           title="ROC per attack (solid = trained types, dashed = held-out)")
    ax.legend(loc="lower right", frameon=False)
    save(fig, os.path.join(out, "roc_per_attack.png"))


def fig_bars(res, out):
    atk = list(res["per_attack"])
    meths = list(res["baselines"])
    meths = [m for m in meths if m != OURS] + ([OURS] if OURS in meths else [])
    fig, ax = plt.subplots(figsize=(max(8, 1.25 * len(atk)), 4.6))
    w = 0.8 / len(meths)
    for k, m in enumerate(meths):
        v = [res["baselines"][m]["per_attack"][a] for a in atk]
        ax.bar(np.arange(len(atk)) + (k - (len(meths) - 1) / 2) * w, v, w, color=OI[[1, 4, 5, 0][k % 4]] if len(meths) == 4 else OI[k],
               label=m, edgecolor="white", lw=0.5)
    ax.axhline(0.5, color="0.4", lw=0.8, ls=":")
    ax.set_xticks(np.arange(len(atk)))
    ax.set_xticklabels([a + ("\n(held-out)" if res["per_attack"][a]["split"] == "HELD-OUT" else "") for a in atk], fontsize=9)
    ax.set(ylabel="ROC AUC vs clean", ylim=(0, 1.05), title="Detection AUC per attack: ours vs baselines")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2, frameon=False)
    save(fig, os.path.join(out, "auc_vs_baselines.png"))


def fig_laundering(res, out):
    L = res["laundering"]
    ops = {}
    for k, v in L.items():
        op, lv = k.split("@"); ops.setdefault(op, []).append((float(lv), v))
    fig, axs = plt.subplots(1, len(ops), figsize=(3.4 * len(ops), 3.6), sharey=True)
    xl = {"blur": "Gaussian sigma (px)", "noise": "noise (x band std)", "requant": "quantization step (DN)",
          "resample": "resample factor (lower = stronger)"}
    for ax, (op, pts) in zip(np.atleast_1d(axs), ops.items()):
        pts.sort(key=lambda t: t[0])
        lv = [p[0] for p in pts]
        ax.plot(lv, [p[1]["auc"] for p in pts], "o-", color=OI[0], lw=2, label="AUC (forged vs clean)")
        ax.plot(lv, [p[1]["tpr_at_fpr5_thr"] for p in pts], "s--", color=OI[2], lw=1.6, label="TPR @ calibrated thr")
        ax.plot(lv, [p[1]["fpr_at_fpr5_thr"] for p in pts], "^-", color=OI[3], lw=1.6, label="FPR @ calibrated thr")
        ax.axhline(0.05, color=OI[3], lw=0.7, ls=":")
        if op == "resample":
            ax.invert_xaxis()
        ax.set(title=op, xlabel=xl.get(op, "strength"), ylim=(-0.02, 1.02))
    np.atleast_1d(axs)[0].set_ylabel("rate / AUC")
    np.atleast_1d(axs)[0].legend(loc="lower left", frameon=False, fontsize=8)
    fig.suptitle("Laundering / evasion: detection under post-processing (thr calibrated at 5% FPR on clean)", y=1.03)
    save(fig, os.path.join(out, "laundering.png"))


def fig_ablation(res, out):
    ab = res["ablation"]
    names = list(ab)[::-1]
    y = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(7.5, 0.38 * len(names) + 1.2))
    ax.barh(y + 0.2, [ab[n]["auc_all"] for n in names], 0.4, color=OI[0], label="AUC all attacks")
    ax.barh(y - 0.2, [ab[n]["auc_heldout"] for n in names], 0.4, color=OI[1], label="AUC held-out attacks")
    ax.set_yticks(y); ax.set_yticklabels(names)
    lo = min(min(v["auc_all"], v["auc_heldout"]) for v in ab.values())
    ax.set(xlim=(max(0, lo - 0.05), 1.0), xlabel="ROC AUC", title="Witness ablation (tile model retrained)")
    ax.legend(loc="lower right", frameon=True, fontsize=8)
    save(fig, os.path.join(out, "ablation.png"))


def fig_examples(raw, out, n=0):
    order = ["clean", "splice", "copy_move", "inpaint", "generate", "spectral_lift"]
    ex = [(a, raw["examples"].get(f"{n}_{a}")) for a in order]
    ex = [(a, e) for a, e in ex if e is not None]
    cols = ["RGB (B4,B3,B2)", "ground truth", "fused heatmap", "phys_max", "res20", "atmo_leak", "clone", "noise_dev"]
    fig, axs = plt.subplots(len(ex), len(cols), figsize=(1.75 * len(cols), 1.8 * len(ex)), squeeze=False)
    for r, (a, e) in enumerate(ex):
        panels = [rgb_composite(e["x"]), e["m"], e["h"]] + [e["M"][k] for k in cols[3:]]
        for c, p in enumerate(panels):
            ax = axs[r, c]
            if c == 0:
                ax.imshow(p)
            elif c == 1:
                ax.imshow(p, cmap="gray", vmin=0, vmax=1)
            elif c == 2:
                ax.imshow(p, cmap="magma", vmin=0, vmax=1)
            else:
                ax.imshow(p, cmap="viridis", vmin=np.percentile(p, 1), vmax=np.percentile(p, 99.5))
            ax.set_xticks([]); ax.set_yticks([]); ax.grid(False)
            for s in ax.spines.values():
                s.set_visible(False)
            if r == 0:
                ax.set_title(cols[c], fontsize=9)
        axs[r, 0].set_ylabel(a, fontsize=10)
    fig.suptitle("Qualitative results: witness maps and fused heatmap per attack", y=1.0)
    fig.tight_layout()
    save(fig, os.path.join(out, f"qualitative_{n}.png"))


# ---------------------------------------------------------------- markdown
def tbl(head, rows):
    s = "| " + " | ".join(head) + " |\n|" + "|".join(["---"] * len(head)) + "|\n"
    return s + "".join("| " + " | ".join(str(c) for c in r) + " |\n" for r in rows)


def f3(v):
    return "-" if v is None or (isinstance(v, float) and np.isnan(v)) else f"{v:.3f}"


def results_md(res):
    s = "# Results (generated by `python -m tw.figures` from results.json)\n\n"
    s += "## Headline\n\n" + tbl(["metric", "value"], [
        ["overall AUC (all attacks vs clean)", f3(res["overall_auc"])],
        ["standard-scenario AUC (splice, resample_splice, copy_move, inpaint, generate)", f3(res["standard_scenario_auc"])],
        ["held-out-attack AUC", f3(res["heldout_auc"])],
        ["clean FPR at 1% threshold (test)", f3(res["fpr_clean"]["fpr1"])],
        ["clean FPR at 5% threshold (test)", f3(res["fpr_clean"]["fpr5"])],
        ["test source tiles", res["n_test_sources"]],
        ["classes", ", ".join(res["classes"])],
        ["thresholds (calibrated on validation clean)", f"fpr1={res['thresholds']['fpr1']:.4f}, fpr5={res['thresholds']['fpr5']:.4f}"]])
    s += "\n## Per attack\n\n" + tbl(["attack", "split", "AUC", "TPR@1%FPR", "TPR@5%FPR", "pixel IoU", "pixel F1", "ELA AUC"], [
        [a, f"**{p['split']}**" if p["split"] == "HELD-OUT" else p["split"], f3(p["auc"]), f3(p["tpr_at_fpr1"]),
         f3(p["tpr_at_fpr5"]), f3(p["pixel_iou"]), f3(p["pixel_f1"]), f3(p["ela_auc"])] for a, p in res["per_attack"].items()])
    s += "\n## False alarms on clean tiles\n\n" + tbl(["threshold", "test FPR"], [[k, f3(v)] for k, v in res["fpr_clean"].items()])
    s += "\nPer land-cover class (5% threshold):\n\n" + tbl(["class", "FPR@5%"], [[c, f3(v)] for c, v in res["fpr5_per_class"].items()])
    s += "\n## Laundering / evasion\n\n" + tbl(["op@strength", "AUC", "TPR @5% thr", "FPR @5% thr"], [
        [k, f3(v["auc"]), f3(v["tpr_at_fpr5_thr"]), f3(v["fpr_at_fpr5_thr"])] for k, v in res["laundering"].items()])
    s += "\n## Ablation (tile model retrained per row)\n\n" + tbl(["configuration", "AUC all", "AUC held-out"], [
        [k, f3(v["auc_all"]), f3(v["auc_heldout"])] for k, v in res["ablation"].items()])
    atk = list(res["per_attack"])
    s += "\n## Baselines\n\n" + tbl(["method", "AUC all", "AUC held-out"] + atk, [
        [m, f3(v["auc_all"]), f3(v["auc_heldout"])] + [f3(v["per_attack"][a]) for a in atk] for m, v in res["baselines"].items()])
    c = res["cost"]
    s += "\n## Cost\n\n" + tbl(["metric", "value"], [
        ["latency per tile, mean (ms)", f"{c['latency_ms_mean']:.1f}"], ["latency per tile, p95 (ms)", f"{c['latency_ms_p95']:.1f}"],
        ["process RSS (MB)", f"{c['rss_mb']:.0f}"], ["model size (KB, pickled)", f"{c['model_kb']:.0f}"],
        ["CPU", f"{c['cpu']} ({c['threads']} threads), no GPU"], ["full evaluation runtime (s)", f"{res.get('runtime_s', float('nan')):.0f}"]])
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="outputs")
    a = ap.parse_args()
    res = json.load(open(os.path.join(a.out, "results.json")))
    raw = pickle.load(open(os.path.join(a.out, "raw.pkl"), "rb"))
    fd = os.path.join(a.out, "fig"); os.makedirs(fd, exist_ok=True)
    fig_roc(res, raw, fd); fig_bars(res, fd); fig_laundering(res, fd); fig_ablation(res, fd)
    for n in sorted({int(k.split("_")[0]) for k in raw["examples"]}):
        fig_examples(raw, fd, n)
    open(os.path.join(a.out, "results.md"), "w", encoding="utf-8").write(results_md(res))
    print("wrote", os.path.join(a.out, "results.md"))


if __name__ == "__main__":
    main()
