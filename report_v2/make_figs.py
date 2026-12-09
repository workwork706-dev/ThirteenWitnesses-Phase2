"""Figures for report_v2/REPORT.md, drawn only from measured result files (read-only).

    .venv\\Scripts\\python.exe report_v2\\make_figs.py      (run from the project root)

Sources: outputs_bench/{p2a_all,p2c_all,p2d_all}/bench.json + scores.npz, outputs_rgb/rgb_bench.json.
"""
import json, os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyBboxPatch
from sklearn.metrics import roc_curve, roc_auc_score

OUT = os.path.join("report_v2", "fig")
os.makedirs(OUT, exist_ok=True)
C = ["#257de0", "#f47230", "#00b894", "#f2a600"]          # categorical slots 1-4, fixed order
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.size": 9, "axes.edgecolor": INK2, "axes.labelcolor": INK2, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
                     "legend.frameon": False, "figure.dpi": 150, "savefig.bbox": "tight"})


def bench(m):
    d = json.load(open(f"outputs_bench/{m}/bench.json"))
    return d.get("per_class_thresholds", d["global"])


P = {"Phase 1 recipe (p2a, global thr.)": bench("p2a_all"), "p2c (deployed, per-class max)": bench("p2c_all"),
     "p2d (more data + SD, per-class max)": bench("p2d_all")}

# ---------------------------------------------------------------- fig 1: TPR at 5 % per family, three generations
fams = ["splice", "resample_splice", "copy_move", "inpaint", "generate", "rgb_only", "spectral_lift", "smooth_splice",
        "lama_rgb", "lama_all", "sd_rgb", "sd_all"]
fig, ax = plt.subplots(figsize=(7.2, 5.2))
y = np.arange(len(fams))
h = 0.26
for k, (name, r) in enumerate(P.items()):
    v = [r["per_attack"][f]["tpr_at_fpr5"] for f in fams]
    ax.barh(y + (k - 1) * h, v, height=h - 0.03, color=C[k], label=name)
ax.set_yticks(y); ax.set_yticklabels(fams); ax.invert_yaxis()
ax.set_xlim(0, 1.0); ax.set_xlabel("share of forgeries caught at the 5 % false-alarm threshold")
ax.grid(axis="y", visible=False)
ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncol=1, fontsize=8)
ax.set_title("Detection at the deployed 5 % threshold, frozen benchmark (400 unseen sources)", loc="left", color=INK, fontsize=10, pad=52)
fig.savefig(f"{OUT}/fig1_tpr5_generations.png"); plt.close(fig)

# ---------------------------------------------------------------- fig 2: ROC of the deployed model
S = np.load("outputs_bench/p2c_all/scores.npz")
main = S["kind"] == "main"
neg = S["score"][main & (S["label"] == 0)]
groups = {"classical families (8)": main & (S["label"] == 1) & ~np.isin(S["attack"], ["lama_rgb", "lama_all", "sd_rgb", "sd_all"]),
          "LaMa, all 13 bands": main & (S["attack"] == "lama_all"),
          "Stable Diffusion, all 13 bands (generator never trained on)": main & (S["attack"] == "sd_all"),
          "RGB-only edit": main & (S["attack"] == "rgb_only")}
fig, axs = plt.subplots(1, 2, figsize=(8.6, 3.8))
for k, (name, sel) in enumerate(groups.items()):
    pos = S["score"][sel]
    yt = np.r_[np.zeros(len(neg)), np.ones(len(pos))]; sc = np.r_[neg, pos]
    fpr, tpr, _ = roc_curve(yt, sc)
    auc = roc_auc_score(yt, sc)
    for a in axs:
        a.plot(fpr, tpr, color=C[k], lw=2, label=f"{name}  (AUC {auc:.3f})" if a is axs[0] else None)
for a in axs:
    a.plot([0, 1], [0, 1], color=INK2, lw=0.8, ls=":")
    a.set_xlabel("false-alarm rate on clean tiles"); a.set_ylabel("detection rate")
axs[0].set_xlim(0, 1); axs[0].set_ylim(0, 1.01); axs[0].set_title("full range", loc="left", color=INK)
axs[1].set_xlim(0, 0.10); axs[1].set_ylim(0, 1.01); axs[1].set_title("zoom: false alarms 0-10 %", loc="left", color=INK)
axs[1].axvline(0.05, color=INK2, lw=0.8, ls="--"); axs[1].text(0.051, 0.03, "5 %", color=INK2)
fig.legend(loc="upper left", bbox_to_anchor=(0.06, 1.12), ncol=2, fontsize=8)
fig.tight_layout()
fig.savefig(f"{OUT}/fig2_roc_p2c.png"); plt.close(fig)

# ---------------------------------------------------------------- fig 3: laundering
ops = {"blur": ["0.5", "0.8", "1.2"], "noise": ["0.02", "0.05", "0.1"], "requant": ["16", "64", "128"],
       "resample": ["0.9", "0.75", "0.5"]}
fig, axs = plt.subplots(2, 4, figsize=(9.6, 4.6), sharey="row")
for j, (op, lv) in enumerate(ops.items()):
    for k, name in enumerate(list(P)[:2]):
        L = P[name]["laundering"]
        axs[0, j].plot(range(3), [L[f"{op}@{v}"]["auc"] for v in lv], marker="o", ms=5, lw=2, color=C[k], label=name)
        axs[1, j].plot(range(3), [L[f"{op}@{v}"]["fpr_at_fpr5_thr"] for v in lv], marker="o", ms=5, lw=2, color=C[k])
    for i in range(2):
        axs[i, j].set_xticks(range(3)); axs[i, j].set_xticklabels(lv)
    axs[0, j].set_title(op + " (weak -> strong)", loc="left", color=INK, fontsize=9)
    axs[1, j].axhline(0.05, color=INK2, lw=0.8, ls="--")
axs[0, 0].set_ylabel("AUC, laundered forged\nvs laundered clean"); axs[0, 0].set_ylim(0.5, 1.0)
axs[1, 0].set_ylabel("false alarms on laundered\nclean tiles (5 % thr.)"); axs[1, 0].set_ylim(0, 1.0)
fig.legend(*axs[0, 0].get_legend_handles_labels(), loc="upper left", bbox_to_anchor=(0.05, 1.06), ncol=2, fontsize=8)
fig.tight_layout()
fig.savefig(f"{OUT}/fig3_laundering.png"); plt.close(fig)

# ---------------------------------------------------------------- fig 4: false alarms per land-cover class
cls = list(P[list(P)[0]]["fpr5_per_class"])
fig, ax = plt.subplots(figsize=(7.2, 3.4))
x = np.arange(len(cls)); w = 0.38
for k, name in enumerate(list(P)[:2]):
    ax.bar(x + (k - 0.5) * w, [P[name]["fpr5_per_class"][c] for c in cls], width=w - 0.03, color=C[k], label=name)
ax.axhline(0.05, color=INK2, lw=0.8, ls="--"); ax.text(len(cls) - 0.5, 0.053, "5 % target", color=INK2, ha="right")
ax.set_xticks(x); ax.set_xticklabels(cls, rotation=30, ha="right"); ax.grid(axis="x", visible=False)
ax.set_ylabel("false-alarm rate, clean tiles"); ax.legend(loc="upper left", fontsize=8)
fig.savefig(f"{OUT}/fig4_fpr_per_class.png"); plt.close(fig)

# ---------------------------------------------------------------- fig 5: RGB fallback, normal vs small edits
R = json.load(open("outputs_rgb/rgb_bench.json"))["per_attack"]
pairs = ["splice", "resample_splice", "rgb_only", "inpaint", "smooth_splice", "generate", "copy_move"]
fig, ax = plt.subplots(figsize=(7.2, 3.6))
x = np.arange(len(pairs) + 2); w = 0.38
norm = [R[p]["caught_fpr5"] for p in pairs] + [R["lama_all"]["caught_fpr5"], R["sd_all"]["caught_fpr5"]]
small = [R[p + "_small"]["caught_fpr5"] for p in pairs] + [R["lama_all_small"]["caught_fpr5"], R["sd_all_small"]["caught_fpr5"]]
ax.bar(x - w / 2, norm, width=w - 0.03, color=C[0], label="benchmark-size region")
ax.bar(x + w / 2, small, width=w - 0.03, color=C[1], label="small region (size scaled to 25-60 %; small blobs for AI fills)")
ax.set_xticks(x); ax.set_xticklabels(pairs + ["lama_all", "sd_all"], rotation=30, ha="right"); ax.grid(axis="x", visible=False)
ax.set_ylim(0, 1); ax.set_ylabel("caught at the RGB 5 % threshold")
ax.legend(loc="upper left", bbox_to_anchor=(0, 1.18), ncol=2, fontsize=8)
fig.savefig(f"{OUT}/fig5_rgb_fallback.png"); plt.close(fig)

# ---------------------------------------------------------------- fig 6: architecture
fig, ax = plt.subplots(figsize=(12.5, 5.2)); ax.set_xlim(0, 104); ax.set_ylim(0, 46); ax.axis("off")


def box(x, y, w, h, text, col, fc="#ffffff"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.4,rounding_size=1.2", ec=col, fc=fc, lw=1.6))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=7.2, color=INK)


def arrow(x0, y0, x1, y1):
    ax.annotate("", (x1, y1), (x0, y0), arrowprops=dict(arrowstyle="-|>", color=INK2, lw=1.1))


box(1, 19, 11, 8, "evidence file\n.npy / GeoTIFF\nPNG / JPEG", INK2)
box(16, 19, 12, 8, "input adapter\nformat by content,\nnamed rejections", INK2)
arrow(12.5, 23, 15.5, 23)
# provenance row
ax.text(31, 43.5, "PROVENANCE PATH (if a manifest or embedded C2PA exists)", color=C[0], fontsize=8, weight="bold")
for i, t in enumerate(["C2PA check\nES256 cert chain,\nRFC 3161 time", "Ed25519 envelope\ntrust list,\nrevocation",
                       "per-band SHA-256\n+ Merkle 8x8\n(where)", "robust\nfingerprint\n(PROCESSED?)", "replay ledger\nhash-chained\n(exact + near)"]):
    box(31 + i * 13.2, 32, 11.6, 9, t, C[0])
    if i:
        arrow(31 + i * 13.2 - 1.4, 36.5, 31 + i * 13.2 - 0.2, 36.5)
# forensic row
ax.text(31, 15.5, "FORENSIC PATH (always runs; a valid seal never silences it)", color=C[1], fontsize=8, weight="bold")
for i, t in enumerate(["6 witnesses\nphysics, resolution,\natmosphere, noise,\nclone, spectral", "pixel booster\n(HGB) -> heatmap",
                       "tile booster\n(HGB) -> score", "conformal thr.\nper class, 'max'\n5 % / 1 % FAR"]):
    box(31 + i * 13.2, 3, 11.6, 10, t, C[1])
    if i:
        arrow(31 + i * 13.2 - 1.4, 8, 31 + i * 13.2 - 0.2, 8)
box(31 + 4 * 13.2, 3, 11.6, 10, "RGB fallback\nU-Net (3 bands)\nweaker evidence", C[3])
arrow(28.5, 25, 30.5, 34); arrow(28.5, 21, 30.5, 10)
box(90, 15, 13, 16, "verdict policy\nVERIFIED\nPROCESSED\nUNVERIFIED\nSUSPECT\nTAMPERED\nREJECTED\n+ kill-chain\nstage", C[2])
arrow(96.5, 31.5, 96.5, 31.6); arrow(84.5, 8, 90, 15.4)
fig.savefig(f"{OUT}/fig6_architecture.png"); plt.close(fig)
print("figures written to", OUT)
