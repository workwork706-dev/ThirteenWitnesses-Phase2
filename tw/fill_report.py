"""Fill report/REPORT.src.md (and the README results block) from outputs/results.json + outputs/security_selftest.md."""
import json, re

R = json.load(open("outputs/results.json"))
SEC = open("outputs/security_selftest.md", encoding="utf-8").read()
HELD = {a for a, v in R["per_attack"].items() if v["split"] == "HELD-OUT"}
pct = lambda v: f"{100 * v:.1f} %"
f3 = lambda v: f"{v:.3f}"


def table(head, rows):
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(map(str, r)) + " |" for r in rows])


ours = R["baselines"]["Thirteen Witnesses (ours)"]
rgb = R["baselines"]["RGB-only forensic learner (same booster)"]
ela = R["baselines"]["ELA on RGB (Forensically-style)"]
c = R["cost"]
headline = (f"On {R['n_test_sources']} held-out test source tiles, the fused detector reaches **tile AUC {f3(R['overall_auc'])}** overall, "
            f"**{f3(R['standard_scenario_auc'])}** on the Track 3 standard scenario (splice, resampled splice, copy-move, inpaint, generate) and "
            f"**{f3(R['heldout_auc'])}** on the four generators never seen in training, at a clean false-alarm rate of "
            f"{pct(R['fpr_clean']['fpr1'])} / {pct(R['fpr_clean']['fpr5'])} (1 % / 5 % validation thresholds). The same booster restricted "
            f"to RGB cues reaches {f3(rgb['auc_all'])} (held-out {f3(rgb['auc_heldout'])}); ELA reaches {f3(ela['auc_all'])}. "
            f"Cost: {c['latency_ms_mean']:.0f} ms per tile on a laptop CPU, {c['model_kb']:.0f} KB model.")
if "ci95" in R:
    ci = R["ci95"]
    headline += (f" Bootstrap 95 % intervals over test source tiles: overall AUC [{f3(ci['overall_auc'][0])}, {f3(ci['overall_auc'][1])}], "
                 f"held-out AUC [{f3(ci['heldout_auc'][0])}, {f3(ci['heldout_auc'][1])}], clean FPR at τ₅ "
                 f"[{pct(ci['fpr5'][0])}, {pct(ci['fpr5'][1])}].")

per = table(["Attack", "Split", "AUC", "TPR @1 % FPR", "TPR @5 % FPR", "Pixel IoU", "Pixel F1", "ELA AUC"],
            [[f"**{a}**" if a in HELD else a, v["split"], f3(v["auc"]), pct(v["tpr_at_fpr1"]), pct(v["tpr_at_fpr5"]),
              f3(v["pixel_iou"]), f3(v["pixel_f1"]), f3(v["ela_auc"])] for a, v in R["per_attack"].items()])
fpr_text = (f"Clean TEST tiles flagged: **{pct(R['fpr_clean']['fpr1'])}** at τ₁ and **{pct(R['fpr_clean']['fpr5'])}** at τ₅.\n\n"
            + table(["Land cover", "FPR at τ₅"], [[k, pct(v)] for k, v in R["fpr5_per_class"].items()]))
base = table(["Detector", "AUC (all)", "AUC (held-out)"] + list(R["per_attack"]),
             [[n, f3(v["auc_all"]), f3(v["auc_heldout"])] + [f3(v["per_attack"][a]) for a in R["per_attack"]]
              for n, v in R["baselines"].items()])
laund = table(["Laundering", "AUC", "TPR at τ₅", "FPR at τ₅ (clean, laundered)"],
              [[k, f3(v["auc"]), pct(v["tpr_at_fpr5_thr"]), pct(v["fpr_at_fpr5_thr"])] for k, v in R["laundering"].items()])
abl = table(["Configuration", "AUC (all)", "AUC (held-out)"], [[k, f3(v["auc_all"]), f3(v["auc_heldout"])] for k, v in R["ablation"].items()])
m = re.search(r"\| Sign \(ms\).*?\n\|.*?\n\| ([\d.]+) \| ([\d.]+) \| ([\d.]+) \| (\d+) \| (\d+) \| ([\d.]+%) \|", SEC)
sec_rows = re.findall(r"^\| \d+ \| (.*?) \| (.*?) \| (.*?) \| (PASS|FAIL) \|", SEC, re.M)
npass = sum(r[3] == "PASS" for r in sec_rows)
security = (f"**{npass}/{len(sec_rows)} adversarial provenance cases pass** (`python -m tw.selftest`; full table in `outputs/security_selftest.md`).\n\n"
            + table(["Case", "Expected", "Obtained", "Result"], [list(r) for r in sec_rows]))
cost = table(["Measure", "Value"], [
    ["Forensic analysis per 64×64×13 tile (mean / p95)", f"{c['latency_ms_mean']:.0f} / {c['latency_ms_p95']:.0f} ms"],
    ["Process RSS during evaluation", f"{c['rss_mb']:.0f} MB"],
    ["Serialised detector (physics + 2 boosters)", f"{c['model_kb']:.0f} KB"],
    ["Seal: sign / verify intact / verify + localise tampered", f"{m[1]} / {m[2]} / {m[3]} ms" if m else "see self-test"],
    ["Manifest size vs raw tile", f"{m[4]} B vs {m[5]} B ({m[6]})" if m else "see self-test"],
    ["Full evaluation runtime", f"{R['runtime_s'] / 60:.0f} min"],
    ["CPU", f"{c['cpu']} ({c['threads']} threads), no GPU"]])

try:
    LF = json.load(open("outputs/lofo.json"))
    lofo = (f"*{LF['n_train_sources']} training and {LF['n_test_sources']} test source tiles.*\n\n" + table(
        ["Family removed from training", "Attack tested", "AUC", "TPR @5 % FPR"],
        [[fam, a, f3(v["auc"]), pct(v["tpr_at_5pct_fpr"])] for fam, d in LF["families"].items() for a, v in d.items()]))
except FileNotFoundError:
    lofo = "*Not run: `python -m tw.lofo`.*"

sizes = re.search(r"--n-pix (\d+) --n-tile (\d+) --n-val (\d+) --n-test (\d+) --n-launder (\d+)", open("Makefile").read()).groups()
subs = {"RESULTS_HEADLINE": headline, "TABLE_PER_ATTACK": per, "FPR_TEXT": fpr_text, "TABLE_BASELINES": base,
        "TABLE_LAUNDERING": laund, "TABLE_ABLATION": abl, "TABLE_SECURITY": security, "TABLE_LOFO": lofo, "TABLE_COST": cost,
        "CLASSES": ", ".join(R["classes"]),
        "CLASS_NOTE": (f"All ten EuroSAT classes are covered ({', '.join(R['classes'])}), including River and SeaLake — the "
                       "classes a fake-flood claim relies on. The evaluation uses the two Hugging Face *test* shards "
                       f"(5,400 tiles) as the pool; the remaining {27000 - 5400:,} EuroSAT tiles are unused here."
                       if len(R["classes"]) == 10 else
                       f"The Hugging Face EuroSAT-MS parquet shards are sorted by class, and in the time available only "
                       f"**{', '.join(R['classes'])}** were usable; River and SeaLake — exactly the classes a fake-flood claim "
                       "relies on — are missing. All numbers are conditional on these classes."), **dict(zip(["N_PIX", "N_TILE", "N_VAL", "N_TEST", "N_LAUNDER"], sizes))}
src = open("report/REPORT.src.md", encoding="utf-8").read()
for k, v in subs.items():
    src = src.replace("{{" + k + "}}", v)
assert "{{" not in src, re.findall(r"\{\{\w+\}\}", src)
open("report/REPORT.md", "w", encoding="utf-8").write(src)

readme_block = headline + "\n\n" + table(["Attack", "Split", "AUC", "TPR @5 % FPR", "RGB-only learner AUC", "ELA AUC"],
    [[f"**{a}**" if a in HELD else a, v["split"], f3(v["auc"]), pct(v["tpr_at_fpr5"]), f3(rgb["per_attack"][a]), f3(v["ela_auc"])]
     for a, v in R["per_attack"].items()]) + f"\n\nProvenance layer: {npass}/{len(sec_rows)} adversarial cases pass; manifest {m[4] if m else '?'} B ({m[6] if m else '?'} of the raw tile)."
rd = open("README.md", encoding="utf-8").read()
rd = re.sub(r"(## Results \(held-out test tiles, CPU only\)\n\n).*?(\n\nFull tables:)", lambda g: g[1] + readme_block + g[2], rd, flags=re.S)
rd = rd.replace("{{README_RESULTS}}", readme_block)
open("README.md", "w", encoding="utf-8").write(rd)
print("report/REPORT.md and README.md filled")
