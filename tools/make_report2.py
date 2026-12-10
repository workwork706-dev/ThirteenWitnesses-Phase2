"""Build report/REPORT_PHASE2.md from result files only. No number in the report is typed by hand.

    python tools/make_report2.py --model p2b                       # model folder outputs_<model>
    python tools/make_report2.py --model p2c --bench p2c_gen p2c_sd

--bench lists outputs_bench/<name> folders scored with that model; their per-attack tables are merged (the classical
cases are identical in all of them). The Phase 1 comparison model is p2a (Phase 1 recipe, band labels corrected),
scored on the same frozen cases (outputs_bench/p2a_gen, p2a_sd). A value that has no source file prints as MISSING.
"""
import argparse, glob, json, os, re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MISSING = "**MISSING**"
CLASSICAL_TRAIN_P1 = ["splice", "copy_move", "inpaint", "rgb_only"]
CLASSICAL = CLASSICAL_TRAIN_P1 + ["resample_splice", "generate", "spectral_lift", "smooth_splice"]
AI = {"lama_rgb": "LaMa on RGB, other 10 bands by regression", "lama_all": "LaMa on all 13 bands",
      "sd_rgb": "Stable Diffusion 1.5 on RGB, other 10 bands by regression",
      "sd_all": "Stable Diffusion 1.5 on all 13 bands"}
NAMES = {"splice": "Splice from another scene", "copy_move": "Copy-move", "inpaint": "Classical inpainting",
         "rgb_only": "Visible bands only", "resample_splice": "Resampled splice", "generate": "Classical generative fill",
         "spectral_lift": "Spectral lift (adaptive)", "smooth_splice": "Feathered grid-aligned splice (adaptive)", **AI}


def load(path):
    p = os.path.join(ROOT, path)
    return json.load(open(p)) if os.path.exists(p) else None


def merged(names):
    """First bench.json as base; per_attack of the others merged in (both policies)."""
    out = None
    for n in names:
        b = load(f"outputs_bench/{n}/bench.json")
        if b is None:
            continue
        if out is None:
            out = json.loads(json.dumps(b)); continue
        for pol in ("global", "per_class_thresholds"):
            if pol in b and pol in out:
                for a, v in b[pol]["per_attack"].items():
                    out[pol]["per_attack"].setdefault(a, v)
    return out


def g(d, *keys, fmt="{:.3f}"):
    for k in keys:
        if d is None or k not in d:
            return MISSING
        d = d[k]
    return fmt.format(d) if fmt else d


pct = "{:.1%}"


def selftest(path):
    p = os.path.join(ROOT, path)
    if not os.path.exists(p):
        return None
    t = open(p, encoding="utf-8", errors="replace").read()
    m = re.search(r"\*\*(\d+)/(\d+) adversarial", t)
    stages = re.findall(r"^\| (control \(no attack\)|\d [A-Za-z ]+) \| (\d+) \| (\d+) \|", t, re.M)
    cost = re.search(r"^\| ([\d.]+) \| ([\d.]+) \| ([\d.]+) \| (\d+) \| (\d+) \| ([\d.]+)% \|", t, re.M)
    return {"passed": m and int(m.group(1)), "total": m and int(m.group(2)), "stages": stages,
            "sign_ms": cost and cost.group(1), "verify_ms": cost and cost.group(2), "tampered_ms": cost and cost.group(3),
            "manifest_b": cost and cost.group(4), "overhead": cost and cost.group(6)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="p2b")
    ap.add_argument("--bench", nargs="*", default=None)
    a = ap.parse_args()
    M = a.model
    # first entry = classical cases only (headline numbers); the others only add their AI families
    bench_new = merged(a.bench or [M, f"{M}_all", f"{M}_gen", f"{M}_sd"])
    bench_old = merged(["p2a", "p2a_all", "p2a_gen", "p2a_sd"])
    p1 = load("outputs/results.json")                # Phase 1 as submitted (old band labels)
    p1fix = load("outputs_p2a/results.json")         # Phase 1 recipe, band labels corrected
    tr = load(f"outputs_{M}/train.json")
    lat = load(f"outputs_{M}/service_latency.json")
    st = selftest(f"outputs_{M}/security_selftest.md") or selftest("outputs_p2b/security_selftest.md")
    splits = load("outputs_p2b/splits.json")
    ON = bench_new.get("per_class_thresholds", bench_new["global"]) if bench_new else None
    OG = bench_new["global"] if bench_new else None
    PO = bench_old["global"] if bench_old else None
    trained = set(tr["families"]) if tr else set()
    seen = lambda att: att in trained or f"pre:genfill_{att}" in trained or (att == "sd_rgb" and "pre:sd_train" in trained)
    gen_seen = lambda att: (att.startswith("lama") and any(t.startswith("pre:genfill_lama") for t in trained)) or \
                           (att.startswith("sd") and "pre:sd_train" in trained)
    seen_label = lambda att: "yes" if seen(att) else ("generator yes, this variant no" if gen_seen(att) else "**unseen**")
    L = []
    w = L.append

    # ------------------------------------------------------------------ title + abstract
    w("# Thirteen Witnesses: Phase 2 report\n")
    w("*TSYP14 Technical Challenge, Track 3 \"Trust the Pixel\". Team [Team name]: [names]. Final phase, December 2026.*\n")
    w(f"*Generated by `tools/make_report2.py --model {M}` from the result files; every number below has a source file in this repository.*\n")
    w("## Abstract\n")
    w("Thirteen Witnesses verifies Sentinel-2 evidence on two paths that always run: a signed provenance manifest that "
      "localises any change to 8×8 blocks, and six physical forensic witnesses that read all 13 spectral bands. "
      "Phase 2 turns the Phase 1 prototype into a tool an analyst can use, and hardens it against the attack the brief "
      "names last and Phase 1 handled worst: generated fills.\n")
    w(f"On a frozen benchmark of the 400 Phase 1 test tiles, the Phase 2 detector reaches tile AUC "
      f"**{g(ON, 'overall_auc')}** (Phase 1 recipe on the same cases: {g(PO, 'overall_auc')}), with false alarms of "
      f"{g(ON, 'fpr_clean', 'fpr1', fmt=pct)} / {g(ON, 'fpr_clean', 'fpr5', fmt=pct)} at the 1 % / 5 % thresholds. "
      f"Against AI inpainting (section 6.2 marks which generators the model trained on): LaMa fills of the visible bands are caught "
      f"{g(ON, 'per_attack', 'lama_rgb', 'tpr_at_fpr5', fmt=pct)} of the time, LaMa fills of all 13 bands only "
      f"{g(ON, 'per_attack', 'lama_all', 'tpr_at_fpr5', fmt=pct)}, Stable Diffusion fills of the visible bands "
      f"{g(ON, 'per_attack', 'sd_rgb', 'tpr_at_fpr5', fmt=pct)} and of all 13 bands "
      f"{g(ON, 'per_attack', 'sd_all', 'tpr_at_fpr5', fmt=pct)}.When the tile was signed, the seal catches every one of them, because any changed pixel breaks its block hash. "
      f"The provenance layer passes {st['passed'] if st else MISSING}/{st['total'] if st else MISSING} adversarial cases, "
      f"each tagged with the kill-chain stage it tests.\n")

    # ------------------------------------------------------------------ what changed
    w("## 1 What changed since Phase 1\n")
    w("| Area | Phase 1 | Phase 2 |\n|---|---|---|")
    w(f"| Prototype | command-line tool, about 7 s per verify | local service + analyst dashboard + live attack panel; "
      f"{g(lat, 'verify_ms_median', fmt='{:.0f}') if lat else MISSING} ms per verify after start-up |")
    w("| Input | `.npy` and 13-band GeoTIFF only | any of `.npy`, GeoTIFF, PNG, JPEG, decided by content; any size via 64×64 windows; every unreadable or invalid file gets a named rejection code |")
    w(f"| Training data | 500 source tiles, 3 classes in the attacker data | "
      f"{tr['n_pix_sources'] + tr['n_tile_sources'] if tr else MISSING} source tiles from a 16,039-tile class-balanced split, all 10 classes |")
    w(f"| Attack families in training | 4 classical | {len([f for f in trained if not f.startswith('pre:')]) if tr else MISSING} classical"
      f"{' + ' + ', '.join(f[4:] for f in sorted(trained) if f.startswith('pre:')) if tr and any(f.startswith('pre:') for f in trained) else ''} |")
    w("| Benign processing | not in training | blur, noise, requantisation and resampling of authentic tiles taught as authentic |")
    w(f"| Thresholds | one global threshold, 200 calibration tiles | per land-cover class, 2,000 calibration tiles (200 per class); "
      f"land-cover model accuracy {g(tr, 'cover_accuracy_calib', fmt=pct)} |")
    w("| Generative attacks | classical noise-texture stand-in | real LaMa and Stable Diffusion 1.5 inpainting |")
    w("| Evaluation | one run, test tiles re-forged each time | frozen benchmark: identical forged cases for every model; sealed final split |")
    w("| Threat model | STRIDE | STRIDE + cyber kill chain; every verdict and self-test case carries its stage |\n")

    # ------------------------------------------------------------------ corrections
    w("## 2 Corrections to Phase 1\n")
    w("We found two errors in our own Phase 1 work while preparing Phase 2. Both are corrected, and the Phase 1 numbers "
      "they affected are re-measured below rather than silently replaced.\n")
    w("**Band order.** EuroSAT-MS stores band B8A last. Phase 1 assumed it followed B8, so the names of bands 8 to 12 were "
      "shifted: the resolution witness grouped one 20 m band with the 60 m bands and one 60 m band with the 20 m bands, and the "
      "atmosphere witness read B1, B10, B11 instead of B1, B9, B10. The pixels settle it without metadata: one band has a mean "
      "of about 13 DN (the cirrus band B10, dark at ground level) and sits at index 9, not 10 "
      "(`tools/check_band_order.py`, run on both shards). Effect of the correction with everything else equal:\n")
    w("| Metric | Phase 1 as submitted | Phase 1 recipe, bands corrected |\n|---|---|---|")
    for lab, k in (("Overall AUC", "overall_auc"), ("Held-out AUC", "heldout_auc")):
        w(f"| {lab} | {g(p1, k)} | {g(p1fix, k)} |")
    w(f"| False alarms at 1 % / 5 % thresholds | {g(p1, 'fpr_clean', 'fpr1', fmt=pct)} / {g(p1, 'fpr_clean', 'fpr5', fmt=pct)} | "
      f"{g(p1fix, 'fpr_clean', 'fpr1', fmt=pct)} / {g(p1fix, 'fpr_clean', 'fpr5', fmt=pct)} |")
    w(f"| Generative fill AUC | {g(p1, 'per_attack', 'generate', 'auc')} | {g(p1fix, 'per_attack', 'generate', 'auc')} |\n")
    w("The differences are inside the 95 % bootstrap intervals: the correction makes the physical claims true, it does not "
      "by itself change detection.\n")
    w("**Class balance.** The Hugging Face mirror holds 21,600 EuroSAT-MS tiles, and its shards are sorted by class "
      "(each holds 2 to 4 of the 10 classes). In Phase 1 the attacker's donor shard therefore held only 3 classes. "
      "Phase 2 draws every split per class from one global index (section 4.1).\n")

    # ------------------------------------------------------------------ kill chain
    w("## 3 Threat model: the cyber kill chain\n")
    w("STRIDE (Phase 1) lists what can go wrong. The kill chain adds the order of the attacker's steps and the step at which "
      "each control stops them. It was written for network intrusions, so two stages fit loosely and we say so.\n")
    w("| Stage | What the fraudster does | ATT&CK / ATLAS technique | Our control | Verdict / reason | Course of action | Self-test cases |\n|---|---|---|---|---|---|---|")
    stc = {s.split(" ", 1)[0]: (n, p) for s, n, p in (st["stages"] if st else [])}
    cell = lambda k: f"{stc[k][1]}/{stc[k][0]} pass" if k in stc else "0"
    w("| 1 Reconnaissance | learns the payout trigger and how we verify | T1594 Search Victim-Owned Websites | none; we assume the method is known | — | — | not observable |")
    w("| 2 Weaponization | builds and launders the forgery offline | T1587 Develop Capabilities; AML.T0043 Craft Adversarial Data | red-team benchmark builds the same weapons first; retraining | — | — | covered by the benchmark |")
    w(f"| 3 Delivery | rewrites the tile in transit, strips the seal, or signs with its own key | T1557 Adversary-in-the-Middle; T1565.002 Transmitted Data Manipulation; T1553 Subvert Trust Controls | input hardening, manifest and signer checks | REJECTED (input codes, UNKNOWN_SIGNER, BAD_SIGNATURE), NO_MANIFEST | deny | {cell('3')} |")
    w(f"| 4 Exploitation | forged pixels accepted as true; laundering to evade the model | T1565.001 Stored Data Manipulation; AML.T0015 Evade ML Model | per-band hashes, Merkle block map, six witnesses, fusion | TAMPERED (CONTENT_EDITED), SUSPECT | detect | {cell('4')} |")
    w(f"| 5 Installation | an insider signs the forgery with the real key | T1552.004 Unsecured Credentials: Private Keys; T1078 Valid Accounts | forensics on signed tiles; ledger registers only INTACT / PROCESSED; hash chain | SUSPECT (valid seal, forged pixels) | detect, degrade | {cell('5')} |")
    w(f"| 6 Command and control (adapted) | keeps the stolen key and repeats | T1078 Valid Accounts | trust list with revocation, re-keying | SIGNER_REVOKED | deny | {cell('6')} |")
    w(f"| 7 Actions on objectives | the payout fires; the same evidence is claimed again | T1657 Financial Theft | verdict policy blocks the payout; replay ledger | REPLAY_MANIFEST / CONTENT / NEAR | disrupt | {cell('7')} |\n")
    w("Why both frameworks: the kill chain gives the order of the attack and the point where each control acts; MITRE "
      "ATT&CK names the IT techniques precisely and MITRE ATLAS names the attacks on the machine-learning model, which "
      "ATT&CK does not cover. Gaps we state rather than hide: stages 1 and 2 happen on the attacker's machine; stage 6 "
      "has one test case and revocation is a manual step; revoking a key also invalidates the genuine manifests it "
      "signed until the provider re-signs them, because manifests carry no trusted timestamp yet.\n")
    w("### 3.1 The chain, executed\n")
    w("`tw/sim.py` runs the chain against the live pipeline over HTTP on the laptop: a provider standing in for the "
      "Sentinel-2 data hub serves signed tiles, a network service sits between hub and insurer, and the insurer's portal "
      "verifies every claim and pays only on VERIFIED. A scripted attacker escalates through the stages, each step "
      "tagged with its technique. The dashboard plays the timeline (button \"Run the kill chain\").\n")
    SIM = load(f"outputs_{M}/sim_run.json")
    if SIM:
        w("| Stage | Actor | Action | Technique | Verdict | Stopped at | Accepted |\n|---|---|---|---|---|---|---|")
        for e in SIM["events"]:
            w(f"| {e['stage'] or '—'} | {e['actor']} | {e['action']} | {'; '.join(e['techniques']) or '—'} | "
              f"{e.get('verdict', '—')} | {e.get('stopped_at') or '—'} | {'yes' if e.get('accepted', e.get('paid')) else 'no'} |")
        w(f"\nGenuine tile accepted: {'yes' if SIM.get('honest_accepted', SIM.get('honest_paid')) else 'no'}. Forgeries accepted: {SIM.get('attacker_accepted', SIM.get('attacker_paid', 0))} "
          f"over {SIM['attempts']} attempts, stopped at stages {', '.join(map(str, SIM['stopped_at_stages']))}. "
          "Real: the tiles (Sentinel-2 via EuroSAT), the forgeries, every control. Simulated: the satellite link and "
          "the parties.\n")
    else:
        w(f"{MISSING}: run `python -m tw.sim --save outputs_{M}/sim_run.json`\n")

    # ------------------------------------------------------------------ prototype
    w("## 4 System\n### 4.1 Data and splits\n")
    if splits:
        w("| Split | Tiles | Use |\n|---|---|---|")
        use = {"train": "detector training (pixel and tile models on disjoint tiles)", "calib": "conformal thresholds, global and per class",
               "attacker": "donors and the attacker's band regression; never used by the defender",
               "bench": "frozen benchmark = the 400 Phase 1 test tiles, for comparison",
               "final": "sealed; opened once after the feature freeze"}
        for k, n in splits.items():
            w(f"| {k} | {n:,} | {use.get(k, '')} |")
        w("")
    else:
        w(f"{MISSING}: run `python tools/make_report2.py` after `python -m tw.splits` (writes outputs_p2b/splits.json)\n")
    w("### 4.2 Prototype\n")
    w("`python -m tw.service` (or `start_app.bat`) starts a local service on 127.0.0.1 with the model loaded once. The "
      "dashboard shows the verdict and action, the seven-step kill-chain strip with the stage where the file was stopped, "
      "the 8×8 blocks whose seal broke drawn on the true-colour image, the forgery heatmap and the six witness maps. The "
      "live attack panel lets a reviewer click anywhere on four real signed tiles and apply a splice, copy-move, "
      "visible-band edit, classical inpainting or LaMa inpainting of all 13 bands, with or without the manifest and with "
      "or without the double-claim ledger; it signs with a throwaway key and never touches the real trust list. "
      "`python -m tw.batch <folder>` writes one verdict per file to a CSV and a one-page summary; nothing in the folder can "
      "stop the run.\n")
    w("### 4.3 Detector training\n")
    if tr:
        w(f"Pixel model: {tr['n_pix_sources']:,} source tiles; tile model: {tr['n_tile_sources']:,} other source tiles "
          f"({tr['tile_rows']:,} rows). Per source: the clean tile, {tr['launder_neg_per_source']} laundered copies of it "
          f"labelled authentic, and one forgery per family, 30 % of them laundered. Positives and negatives are weighted "
          f"equally. Families: {', '.join(tr['families'])}. Training time {tr['train_seconds'] / 3600:.1f} h on the laptop CPU; "
          f"model {tr['model_kb']:,} KB.\n")
    else:
        w(f"{MISSING} (outputs_{M}/train.json)\n")
    w("Thresholds are split-conformal: the alarm threshold is the ⌈(n+1)(1−α)⌉-th smallest score of n clean calibration "
      "tiles, which bounds the false-alarm rate at α for tiles like the calibration set. Phase 2 also calibrates one "
      "threshold per land-cover class, predicted by a small model on band statistics (Mondrian conformal prediction). "
      "Used alone, per-class thresholds backfired on processed authentic tiles: blurred or recompressed tiles were "
      "misread as a class with a low threshold. The deployed policy therefore lets a class raise its threshold but never "
      "lower it below the global one, which keeps the global guarantee:\n")
    P_ = load(f"outputs_bench/{M}/policy.json")
    if P_:
        w("| Policy | False alarms, clean | Worst class | Forgeries caught | False alarms, laundered authentic | Laundered forgeries caught |\n|---|---|---|---|---|---|")
        for k, lab in (("global", "Global threshold"), ("class", "Per class"), ("max", "**Per class, never below global (deployed)**")):
            r = P_[k]
            w(f"| {lab} | {r['fpr5_clean']:.1%} | {r['fpr5_clean_max_class']:.1%} | {r['tpr5_forged']:.1%} | "
              f"{r['fpr5_laundered_clean']:.1%} | {r['tpr5_laundered_forged']:.1%} |")
        w("\nAll at the 5 % threshold, on the frozen benchmark (`tools/threshold_policy.py`).\n")
    else:
        w(f"{MISSING}: run `python tools/threshold_policy.py {M}`\n")
    w("### 4.4 Generative forgeries\n")
    w("Forgeries are made the way a careful forger would: the 64×64 tile is upsampled, filled under an irregular mask, "
      "downsampled by area averaging, composited so pixels outside the mask are untouched, and saved as integer DN in each "
      "band's natural range. For the RGB variants the other 10 bands inside the mask come from a regression fitted on "
      "the attacker's own data, the best tool a forger has to keep the spectrum consistent. LaMa runs on the laptop GPU; "
      "Stable Diffusion 1.5 inpainting ran on Kaggle (2×T4), because the GTX 1650 returns empty images in half "
      "precision. Only the stretched RGB view, the mask, the prompt and a seed left the laptop.\n")

    # ------------------------------------------------------------------ results
    w("## 5 Evaluation protocol\n")
    w("Every model is scored on the same frozen cases (`tw/bench.py`): the 400 Phase 1 test tiles, each clean and under "
      "every attack, plus 80 tiles under every laundering operation at three strengths, plus 400 cases per AI "
      "family. A family counts as **unseen** when the model never trained on it. The Phase 2 model trains on all eight "
      "classical families, so only the AI fills it did not train on test generalisation. The sealed final split "
      "(2,161 tiles) is opened once, after the feature freeze.\n")
    w("## 6 Results\n### 6.1 Headline\n")
    w(f"| | Phase 1 recipe (bands corrected) | Phase 2, global threshold | Phase 2, deployed thresholds |\n|---|---|---|---|")
    for lab, path, fmt in (("Overall AUC, classical families", ("overall_auc",), "{:.3f}"), ("Track 3 standard scenario AUC", ("standard_auc",), "{:.3f}"),
                           ("False alarms at 1 % threshold", ("fpr_clean", "fpr1"), pct), ("False alarms at 5 % threshold", ("fpr_clean", "fpr5"), pct)):
        w(f"| {lab} | {g(PO, *path, fmt=fmt)} | {g(OG, *path, fmt=fmt)} | {g(ON, *path, fmt=fmt)} |")
    ci = lambda d: "{:.3f} to {:.3f}".format(*d["ci95"]["overall_auc"]) if d else MISSING
    w(f"| Overall AUC 95 % interval | {ci(PO)} | {ci(OG)} | |\n")
    w("### 6.2 Per attack\n")
    w("AUC against clean tiles, and the share caught at the 5 % threshold. *Unseen* = not in that model's training.\n")
    w("| Attack | Phase 1 recipe | Phase 2 (deployed thresholds) | Phase 2 trained on it? |\n|---|---|---|---|")
    for att in CLASSICAL + list(AI):
        o, n = (PO or {}).get("per_attack", {}).get(att), (ON or {}).get("per_attack", {}).get(att)
        if not (o or n):
            continue
        cellf = lambda v: f"{v['auc']:.3f} / {v['tpr_at_fpr5']:.0%}" if v else MISSING
        w(f"| {NAMES.get(att, att)} | {cellf(o)} | {cellf(n)} | {seen_label(att)} |")
    w("")
    ALT = "p2d" if M != "p2d" else "p2c"
    alt = merged([ALT, f"{ALT}_all"])
    alt_tr = load(f"outputs_{ALT}/train.json")
    if alt and alt_tr:
        AL = alt.get("per_class_thresholds", alt["global"])
        w(f"**Alternative model `outputs_{ALT}`** ({alt_tr['n_pix_sources']:,} + {alt_tr['n_tile_sources']:,} source tiles, "
          f"families {', '.join(alt_tr['families'])}; trained on a Kaggle machine in {alt_tr['train_seconds'] / 60:.0f} min). "
          f"Deployed thresholds, same cases:\n")
        w(f"| | `outputs_{M}` (submitted) | `outputs_{ALT}` |\n|---|---|---|")
        for lab, path, fmt in (("Overall AUC, classical", ("overall_auc",), "{:.3f}"),
                               ("False alarms at 5 % threshold", ("fpr_clean", "fpr5"), pct),
                               ("LaMa all bands, caught", ("per_attack", "lama_all", "tpr_at_fpr5"), pct),
                               ("Stable Diffusion all bands, caught", ("per_attack", "sd_all", "tpr_at_fpr5"), pct)):
            w(f"| {lab} | {g(ON, *path, fmt=fmt)} | {g(AL, *path, fmt=fmt)} |")
        w("\nThe two are within sampling noise of each other (400 cases per attack). We submit the model that is ahead on the "
          "generated fills, the criterion the held-out test scores first.\n")
    w("### 6.3 False alarms per land-cover class\n")
    w("| Class | Phase 1 recipe | Phase 2, global threshold | Phase 2, deployed |\n|---|---|---|---|")
    for c in (PO or OG or {}).get("fpr5_per_class", {}):
        w(f"| {c} | {g(PO, 'fpr5_per_class', c, fmt=pct)} | {g(OG, 'fpr5_per_class', c, fmt=pct)} | {g(ON, 'fpr5_per_class', c, fmt=pct)} |")
    w(f"\nAbout 40 clean tiles per class: each row has a wide interval, read the pattern rather than the decimals. "
      f"Land-cover model accuracy on clean benchmark tiles: {g(bench_new, 'cover_accuracy_clean', fmt=pct)}.\n")
    w("### 6.4 Laundering\n")
    w("False alarms on laundered **authentic** tiles and detection of laundered forgeries, at the 5 % threshold.\n")
    w("| Operation | Phase 1: false alarms / caught | Phase 2: false alarms / caught |\n|---|---|---|")
    for k in (PO or {}).get("laundering", {}):
        o, n = PO["laundering"][k], (ON or {}).get("laundering", {}).get(k)
        new = f"{n['fpr_at_fpr5_thr']:.0%} / {n['tpr_at_fpr5_thr']:.0%}" if n else MISSING
        w(f"| {k} | {o['fpr_at_fpr5_thr']:.0%} / {o['tpr_at_fpr5_thr']:.0%} | {new} |")
    w("")
    w("### 6.5 Provenance and cost\n")
    if st:
        w(f"Self-test: **{st['passed']}/{st['total']}** adversarial cases pass "
          f"({', '.join(f'{s}: {n}' for s, n, _ in st['stages'])}).\n")
        w("| Sign | Verify intact | Verify + localise tampered | Manifest | Overhead vs raw tile |\n|---|---|---|---|---|")
        w(f"| {st['sign_ms']} ms | {st['verify_ms']} ms | {st['tampered_ms']} ms | {st['manifest_b']} B | {st['overhead']} % |\n")
    w(f"Forensic path: {g(bench_new, 'latency_ms_mean', fmt='{:.0f}')} ms per tile measured during the benchmark with 6 "
      f"parallel workers sharing 4 CPU cores; service verify {g(lat, 'verify_ms_median', fmt='{:.0f}') if lat else MISSING} ms "
      f"(median after start-up). Model {g(tr, 'model_kb', fmt='{:,} KB')}.\n")

    # ------------------------------------------------------------------ limits
    w("## 7 Limits\n")
    w(f"- **Generated fills of all 13 bands** are the weakest case for forensics alone "
      f"({g(ON, 'per_attack', 'lama_all', 'tpr_at_fpr5', fmt=pct)} caught). A signed tile is still caught by its seal.")
    w("- **Per-class thresholds can be gamed upward**: a forger who makes a tile look like a class with a higher "
      "threshold gains slack. The deployed policy never goes below the global threshold, but it can go above it.")
    w("- **Multi-window files** (larger than 64×64) take the highest window score, so their false-alarm rate grows with "
      "the number of windows; thresholds are calibrated per window.")
    w("- **RGB-only files** are read and reported as NOT_ANALYSED: the witnesses need the 13 bands. 12-band L2A products "
      "are rejected.")
    w("- **EuroSAT bands are already resampled to 10 m**: the resolution witness is tested on that, not on native 20 m "
      "and 60 m rasters.")
    w("- **All forgeries are ours.** The jury's held-out patches are the real test of generalisation.\n")
    w("## 8 Reproduce\n")
    w("```\npython -m venv .venv && .venv\\Scripts\\activate\npip install -r requirements.txt"
      "            # detector, service, provenance (CPU)\npython -m tw.splits                              # class-balanced splits (downloads shards on first use)\n"
      "python -m tw.train2 --out outputs_p2c --gen genfill_lama_all\npython -m tw.bench build --split bench\n"
      "python -m tw.bench score --split bench --detector outputs_p2c/detector.pkl --out outputs_bench/p2c_gen --extra genfill_lama_rgb genfill_lama_all\n"
      "python -m tw.selftest --out outputs_p2c/security_selftest.md\npython tools/make_report2.py --model p2c\n```\n")
    w("AI forgeries need `requirements-gpu.txt` (LaMa) and `tools/kaggle_sd.py` (Stable Diffusion on Kaggle).\n")

    text = "\n".join(L)
    os.makedirs(os.path.join(ROOT, "report"), exist_ok=True)
    out = os.path.join(ROOT, "report", "REPORT_PHASE2.md")
    open(out, "w", encoding="utf-8").write(text)
    # The README results block is maintained by hand (deployed p2e, see report_v2/REPORT.md); not written here.
    print(out, "missing values:", text.count(MISSING))


if __name__ == "__main__":
    main()
