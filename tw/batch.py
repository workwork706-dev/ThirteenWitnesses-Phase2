"""Batch mode (Phase 2, task B3): one command over a folder of mixed files -> results.csv + summary.md.

    python -m tw.batch <folder> --out outputs/batch [--detector outputs_p2e/detector.pkl] [--keydir keys] [--ledger L]

Every file gets exactly one row: a verdict, or a named rejection. Nothing in the folder can stop the run.
A manifest is looked for next to the file as <file>.manifest.json.

Files larger than 64x64 are analysed in 64x64 windows; the file score is the highest window score. The
thresholds were calibrated for ONE window, so a file with k windows has up to k times the false-alarm rate;
the summary states how many files were multi-window.
"""
import argparse, csv, json, os, sys, time
from collections import Counter

import numpy as np

from . import io as IO
from . import provenance as P

COLS = ["file", "format", "kind", "shape", "dtype", "windows", "seal", "seal_reasons", "score", "thr_fpr5",
        "thr_fpr1", "verdict", "action", "stage", "reject_code", "detail", "notes", "c2pa", "ms"]
SKIP_EXT = (".manifest.json", ".csv", ".md", ".txt", ".json")


def analyse_file(path, det, anchor, ledger, manifest_path=None, detail=None):
    """-> dict with the COLS keys (missing ones are filled with ''). If `detail` is a dict it receives the
    heatmap, witness maps, seal result and pixels for the dashboard."""
    row = {"file": os.path.basename(path)}
    try:
        L = IO.read(path)
    except IO.Rejected as e:
        return {**row, "verdict": "REJECTED", "action": "quarantine; not parsed", "reject_code": e.code,
                "detail": e.detail, "stage": 3}
    x = L.x
    row.update(format=L.fmt, kind=L.kind, shape="x".join(map(str, x.shape)), dtype=str(x.dtype),
               notes=";".join(L.notes))
    if L.kind == "rgb":
        return _analyse_rgb(row, x, detail)

    # ---- seal: only when a manifest is present (verify_seal needs the whole, square, block-aligned array)
    mpath, env = manifest_path or path + ".manifest.json", None
    if os.path.exists(mpath):
        try:
            with open(mpath) as fh:
                env = json.load(fh)
        except (ValueError, OSError):
            env = "<malformed>"
    c2 = None
    if env is None and L.fmt == "tiff" and anchor is not None:
        try:                                         # embedded C2PA manifest (tw.c2pa_seal), checked before forensics
            from . import c2pa_seal as C
            c2 = C.verify_file(path, x, anchor, ledger)
        except ImportError:
            row["notes"] = (row["notes"] + ";C2PA_SDK_MISSING").strip(";")
    if c2 is not None:
        seal = c2
        c = c2["c2pa"]
        row["c2pa"] = f"{c['state']} signer={c['signer']} ts={c['timestamp'] or 'none'}"
    elif env is not None:
        seal = P.verify_seal(x, env, anchor, ledger)
    else:
        bad = _validate_values(x)
        seal = {"status": "REJECTED", "reasons": [bad]} if bad else {"status": "NO_MANIFEST", "reasons": ["MANIFEST_MISSING"]}
    row.update(seal=seal["status"], seal_reasons=";".join(seal["reasons"]))

    # ---- forensics on 64x64 windows
    score, thr = 0.0, {"fpr1": float("inf"), "fpr5": float("inf")}
    wins = IO.windows(x.shape[1], x.shape[2])
    row["windows"] = len(wins)
    if seal["status"] == "REJECTED" and seal["reasons"][0] in ("NON_FINITE", "NON_INTEGER", "OUT_OF_RANGE", "BAD_DTYPE"):
        wins = []  # values are not valid DN: do not feed them to the models
    if det is None:
        row["notes"] = (row["notes"] + ";NO_DETECTOR").strip(";")
    elif not wins:
        row["notes"] = (row["notes"] + ";FORENSICS_SKIPPED").strip(";")
    else:
        best = None
        for r, c in wins:
            w = np.ascontiguousarray(x[:, r:r + 64, c:c + 64]).astype(np.float32)
            s, heat, M = det.analyse(w)
            t, _ = det.thresholds_for(w) if hasattr(det, "thresholds_for") else (det.threshold, None)
            if best is None or s / max(t["fpr5"], 1e-9) > best[0] / max(best[1]["fpr5"], 1e-9):
                best = (s, t, heat, M, (r, c))
        score, thr = best[0], best[1]
        row.update(score=f"{score:.5f}", thr_fpr5=f"{thr['fpr5']:.5f}", thr_fpr1=f"{thr['fpr1']:.5f}")
        if detail is not None:
            detail.update(heat=best[2], maps=best[3], window=best[4])
    v, action = P.verdict(seal, score, thr)
    if seal["status"] == "REJECTED":
        row["reject_code"] = seal["reasons"][0]
    if detail is not None:
        detail.update(seal=seal, x=x)
    return {**row, "verdict": v, "action": action, "stage": kill_chain_stage(v, seal)}


_RGB = {}


def rgb_detector(model_dir=None):
    """RGB fallback model (tw.rgb), loaded once; None when it is not trained / torch is missing."""
    model_dir = model_dir or os.environ.get("TW_RGB_MODEL", "outputs_rgb")
    if model_dir not in _RGB:
        try:
            from .rgb import RGBDetector
            _RGB[model_dir] = RGBDetector(model_dir) if os.path.exists(os.path.join(model_dir, "rgb_unet.pt")) else None
        except ImportError:
            _RGB[model_dir] = None
    return _RGB[model_dir]


def _analyse_rgb(row, img, detail=None):
    """3-band evidence: no seal can be checked and the 13 witnesses cannot run; only the RGB fallback detector."""
    det = rgb_detector()
    seal = {"status": "NO_MANIFEST", "reasons": ["MANIFEST_MISSING", "RGB_ONLY"]}
    row.update(seal="NO_MANIFEST", seal_reasons="MANIFEST_MISSING;RGB_ONLY")
    wins = IO.windows(img.shape[0], img.shape[1])
    row["windows"] = len(wins)
    if det is None or not wins:
        return {**row, "verdict": "NOT_ANALYSED", "action": "hold for manual check", "stage": 0, "reject_code": "RGB_ONLY",
                "detail": "3-band image: the 13-band witnesses cannot run" + ("" if det is None else "; image smaller than 64x64")}
    best = None
    for r, c in wins:
        s, heat = det.analyse(np.ascontiguousarray(img[r:r + 64, c:c + 64]))
        if best is None or s > best[0]:
            best = (s, heat, (r, c))
    thr = det.threshold
    row.update(score=f"{best[0]:.5f}", thr_fpr5=f"{thr['fpr5']:.5f}", thr_fpr1=f"{thr['fpr1']:.5f}",
               notes=(row["notes"] + ";RGB_FALLBACK(weaker evidence: 3 bands, no physics cross-checks)").strip(";"))
    v, action = P.verdict(seal, best[0], thr)
    if detail is not None:
        r, c = best[2]
        detail.update(seal=seal, heat=best[1], window=best[2], rgb_img=img[r:r + 64, c:c + 64])
    return {**row, "verdict": v, "action": action + " (RGB fallback)", "stage": kill_chain_stage(v, seal)}


STAGES = {3: "Delivery", 4: "Exploitation", 5: "Installation", 6: "Command and control", 7: "Actions on objectives"}


def kill_chain_stage(verdict, seal):
    """Kill-chain stage at which this file was stopped (workstream F2); 0 = not stopped."""
    reasons = seal.get("reasons", [])
    if any(r.startswith("REPLAY") for r in reasons):
        return 7
    if "SIGNER_REVOKED" in reasons:
        return 6
    if verdict == "REJECTED" or seal.get("status") == "NO_MANIFEST" and verdict in ("UNVERIFIED", "NOT_ANALYSED"):
        return 3
    if verdict == "SUSPECT" and seal.get("status") == "INTACT":
        return 5          # valid seal on forged pixels: the forgery was about to become a trusted record
    if verdict in ("TAMPERED", "SUSPECT"):
        return 4
    return 0


def _validate_values(x):
    """dtype / range checks of validate_tile, without its square-shape rule (windows handle any size)."""
    if not np.issubdtype(x.dtype, np.integer):
        if not np.issubdtype(x.dtype, np.floating):
            return "BAD_DTYPE"
        if not np.all(np.isfinite(x)):
            return "NON_FINITE"
        if np.any(x != np.round(x)):
            return "NON_INTEGER"
    if x.min() < 0 or x.max() > P.MAX_DN:
        return "OUT_OF_RANGE"
    return None


def run(folder, out, detector="outputs_p2e/detector.pkl", keydir="keys", ledger=None):
    from .cli import load_detector
    det = load_detector(detector)
    anchor = P.TrustAnchor(keydir)
    led = P.Ledger(ledger) if ledger else None
    os.makedirs(out, exist_ok=True)
    files = sorted(f for f in os.listdir(folder)
                   if os.path.isfile(os.path.join(folder, f)) and not f.lower().endswith(SKIP_EXT))
    rows, t0 = [], time.time()
    for f in files:
        t = time.time()
        try:
            row = analyse_file(os.path.join(folder, f), det, anchor, led)
        except Exception as e:  # last line of defence: a bug must cost one row, not the run
            row = {"file": f, "verdict": "REJECTED", "action": "quarantine; internal error",
                   "reject_code": "INTERNAL_ERROR", "detail": f"{type(e).__name__}: {str(e)[:120]}"}
        row["ms"] = f"{(time.time() - t) * 1e3:.0f}"
        rows.append({c: row.get(c, "") for c in COLS})
    with open(os.path.join(out, "results.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, COLS)
        w.writeheader(); w.writerows(rows)
    verdicts = Counter(r["verdict"] for r in rows)
    rejects = Counter(r["reject_code"] for r in rows if r["reject_code"])
    multi = sum(1 for r in rows if str(r["windows"]).isdigit() and int(r["windows"]) > 1)
    ms = [float(r["ms"]) for r in rows] or [0.0]
    lines = [f"# Batch summary: {os.path.abspath(folder)}", "",
             f"- files: {len(rows)}, total time {time.time() - t0:.1f} s, per file mean {np.mean(ms):.0f} ms, p95 {np.percentile(ms, 95):.0f} ms",
             f"- detector: {'loaded from ' + detector if det is not None else 'NOT LOADED (seal-only mode)'}",
             f"- files analysed in more than one 64x64 window: {multi} (false-alarm rate is higher for these)", "",
             "| Verdict | Files |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in verdicts.most_common()]
    if rejects:
        lines += ["", "| Reason code | Files |", "|---|---|"] + [f"| {k} | {v} |" for k, v in rejects.most_common()]
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.batch", description="Verdict for every file in a folder")
    ap.add_argument("folder"); ap.add_argument("--out", default="outputs/batch")
    ap.add_argument("--detector", default="outputs_p2e/detector.pkl"); ap.add_argument("--keydir", default="keys")
    ap.add_argument("--ledger")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.folder):
        sys.exit(f"error: not a folder: {a.folder}")
    rows = run(a.folder, a.out, a.detector, a.keydir, a.ledger)
    print(json.dumps({"files": len(rows), "verdicts": dict(Counter(r["verdict"] for r in rows)),
                      "csv": os.path.join(a.out, "results.csv"), "summary": os.path.join(a.out, "summary.md")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
