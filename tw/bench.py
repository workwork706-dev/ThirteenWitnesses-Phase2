"""Frozen benchmark: forge a test set ONCE, then score any detector on exactly the same cases.

    python -m tw.bench build --split bench                 # 400 Phase 1 test sources -> D:/tw_data/bench/bench/
    python -m tw.bench score --split bench --detector outputs_p2a/detector.pkl --out outputs_bench/p2a
    python -m tw.bench build --split final                 # ONLY after the feature freeze (sealed split)

Cases per source: clean + the 8 classical attack families. The first n_launder sources also get every
laundering op at every strength, applied to the clean tile and to one forgery. Extra attack families
(LaMa, diffusion) are added later as separate case files (tw.genfill) and scored the same way.
Donors and the spectral-lift regression come from the attacker split only.
"""
import argparse, json, os, pickle, sys, time
from concurrent.futures import ProcessPoolExecutor

import numpy as np

from . import attacks as A
from . import work as W
from .data import CLASSES, DATA_DIR

ALL = A.TRAIN_ATTACKS + A.HELDOUT_ATTACKS
STANDARD = ["splice", "resample_splice", "copy_move", "inpaint", "generate"]
LA = ["splice", "copy_move", "inpaint", "generate"]
WORKERS = int(os.environ.get("TW_WORKERS", "6"))


def bench_dir(split):
    return os.path.join(DATA_DIR, "bench", split)


def value_range(idx, X, rng):
    P = np.stack([np.asarray(X[i]) for i in rng.choice(idx, min(400, len(idx)), replace=False)])
    P = P.transpose(1, 0, 2, 3).reshape(13, -1)
    return np.percentile(P, 0.1, axis=1)[:, None, None], np.percentile(P, 99.9, axis=1)[:, None, None]


def _forge_job(job):
    gi, attack, donor, seed, launder = job
    x, m = W.forge(gi, attack, donor, seed, launder)
    return x.astype(np.uint16), np.packbits(m)


def build(split, n_launder=80, seed=7):
    from .splits import all_tiles, splits
    if split == "final" and os.environ.get("TW_OPEN_FINAL") != "yes":
        sys.exit("the final split is sealed: set TW_OPEN_FINAL=yes after the feature freeze")
    X, y, _ = all_tiles()
    S = splits()
    src, atk = S[split], S["attacker"]
    rng = np.random.default_rng(seed)
    LO, HI = value_range(atk, X, rng)
    lift = A.SpectralLift(np.stack([np.asarray(X[i], np.float32) for i in rng.choice(atk, 600, replace=False)]), rng)
    jobs, meta = [], []
    for n, gi in enumerate(src):
        for a in ["clean"] + ALL:
            jobs.append((int(gi), a, int(rng.choice(atk)), int(rng.integers(2**31)), None))
            meta.append(("main", a, int(a != "clean"), int(gi), "", 0.0))
        if n < n_launder:
            fa = LA[n % len(LA)]
            dn, sd = int(rng.choice(atk)), int(rng.integers(2**31))
            for op, levels in A.LAUNDER.items():
                for lv in levels:
                    jobs.append((int(gi), "clean", 0, 0, (op, lv))); meta.append(("launder", "clean", 0, int(gi), op, lv))
                    jobs.append((int(gi), fa, dn, sd, (op, lv))); meta.append(("launder", fa, 1, int(gi), op, lv))
    out = bench_dir(split); os.makedirs(out, exist_ok=True)
    BX = np.lib.format.open_memmap(os.path.join(out, "X.part.npy"), "w+", np.uint16, (len(jobs), 13, 64, 64))
    masks = np.zeros((len(jobs), 512), np.uint8)
    state = pickle.dumps({"LO": LO, "HI": HI, "lift": lift})
    t0 = time.time()
    with ProcessPoolExecutor(WORKERS, initializer=W.init, initargs=(state,)) as ex:
        for k, (x, m) in enumerate(ex.map(_forge_job, jobs, chunksize=16)):
            BX[k] = x; masks[k] = m
    BX.flush(); del BX
    os.replace(os.path.join(out, "X.part.npy"), os.path.join(out, "X.npy"))
    kind, attack, label, gsrc, op, lv = map(np.array, zip(*meta))
    np.savez(os.path.join(out, "meta.npz"), kind=kind, attack=attack, label=label.astype(int), src=gsrc.astype(int),
             cls=y[gsrc.astype(int)], op=op, level=lv.astype(float), mask=masks)
    print(json.dumps({"split": split, "cases": len(jobs), "sources": len(src), "seconds": round(time.time() - t0)}))


# ------------------------------------------------------------------ scoring
def _score_job(k):
    det, x = W.S["det"], np.asarray(W.S["BX"][k], np.float32)
    t = time.perf_counter()
    s, heat, _ = det.analyse(x)
    ms = (time.perf_counter() - t) * 1e3
    thr, c = det.thresholds_for(x)
    return s, (heat > 0.5), thr["fpr1"], thr["fpr5"], -1 if c is None else c, ms


def _auc(neg, pos):
    from sklearn.metrics import roc_auc_score
    return float(roc_auc_score(np.r_[np.zeros(len(neg)), np.ones(len(pos))], np.r_[neg, pos]))


def load_cases(split, extra=()):
    d = bench_dir(split)
    M = dict(np.load(os.path.join(d, "meta.npz")))
    M["file"] = np.array([os.path.join(d, "X.npy")] * len(M["label"]))
    M["row"] = np.arange(len(M["label"]))
    for name in extra:                      # appended families, e.g. genfill_lama
        e = dict(np.load(os.path.join(d, f"{name}_meta.npz")))
        e["file"] = np.array([os.path.join(d, f"{name}_X.npy")] * len(e["label"]))
        e["row"] = np.arange(len(e["label"]))
        for k in M:
            M[k] = np.concatenate([M[k], e[k]])
    return M


def score(split, detector, out, extra=()):
    from .cli import load_detector
    det = load_detector(detector)
    if det is None:
        sys.exit(f"no detector at {detector}")
    M = load_cases(split, extra)
    n = len(M["label"])
    res_s, res_hit, t1, t5, cls_pred, ms = (np.zeros(n), np.zeros((n, 64, 64), bool), np.zeros(n), np.zeros(n),
                                            np.zeros(n, int), np.zeros(n))
    t0 = time.time()
    for f in np.unique(M["file"]):
        sel = np.where(M["file"] == f)[0]
        state = pickle.dumps({"LO": None, "HI": None, "det": det, "bench_x": f})
        with ProcessPoolExecutor(WORKERS, initializer=W.init, initargs=(state,)) as ex:
            for k, r in zip(sel, ex.map(_score_job, M["row"][sel].tolist(), chunksize=16)):
                res_s[k], res_hit[k], t1[k], t5[k], cls_pred[k], ms[k] = r
    mask = np.unpackbits(M["mask"], axis=1)[:, :4096].reshape(n, 64, 64).astype(bool)
    res = {"detector": detector, "split": split, "cases": n, "score_seconds": round(time.time() - t0),
           "global": metrics(M, res_s, res_hit, mask, np.full(n, det.threshold["fpr1"]), np.full(n, det.threshold["fpr5"])),
           "latency_ms_mean": float(ms.mean()), "latency_ms_p95": float(np.percentile(ms, 95))}
    if (cls_pred >= 0).any():
        res["per_class_thresholds"] = metrics(M, res_s, res_hit, mask, t1, t5)
        main_clean = (M["kind"] == "main") & (M["label"] == 0)
        res["cover_accuracy_clean"] = float(np.mean(cls_pred[main_clean] == M["cls"][main_clean]))
    os.makedirs(out, exist_ok=True)
    json.dump(res, open(os.path.join(out, "bench.json"), "w"), indent=1)
    np.savez(os.path.join(out, "scores.npz"), score=res_s, t1=t1, t5=t5, cls_pred=cls_pred, attack=M["attack"],
             kind=M["kind"], label=M["label"], cls=M["cls"], src=M["src"], op=M["op"], level=M["level"])
    g = res["global"]
    print(json.dumps({"overall_auc": g["overall_auc"], "standard_auc": g["standard_auc"], "fpr": g["fpr_clean"],
                      "per_attack_auc": {a: round(v["auc"], 4) for a, v in g["per_attack"].items()}}, indent=1))
    return res


def metrics(M, s, hit, mask, t1, t5):
    main = M["kind"] == "main"
    cl = main & (M["label"] == 0)
    r = {"fpr_clean": {"fpr1": float(np.mean(s[cl] > t1[cl])), "fpr5": float(np.mean(s[cl] > t5[cl]))},
         "per_attack": {}}
    for a in [a for a in np.unique(M["attack"][main]) if a != "clean"]:
        sel = main & (M["attack"] == a)
        inter = (hit[sel] & mask[sel]).sum((1, 2)); uni = (hit[sel] | mask[sel]).sum((1, 2))
        r["per_attack"][a] = {"auc": _auc(s[cl], s[sel]), "tpr_at_fpr1": float(np.mean(s[sel] > t1[sel])),
                              "tpr_at_fpr5": float(np.mean(s[sel] > t5[sel])),
                              "pixel_iou": float(np.mean(inter / np.maximum(uni, 1))),
                              "pixel_f1": float(np.mean(2 * inter / np.maximum(hit[sel].sum((1, 2)) + mask[sel].sum((1, 2)), 1)))}
    forged = main & (M["label"] == 1)
    r["overall_auc"] = _auc(s[cl], s[forged])
    r["standard_auc"] = _auc(s[cl], s[forged & np.isin(M["attack"], STANDARD)])
    r["fpr5_per_class"] = {CLASSES[c]: float(np.mean(s[cl & (M["cls"] == c)] > t5[cl & (M["cls"] == c)]))
                           for c in np.unique(M["cls"][cl])}
    L = {}
    la = M["kind"] == "launder"
    for op, lv in sorted({(o, l) for o, l in zip(M["op"][la], M["level"][la])}):
        sel = la & (M["op"] == op) & (M["level"] == lv)
        neg, pos = sel & (M["label"] == 0), sel & (M["label"] == 1)
        L[f"{op}@{lv:g}"] = {"auc": _auc(s[neg], s[pos]), "fpr_at_fpr5_thr": float(np.mean(s[neg] > t5[neg])),
                             "tpr_at_fpr5_thr": float(np.mean(s[pos] > t5[pos]))}
    r["laundering"] = L
    # bootstrap over source tiles (a source and its forgeries move together)
    srcs = np.unique(M["src"][main]); brng = np.random.default_rng(1)
    by = {g: np.where(main & (M["src"] == g))[0] for g in srcs}
    b_auc, b_f5 = [], []
    for _ in range(300):
        pick = np.concatenate([by[g] for g in brng.choice(srcs, len(srcs))])
        lab = M["label"][pick]
        b_auc.append(_auc(s[pick][lab == 0], s[pick][lab == 1])); b_f5.append(np.mean(s[pick][lab == 0] > t5[pick][lab == 0]))
    r["ci95"] = {"overall_auc": [float(np.percentile(b_auc, 2.5)), float(np.percentile(b_auc, 97.5))],
                 "fpr5": [float(np.percentile(b_f5, 2.5)), float(np.percentile(b_f5, 97.5))]}
    return r


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.bench")
    sp = ap.add_subparsers(dest="cmd", required=True)
    b = sp.add_parser("build"); b.add_argument("--split", default="bench"); b.add_argument("--n-launder", type=int, default=80)
    s = sp.add_parser("score"); s.add_argument("--split", default="bench"); s.add_argument("--detector", required=True)
    s.add_argument("--out", required=True); s.add_argument("--extra", nargs="*", default=[])
    a = ap.parse_args(argv)
    if a.cmd == "build":
        build(a.split, a.n_launder)
    else:
        score(a.split, a.detector, a.out, a.extra)


if __name__ == "__main__":
    main()
