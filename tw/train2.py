"""Phase 2 retraining (task A2 + A5): more data, all eight attack families, laundering as augmentation,
per-class (Mondrian) conformal thresholds.

    python -m tw.train2 --out outputs_p2b [--n-pix 1500] [--n-tile 4000] [--families all|phase1]

Differences from Phase 1 tw.run_eval:
  - sources from the class-balanced "train" split (16,039 tiles, all 10 classes) instead of 500 pool tiles
  - pixel and tile models trained on DISJOINT sources (no stacking leak)
  - negatives include laundered authentic tiles (blur / noise / requant / resample): benign processing is not forgery
  - forgeries are sometimes laundered too, so a forger cannot hide by blurring
  - land-cover model + per-class thresholds from the 2,000-tile calib split (200 per class)
Evaluation is NOT done here: score the result with  python -m tw.bench score --split bench ...
"""
import argparse, json, os, pickle, time
from concurrent.futures import ProcessPoolExecutor

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

from . import attacks as A
from . import work as W
from .bench import bench_dir, value_range
from .data import CLASSES
from .fusion import Detector, cover_features, pixel_features, tile_features
from .splits import all_tiles, splits
from .witnesses import Physics, maps

WORKERS = int(os.environ.get("TW_WORKERS", "6"))
PER_TILE = 96


def log(*a):
    print(f"[{time.time() - T0:6.0f}s]", *a, flush=True)


def _pix_job(job):
    gi, attack, donor, seed, launder = job
    x, m = W.forge(gi, attack, donor, seed, launder)
    F, lab = pixel_features(maps(x, W.S["phys"])), m.ravel()
    rng = np.random.default_rng(seed + 1)
    pos, neg = np.where(lab == 1)[0], np.where(lab == 0)[0]
    sel = np.concatenate([rng.choice(pos, min(len(pos), PER_TILE // 2), replace=False) if len(pos) else [],
                          rng.choice(neg, PER_TILE // 2 if len(pos) else PER_TILE // 4, replace=False)]).astype(int)
    return F[sel].astype(np.float32), lab[sel].astype(np.uint8)


def _tile_job(job):
    gi, attack, donor, seed, launder = job
    x, _ = W.forge(gi, attack, donor, seed, launder)
    M = maps(x, W.S["phys"])
    return tile_features(M, W.S["det"].heatmap(M))


def _cover_job(gi):
    return cover_features(np.asarray(W.S["X"][gi], np.float32))


def jobs_for(sources, families, rng, p_launder_neg=2, p_launder_pos=0.3, p_small=0.0, p_evade=0.0, n_clean_post=0):
    """clean + each family per source; p_launder_neg laundered clean copies per source; a share of forgeries laundered;
    a share p_small of forgeries uses the small-region variant ("~s", regions scaled to 25-60 %);
    n_clean_post clean copies per source through the evasive forger's whole-tile knobs ("clean~p"), so that
    whole-tile requant / blur, which "~e" puts on forgeries, is not learned as a forgery cue."""
    ops = [(op, lv) for op, lvs in A.LAUNDER.items() for lv in lvs]
    jobs, labels = [], []
    for gi in sources:
        gi = int(gi)
        jobs.append((gi, "clean", 0, int(rng.integers(2**31)), None)); labels.append(0)
        for _ in range(p_launder_neg):
            jobs.append((gi, "clean", 0, int(rng.integers(2**31)), ops[rng.integers(len(ops))])); labels.append(0)
        for _ in range(n_clean_post):
            jobs.append((gi, "clean~p", 0, int(rng.integers(2**31)), None)); labels.append(0)
        for a in families:
            lau = ops[rng.integers(len(ops))] if rng.random() < p_launder_pos else None
            donor = int(rng.choice(sources))
            while donor == gi:
                donor = int(rng.choice(sources))
            if p_small and rng.random() < p_small:
                a = a + "~s"
            if p_evade and rng.random() < p_evade:
                a = a + "~e"
            jobs.append((gi, a, donor, int(rng.integers(2**31)), lau)); labels.append(1)
    return jobs, np.array(labels)


def main(argv=None):
    global T0
    T0 = time.time()
    ap = argparse.ArgumentParser(prog="tw.train2")
    ap.add_argument("--out", default="outputs_p2b")
    ap.add_argument("--n-pix", type=int, default=1500)
    ap.add_argument("--n-tile", type=int, default=4000)
    ap.add_argument("--families", default="all", choices=["all", "phase1"])
    ap.add_argument("--launder-neg", type=int, default=2)
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--small-share", type=float, default=0.0, help="share of classical forgeries made small (plan A7)")
    ap.add_argument("--evade-share", type=float, default=0.0, help="share of classical forgeries post-processed by an adaptive forger (A9)")
    ap.add_argument("--clean-post", type=int, default=0, help="clean copies per source through the evasive forger's whole-tile knobs")
    ap.add_argument("--gen-weight", type=float, default=1.0, help="tile-stage weight of pre-generated forgeries relative to classical ones")
    ap.add_argument("--gen", nargs="*", default=[], help="pre-generated training forgeries in bench/train_gen, e.g. genfill_lama_all sd_train")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    rng = np.random.default_rng(a.seed)
    X, y, _ = all_tiles()
    S = splits()
    train = rng.permutation(S["train"])
    I_PIX, I_TILE = train[:a.n_pix], train[a.n_pix:a.n_pix + a.n_tile]
    fams = A.TRAIN_ATTACKS + A.HELDOUT_ATTACKS if a.families == "all" else list(A.TRAIN_ATTACKS)
    log("pixel sources", len(I_PIX), "tile sources", len(I_TILE), "families", fams)

    # defender's own simulators, fitted on defender data only
    fit_src = train[:800]
    LO, HI = value_range(fit_src, X, rng)
    phys = Physics().fit(np.stack([np.asarray(X[i], np.float32) for i in fit_src]), rng)
    lift = A.SpectralLift(np.stack([np.asarray(X[i], np.float32) for i in fit_src[:600]]), rng)
    det = Detector(phys)
    # pre-generated forgeries (e.g. LaMa / diffusion fills): half to the pixel stage, half to the tile stage
    gen, gen_jobs = {}, ([], [])
    for name in a.gen:
        d = bench_dir("train_gen")
        xp, mp = os.path.join(d, f"{name}_X.npy"), os.path.join(d, f"{name}_meta.npz")
        meta = np.load(mp)
        gen[name] = (xp, mp)
        ok = np.where(meta["kind"] == "main")[0]
        ops = [(op, lv) for op, lvs in A.LAUNDER.items() for lv in lvs]
        for h, rows in enumerate((ok[: len(ok) // 2], ok[len(ok) // 2:])):
            for r in rows:
                lau = ops[rng.integers(len(ops))] if rng.random() < 0.3 else None
                ev = "~e" if a.evade_share and rng.random() < a.evade_share else ""
                gen_jobs[h].append((int(meta["src"][r]), "pre:" + name + ev, int(r), int(rng.integers(2**31)), lau))
        log("pre-generated", name, len(ok), "cases")
    base = {"LO": LO, "HI": HI, "lift": lift, "phys": phys, "gen": gen}

    # ---- stage 1: pixel model
    jobs, _ = jobs_for(I_PIX, fams, rng, a.launder_neg, p_small=a.small_share, p_evade=a.evade_share, n_clean_post=a.clean_post)
    jobs += gen_jobs[0]
    with ProcessPoolExecutor(WORKERS, initializer=W.init, initargs=(pickle.dumps(base),)) as ex:
        parts = list(ex.map(_pix_job, jobs, chunksize=8))
    F = np.concatenate([p[0] for p in parts]); L = np.concatenate([p[1] for p in parts]); del parts
    log("pixel rows", F.shape, "positive share", round(float(L.mean()), 3))
    det.fit_pixel_xy(F, L); del F, L
    log("pixel model fitted")

    # ---- stage 2: tile model (disjoint sources), classes balanced by weight
    jobs, ylab = jobs_for(I_TILE, fams, rng, a.launder_neg, p_small=a.small_share, p_evade=a.evade_share, n_clean_post=a.clean_post)
    n_cls = len(jobs)
    jobs += gen_jobs[1]; ylab = np.r_[ylab, np.ones(len(gen_jobs[1]), int)]
    with ProcessPoolExecutor(WORKERS, initializer=W.init, initargs=(pickle.dumps({**base, "det": det}),)) as ex:
        T = np.stack(list(ex.map(_tile_job, jobs, chunksize=8)))
    g = np.r_[np.ones(n_cls), np.full(len(ylab) - n_cls, a.gen_weight)]          # pre-generated rows up-weighted
    w = np.where(ylab == 1, g, 0.0)
    w = np.where(ylab == 1, 0.5 * w / w.sum(), 0.5 / (ylab == 0).sum()) * len(ylab)
    det.tile = HistGradientBoostingClassifier(max_iter=400, learning_rate=0.05, max_leaf_nodes=15,
                                              l2_regularization=1.0, random_state=0).fit(T, ylab, sample_weight=w)
    log("tile model fitted on", len(ylab), "rows; negatives", int((ylab == 0).sum()))
    np.savez_compressed(os.path.join(a.out, "tile_train.npz"), T=T, y=ylab, jobs=np.array([str(j) for j in jobs]))

    # ---- stage 3: land-cover model (clean train tiles) + calibration on the calib split
    cover_src = train[a.n_pix + a.n_tile:a.n_pix + a.n_tile + 4000]
    with ProcessPoolExecutor(WORKERS, initializer=W.init, initargs=(pickle.dumps(base),)) as ex:
        C = np.stack(list(ex.map(_cover_job, [int(i) for i in cover_src], chunksize=32)))
        Cc = np.stack(list(ex.map(_cover_job, [int(i) for i in S["calib"]], chunksize=32)))
    det.cover = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, random_state=0).fit(C, y[cover_src])
    pred_c = det.cover.predict(Cc)
    log("land-cover accuracy on calib", round(float(np.mean(pred_c == y[S["calib"]])), 3))
    cal_jobs = [(int(i), "clean", 0, 0, None) for i in S["calib"]]
    with ProcessPoolExecutor(WORKERS, initializer=W.init, initargs=(pickle.dumps({**base, "det": det}),)) as ex:
        Tc = np.stack(list(ex.map(_tile_job, cal_jobs, chunksize=16)))
    sc = det.tile.predict_proba(Tc)[:, 1]

    def conformal(s, alpha):
        s = np.sort(s); k = int(np.ceil((len(s) + 1) * (1 - alpha)))
        return float(s[min(k, len(s)) - 1])

    det.threshold = {"fpr1": conformal(sc, 0.01), "fpr5": conformal(sc, 0.05)}
    det.threshold_by_class = {int(c): {"fpr1": conformal(sc[pred_c == c], 0.01), "fpr5": conformal(sc[pred_c == c], 0.05)}
                              for c in np.unique(pred_c) if (pred_c == c).sum() >= 100}
    log("global thresholds", det.threshold)
    for c, t in det.threshold_by_class.items():
        log(f"  {CLASSES[c]:<22} n={int((pred_c == c).sum()):>4}  fpr5 thr {t['fpr5']:.5f}  fpr1 thr {t['fpr1']:.5f}")
    with open(os.path.join(a.out, "detector.pkl"), "wb") as fh:
        pickle.dump(det, fh)
    info = {"families": fams + ["pre:" + g for g in a.gen],"n_pix_sources": len(I_PIX), "n_tile_sources": len(I_TILE), "tile_rows": int(len(ylab)),
            "launder_neg_per_source": a.launder_neg,
            "small_share": a.small_share, "evade_share": a.evade_share, "clean_post": a.clean_post, "gen_weight": a.gen_weight, "threshold": det.threshold,
            "threshold_by_class": {CLASSES[c]: t for c, t in det.threshold_by_class.items()},
            "cover_accuracy_calib": float(np.mean(pred_c == y[S["calib"]])), "train_seconds": round(time.time() - T0),
            "model_kb": round(os.path.getsize(os.path.join(a.out, "detector.pkl")) / 1024)}
    json.dump(info, open(os.path.join(a.out, "train.json"), "w"), indent=1)
    log("saved", os.path.join(a.out, "detector.pkl"), info["model_kb"], "KB")


if __name__ == "__main__":
    main()
