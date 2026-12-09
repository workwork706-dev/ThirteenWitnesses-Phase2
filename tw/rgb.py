"""RGB fallback detector (plan item A3): when the evidence is only a PNG / JPEG / 3-band image.

    python -m tw.rgb data   --out D:/tw_data/rgb            # render training / calibration / benchmark sets
    python -m tw.rgb train  --data D:/tw_data/rgb --out outputs_rgb
    python -m tw.rgb bench  --data D:/tw_data/rgb --model outputs_rgb

With 3 bands the 13 physical witnesses cannot run: there is no 20 m / 60 m band to cross-check, no atmosphere band,
no spectral consistency. What is left is the image itself: seams, resampling, texture and noise breaks, clones.
A small U-Net learns those from rendered RGB views of our forgeries. Expect far lower accuracy than the 13-band
path (Phase 1 RGB baseline AUC 0.71); the report states it as a fallback, never as equal evidence.

Rendering is randomised because we do not know how the jury's RGB patches were made: per-band or joint percentile
stretch, fixed DN scaling with gamma, 8 or 16 bit, PNG or JPEG (quality 60-100). Forgeries are applied to the 13-band
tile (our classical families incl. small regions, LaMa fills) or directly to the rendered 8-bit image (splice,
copy-move), then the whole image may be re-compressed or resampled, for clean and forged tiles alike.
Stable Diffusion fills are never used for training: they stay the unseen-generator test.
Sources: train split for training, calib split for the threshold, the 400 benchmark sources for the test.
"""
import argparse, json, os, pickle, sys, time
from concurrent.futures import ProcessPoolExecutor

import cv2
import numpy as np

from . import attacks as A
from .data import RGB

FAMS = ["splice", "copy_move", "inpaint", "generate", "resample_splice", "smooth_splice", "rgb_only"]


# ---------------------------------------------------------------- rendering & normalisation
def render(x13, rng):
    """13-band DN tile -> RGB image as the jury might receive it: (H, W, 3) uint8 or uint16."""
    rgb = x13[RGB].astype(np.float32)                                   # R, G, B = B4, B3, B2
    k = rng.random()
    if k < 0.35:                                                        # joint percentile stretch
        lo, hi = np.percentile(rgb, rng.uniform(0, 3)), np.percentile(rgb, rng.uniform(97, 100))
        u = (rgb - lo) / (hi - lo + 1)
    elif k < 0.6:                                                       # per-band percentile stretch
        lo = np.percentile(rgb, rng.uniform(0, 3), axis=(1, 2), keepdims=True)
        hi = np.percentile(rgb, rng.uniform(97, 100), axis=(1, 2), keepdims=True)
        u = (rgb - lo) / (hi - lo + 1)
    elif k < 0.9:                                                       # fixed scale + gamma (EuroSAT-RGB-like)
        u = (rgb / rng.uniform(1800, 4000)) ** rng.uniform(0.7, 1.2)
    else:                                                               # raw 16-bit DN
        return np.ascontiguousarray(rgb.transpose(1, 2, 0).clip(0, 65535).astype(np.uint16))
    return np.ascontiguousarray((np.clip(u, 0, 1) * 255).round().astype(np.uint8).transpose(1, 2, 0))


def degrade(img, rng):
    """Benign handling applied to clean and forged images alike: JPEG, resample, nothing."""
    if img.dtype != np.uint8:
        return img
    k = rng.random()
    if k < 0.35:
        ok, buf = cv2.imencode(".jpg", img[..., ::-1], [cv2.IMWRITE_JPEG_QUALITY, int(rng.integers(60, 101))])
        img = cv2.imdecode(buf, cv2.IMREAD_COLOR)[..., ::-1]
    elif k < 0.5:
        s = rng.uniform(0.6, 0.95)
        h, w = img.shape[:2]
        img = cv2.resize(cv2.resize(img, (int(w * s), int(h * s)), interpolation=cv2.INTER_AREA), (w, h),
                         interpolation=cv2.INTER_LINEAR)
    return np.ascontiguousarray(img)


def normalise(img):
    """Any (H, W, 3) image -> float32 (3, H, W), per-channel zero mean / unit spread (invariant to the stretch)."""
    a = img.astype(np.float32).transpose(2, 0, 1)
    mu = a.mean((1, 2), keepdims=True)
    sd = a.reshape(3, -1).std(1).reshape(3, 1, 1) + 1e-3 * (a.max() - a.min() + 1)
    return (a - mu) / sd


def rgb_space_forgery(img, donor, rng):
    """Forger who only has the 8-bit picture: splice from another picture or copy-move inside it."""
    out = img.copy(); m = np.zeros(img.shape[:2], np.uint8)
    h = w = int(rng.integers(5, 30))
    y, x = rng.integers(0, 64 - h, 2)
    if rng.random() < 0.5:
        sy, sx = rng.integers(0, 64 - h, 2); out[y:y + h, x:x + w] = donor[sy:sy + h, sx:sx + w]
    else:
        sy, sx = rng.integers(0, 64 - h, 2); out[y:y + h, x:x + w] = img[sy:sy + h, sx:sx + w]
    m[y:y + h, x:x + w] = 1
    if rng.random() < 0.5:                                              # feathered seam
        a = cv2.GaussianBlur(m.astype(np.float32), (0, 0), 1.2)[..., None]
        out = (img * (1 - a) + out * a).round().astype(img.dtype)
    return out, m


# ---------------------------------------------------------------- data
S = {}


def _init(state):
    from threadpoolctl import threadpool_limits
    cv2.setNumThreads(1); S["lim"] = threadpool_limits(1)
    S.update(pickle.loads(state))
    from .splits import all_tiles
    S["X"] = all_tiles()[0]
    for name, (xp, mp) in S.get("gen", {}).items():
        S["gen:" + name] = (np.load(xp, mmap_mode="r"), np.unpackbits(np.load(mp)["mask"], axis=1)[:, :4096].reshape(-1, 64, 64))


def _job(job):
    """(gi, kind, donor, seed) -> (uint8/uint16 image as float16-safe uint16, mask, label). kind: clean | fam | ~s | rgbspace | pre:name"""
    from .work import as_dn
    gi, kind, donor, seed = job
    rng = np.random.default_rng(seed)
    X, LO, HI = S["X"], S["LO"], S["HI"]
    x = np.asarray(X[gi], np.float32); m = np.zeros((64, 64), np.uint8)
    if kind.startswith("pre:"):
        GX, GM = S["gen:" + kind[4:]]
        x, m = np.asarray(GX[donor], np.float32), GM[donor].astype(np.uint8)
    elif kind not in ("clean", "rgbspace"):
        name, small = (kind[:-2], True) if kind.endswith("~s") else (kind, False)
        A.SCALE = float(rng.uniform(0.25, 0.6)) if small else 1.0
        try:
            xf, m = A.FUNCS[name](x, rng, donor=np.asarray(X[donor], np.float32))
        finally:
            A.SCALE = 1.0
        x = as_dn(xf, x, LO, HI)
    img = render(x, rng)
    if kind == "rgbspace":
        img = img if img.dtype == np.uint8 else (np.clip(img / 3000.0, 0, 1) * 255).astype(np.uint8)
        dimg = render(np.asarray(X[donor], np.float32), np.random.default_rng(seed + 1))
        dimg = dimg if dimg.dtype == np.uint8 else (np.clip(dimg / 3000.0, 0, 1) * 255).astype(np.uint8)
        img, m = rgb_space_forgery(img, dimg, rng)
    img = degrade(img, rng)
    return normalise(img).astype(np.float16), m, int(kind != "clean")


def jobs_for(sources, rng, pool, per_src_clean=2, gen_rows=None):
    jobs = []
    for gi in sources:
        gi = int(gi)
        for _ in range(per_src_clean):
            jobs.append((gi, "clean", 0, int(rng.integers(2**31))))
        fam = FAMS[rng.integers(len(FAMS))] + ("~s" if rng.random() < 0.3 else "")
        jobs.append((gi, fam, int(rng.choice(pool)), int(rng.integers(2**31))))
        if rng.random() < 0.5:
            jobs.append((gi, "rgbspace", int(rng.choice(pool)), int(rng.integers(2**31))))
    for name, rows, srcs in gen_rows or []:
        for r, s in zip(rows, srcs):
            jobs.append((int(s), "pre:" + name, int(r), int(rng.integers(2**31))))
    return jobs


def build_data(out, n_train=7000, workers=6, only=None):
    from .bench import bench_dir, value_range
    from .splits import all_tiles, splits
    X, y, _ = all_tiles(); Sp = splits()
    rng = np.random.default_rng(5)
    train = rng.permutation(Sp["train"])[:n_train]
    LO, HI = value_range(train[:800], X, rng)
    d = bench_dir("train_gen")
    gen = {}
    gen_rows = []
    for name in ("genfill_lama_all", "genfill_lama_all_varied"):
        mp = os.path.join(d, f"{name}_meta.npz")
        if os.path.exists(mp):
            M = np.load(mp); ok = np.where(M["kind"] == "main")[0]
            gen[name] = (os.path.join(d, f"{name}_X.npy"), mp); gen_rows.append((name, ok, M["src"][ok]))
    os.makedirs(out, exist_ok=True)
    sets = {"train": jobs_for(train, rng, train, 2, gen_rows),
            "calib": [(int(g), "clean", 0, int(rng.integers(2**31))) for g in Sp["calib"]]}
    # benchmark: 400 sources, clean x2 renders + every classical family (normal + small) + rgb-space edits + AI fills
    B = Sp["bench"]; bj, tags = [], []
    for g in B:
        for k in range(2):
            bj.append((int(g), "clean", 0, int(rng.integers(2**31)))); tags.append("clean")
        for f in FAMS:
            for v in ("", "~s"):
                bj.append((int(g), f + v, int(rng.choice(Sp["attacker"])), int(rng.integers(2**31)))); tags.append(f + ("_small" if v else ""))
        bj.append((int(g), "rgbspace", int(rng.choice(Sp["attacker"])), int(rng.integers(2**31)))); tags.append("rgb_space_edit")
    bd = bench_dir("bench")
    for name, fam in (("genfill_lama_rgb", "lama_rgb"), ("genfill_lama_all", "lama_all"), ("genfill_sd_rgb", "sd_rgb"),
                      ("genfill_sd_all", "sd_all"), ("genfill_lama_all_small", "lama_all_small"), ("genfill_sd_all_small", "sd_all_small")):
        mp = os.path.join(bd, f"{name}_meta.npz")
        if not os.path.exists(mp):
            continue
        M = np.load(mp); gen["b:" + name] = (os.path.join(bd, f"{name}_X.npy"), mp)
        for r in np.where(M["kind"] == "main")[0]:
            bj.append((int(M["src"][r]), "pre:b:" + name, int(r), int(rng.integers(2**31)))); tags.append(fam)
    sets["bench"] = bj
    state = pickle.dumps({"LO": LO, "HI": HI, "gen": gen})
    for name, jobs in sets.items():
        if only and name not in only:
            continue
        t0 = time.time()
        with ProcessPoolExecutor(workers, initializer=_init, initargs=(state,)) as ex:
            res = list(ex.map(_job, jobs, chunksize=32))
        np.savez(os.path.join(out, f"{name}.npz"), x=np.stack([r[0] for r in res]), m=np.stack([r[1] for r in res]),
                 y=np.array([r[2] for r in res], np.uint8), **({"tag": np.array(tags)} if name == "bench" else {}))
        print(json.dumps({"set": name, "n": len(res), "positives": int(sum(r[2] for r in res)), "s": round(time.time() - t0)}), flush=True)


# ---------------------------------------------------------------- model
def make_net():
    import torch.nn as nn

    def blk(i, o):
        return nn.Sequential(nn.Conv2d(i, o, 3, padding=1), nn.BatchNorm2d(o), nn.ReLU(inplace=True),
                             nn.Conv2d(o, o, 3, padding=1), nn.BatchNorm2d(o), nn.ReLU(inplace=True))

    class UNet(nn.Module):
        def __init__(self, c=32):
            super().__init__()
            self.e1, self.e2, self.e3 = blk(3, c), blk(c, 2 * c), blk(2 * c, 4 * c)
            self.pool = nn.MaxPool2d(2)
            self.u2, self.d2 = nn.ConvTranspose2d(4 * c, 2 * c, 2, 2), blk(4 * c, 2 * c)
            self.u1, self.d1 = nn.ConvTranspose2d(2 * c, c, 2, 2), blk(2 * c, c)
            self.out = nn.Conv2d(c, 1, 1)
            self.head = nn.Sequential(nn.AdaptiveAvgPool2d(1), nn.Flatten(), nn.Linear(4 * c, 1))

        def forward(self, x):
            import torch
            e1 = self.e1(x); e2 = self.e2(self.pool(e1)); e3 = self.e3(self.pool(e2))
            d2 = self.d2(torch.cat([self.u2(e3), e2], 1)); d1 = self.d1(torch.cat([self.u1(d2), e1], 1))
            pix = self.out(d1)[:, 0]
            top = torch.topk(pix.flatten(1), 40, dim=1).values.mean(1)          # strongest ~1 % of pixels
            return pix, self.head(e3)[:, 0] + top

    return UNet()


def train(data, out, epochs=25, bs=256):
    import torch
    import torch.nn.functional as F
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    D = np.load(os.path.join(data, "train.npz"))
    # whole set on the GPU once (fp16 images, uint8 masks): no per-batch host copies, little host RAM
    X = torch.from_numpy(D["x"]).to(dev); M = torch.from_numpy(D["m"]).to(dev); Y = torch.from_numpy(D["y"].astype(np.float32)).to(dev)
    del D
    n = len(Y); idx = np.random.default_rng(0).permutation(n); va, tr = idx[:n // 10], idx[n // 10:]
    net = make_net().to(dev)
    opt = torch.optim.AdamW(net.parameters(), 2e-3, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, 2e-3, total_steps=epochs * (len(tr) // bs + 1))
    pw = torch.tensor((Y == 0).sum() / max(1, (Y == 1).sum()), device=dev)
    os.makedirs(out, exist_ok=True); log = []
    from sklearn.metrics import roc_auc_score
    t0 = time.time()
    for ep in range(epochs):
        net.train(); perm = np.random.default_rng(ep).permutation(tr)
        for k in range(0, len(perm), bs):
            b = perm[k:k + bs]
            bt = torch.from_numpy(b).to(dev)
            xb, mb, yb = X[bt].float(), M[bt].float(), Y[bt]
            if np.random.rand() < 0.5:
                xb, mb = xb.flip(-1), mb.flip(-1)
            if np.random.rand() < 0.5:
                xb, mb = xb.flip(-2), mb.flip(-2)
            pix, tile = net(xb)
            loss = F.binary_cross_entropy_with_logits(pix, mb, pos_weight=torch.tensor(4.0, device=dev)) \
                + F.binary_cross_entropy_with_logits(tile, yb, pos_weight=pw)
            opt.zero_grad(); loss.backward(); opt.step(); sched.step()
        s = predict(net, X[torch.from_numpy(va).to(dev)], dev)
        auc = roc_auc_score(Y[torch.from_numpy(va).to(dev)].cpu().numpy(), s)
        log.append({"epoch": ep + 1, "val_auc": round(float(auc), 4), "loss": round(float(loss), 4), "s": round(time.time() - t0)})
        print(json.dumps(log[-1]), flush=True)
    torch.save(net.state_dict(), os.path.join(out, "rgb_unet.pt"))
    C = np.load(os.path.join(data, "calib.npz"))
    sc = predict(net, torch.from_numpy(C["x"].astype(np.float32)), dev)

    def conformal(s, alpha):
        s = np.sort(s); k = int(np.ceil((len(s) + 1) * (1 - alpha))); return float(s[min(k, len(s)) - 1])

    info = {"threshold": {"fpr1": conformal(sc, 0.01), "fpr5": conformal(sc, 0.05)}, "train_rows": int(len(tr)),
            "positives": int(Y.sum().item()), "epochs": epochs, "log": log, "families": FAMS + ["rgb_space_edit", "lama fills"],
            "train_seconds": round(time.time() - t0)}
    json.dump(info, open(os.path.join(out, "rgb_train.json"), "w"), indent=1)
    print(json.dumps(info["threshold"]))


def predict(net, X, dev, bs=1024, heat=False):
    import torch
    net.eval(); S_, H = [], []
    with torch.no_grad():
        for k in range(0, len(X), bs):
            pix, tile = net(X[k:k + bs].to(dev).float())
            S_.append(torch.sigmoid(tile).cpu().numpy())
            if heat:
                H.append(torch.sigmoid(pix).cpu().numpy())
    return (np.concatenate(S_), np.concatenate(H)) if heat else np.concatenate(S_)


class RGBDetector:
    """Loaded once by the service / batch: analyse(img (64,64,3)) -> (score, heatmap)."""

    def __init__(self, model_dir):
        import torch
        self.torch = torch
        self.net = make_net(); self.net.load_state_dict(torch.load(os.path.join(model_dir, "rgb_unet.pt"), map_location="cpu"))
        self.net.eval()
        self.threshold = json.load(open(os.path.join(model_dir, "rgb_train.json")))["threshold"]

    def analyse(self, img):
        x = self.torch.from_numpy(normalise(img)[None])
        with self.torch.no_grad():
            pix, tile = self.net(x)
        return float(self.torch.sigmoid(tile)[0]), self.torch.sigmoid(pix)[0].numpy()


def bench(data, model):
    import torch
    from sklearn.metrics import roc_auc_score
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    net = make_net().to(dev); net.load_state_dict(torch.load(os.path.join(model, "rgb_unet.pt"), map_location=dev))
    info = json.load(open(os.path.join(model, "rgb_train.json")))
    B = np.load(os.path.join(data, "bench.npz"))
    s = predict(net, torch.from_numpy(B["x"].astype(np.float32)), dev)
    tag, t5 = B["tag"], info["threshold"]["fpr5"]
    neg = s[tag == "clean"]
    res = {"false_alarms_fpr5": round(float((neg > t5).mean()), 4), "n_clean": int(len(neg)), "per_attack": {}}
    for t in dict.fromkeys(tag):
        if t == "clean":
            continue
        p = s[tag == t]
        res["per_attack"][t] = {"n": int(len(p)), "auc": round(float(roc_auc_score(np.r_[np.zeros(len(neg)), np.ones(len(p))], np.r_[neg, p])), 4),
                                "caught_fpr5": round(float((p > t5).mean()), 4)}
    allp = s[tag != "clean"]
    res["overall_auc"] = round(float(roc_auc_score(np.r_[np.zeros(len(neg)), np.ones(len(allp))], np.r_[neg, allp])), 4)
    json.dump(res, open(os.path.join(model, "rgb_bench.json"), "w"), indent=1)
    print(json.dumps(res, indent=1))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.rgb")
    sp = ap.add_subparsers(dest="cmd", required=True)
    d = sp.add_parser("data"); d.add_argument("--out", default="D:/tw_data/rgb"); d.add_argument("--n-train", type=int, default=7000)
    d.add_argument("--only", nargs="*", help="build only these sets: train calib bench")
    d.add_argument("--workers", type=int, default=int(os.environ.get("TW_WORKERS", "6")))
    t = sp.add_parser("train"); t.add_argument("--data", default="D:/tw_data/rgb"); t.add_argument("--out", default="outputs_rgb")
    t.add_argument("--epochs", type=int, default=25)
    b = sp.add_parser("bench"); b.add_argument("--data", default="D:/tw_data/rgb"); b.add_argument("--model", default="outputs_rgb")
    a = ap.parse_args(argv)
    if a.cmd == "data":
        build_data(a.out, a.n_train, a.workers, a.only)
    elif a.cmd == "train":
        train(a.data, a.out, a.epochs)
    else:
        bench(a.data, a.model)


if __name__ == "__main__":
    main()
