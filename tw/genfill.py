"""Realistic generative fills (Phase 2, task A4), replacing the classical "generate" stand-in.

    python -m tw.genfill --split bench --family lama_rgb        # LaMa on RGB, other 10 bands from an RGB regression
    python -m tw.genfill --split bench --family lama_all        # LaMa on every band (5 band triplets)
    python -m tw.genfill --split bench --family sd_rgb          # Stable Diffusion 1.5 inpainting on RGB + regression

Output: D:/tw_data/bench/<split>/genfill_<family>_X.npy + _meta.npz, scored with
    python -m tw.bench score --split bench --detector D --out O --extra genfill_lama_rgb genfill_lama_all genfill_sd_rgb

The forger's view: a 64x64 tile is upsampled to the model's working size, filled under an irregular mask (the same
blob masks as the Phase 1 attacks), downsampled with area averaging, composited so pixels outside the mask are
untouched, and saved as plausible integer DN (the as_dn rule). The regression for non-visible bands is fitted on
the ATTACKER split only, as in tw.bench.
Models (local, no network): LaMa ONNX at D:/tw_models/lama, SD 1.5 inpainting fp16 at D:/tw_models/sd15-inpaint.
"""
import argparse, json, os, sys, time

import numpy as np
import cv2

from . import attacks as A
from .bench import bench_dir, value_range
from .data import CLASSES, RGB
from .work import as_dn

MODELS = os.environ.get("TW_MODELS", "D:/tw_models")
PROMPTS = {"AnnualCrop": "agricultural fields with crops", "Forest": "dense forest", "HerbaceousVegetation": "grassland and shrubs",
           "Highway": "a highway road", "Industrial": "industrial buildings and warehouses", "Pasture": "green pasture",
           "PermanentCrop": "orchards and vineyards", "Residential": "residential houses", "River": "a river",
           "SeaLake": "water of a lake"}


def stretch(bands):
    """bands [k,64,64] DN -> [k,64,64] in 0..1 with per-band 1/99 percentiles; returns the inverse too."""
    lo = np.percentile(bands, 1, axis=(1, 2), keepdims=True)
    hi = np.percentile(bands, 99, axis=(1, 2), keepdims=True) + 1
    return np.clip((bands - lo) / (hi - lo), 0, 1), (lambda u: u * (hi - lo) + lo)


def up(a, size, interp=cv2.INTER_CUBIC):
    return np.stack([cv2.resize(b, (size, size), interpolation=interp) for b in a])


def down(a):
    return np.stack([cv2.resize(b, (64, 64), interpolation=cv2.INTER_AREA) for b in a])


class Lama:
    SIZE = 512

    def __init__(self):
        import torch  # noqa: F401  (puts PyTorch's CUDA 12 libraries on the DLL path for onnxruntime-gpu)
        import onnxruntime as ort
        self.s = ort.InferenceSession(os.path.join(MODELS, "lama", "lama_fp32.onnx"),
                                      providers=["CUDAExecutionProvider", "CPUExecutionProvider"])

    def fill(self, trip, mask):
        """trip [n,3,64,64] in 0..1, mask [64,64] -> [n,3,64,64] in 0..1."""
        img = np.stack([up(t, self.SIZE) for t in trip]).astype(np.float32)
        m = cv2.resize(mask.astype(np.float32), (self.SIZE, self.SIZE), interpolation=cv2.INTER_NEAREST)
        m = cv2.dilate(m, np.ones((9, 9), np.uint8))[None, None].repeat(len(trip), 0)
        out = self.s.run(None, {"image": np.clip(img, 0, 1), "mask": m})[0] / 255.0
        return np.stack([down(o) for o in out]).clip(0, 1)


class SD:
    SIZE = 384

    def __init__(self):
        import torch
        from diffusers import StableDiffusionInpaintPipeline
        self.torch = torch
        self.p = StableDiffusionInpaintPipeline.from_pretrained(
            os.path.join(MODELS, "sd15-inpaint"), variant="fp16", torch_dtype=torch.float16,
            safety_checker=None, requires_safety_checker=False, local_files_only=True).to("cuda")
        self.p.vae.to(torch.float32)            # fp16 VAE decodes to NaN / black on GTX 16xx cards
        self.p.enable_attention_slicing()
        self.p.set_progress_bar_config(disable=True)

    def fill(self, rgb, mask, prompt, seed):
        from PIL import Image
        img = Image.fromarray((up(rgb, self.SIZE).transpose(1, 2, 0) * 255).clip(0, 255).astype(np.uint8))
        m = cv2.dilate(cv2.resize(mask * 255, (self.SIZE, self.SIZE), interpolation=cv2.INTER_NEAREST).astype(np.uint8),
                       np.ones((9, 9), np.uint8))
        g = self.torch.Generator("cuda").manual_seed(int(seed))
        out = self.p(prompt=prompt, negative_prompt="text, watermark, clouds, people, cartoon, blurry",
                     image=img, mask_image=Image.fromarray(m), height=self.SIZE, width=self.SIZE,
                     num_inference_steps=20, guidance_scale=7.5, generator=g).images[0]
        a = np.asarray(out, np.float32) / 255.0
        if not np.isfinite(a).all() or a.max() < 1e-3:
            raise RuntimeError("SD produced an empty image (fp16 overflow)")
        return down(a.transpose(2, 0, 1)).clip(0, 1)


def sd_request(x, rng):
    """What the diffusion step needs for one case; draws from rng in the same order as fill_case."""
    u, _ = stretch(x[RGB])
    target = CLASSES[int(rng.integers(len(CLASSES)))]
    return u, f"satellite image, top-down view, Sentinel-2, {PROMPTS[target]}", int(rng.integers(2**31))


def compose_rgb(x, mask, g, lift):
    """Filled RGB view g (0..1, [3,64,64]) -> 13-band forgery: RGB back to DN, the other 10 bands from the
    attacker's RGB -> 13-band regression (the spectral-lift forger's best tool), composited under the mask."""
    _, inv = stretch(x[RGB])
    rgb_dn = inv(g)
    pred = (lift._feats(rgb_dn.reshape(3, -1).astype(np.float64) / 1e4).T @ lift.W).T.reshape(13, 64, 64) * 1e4
    out = x.copy()
    for b in range(13):
        src = rgb_dn[RGB.index(b)] if b in RGB else pred[b]
        out[b] = np.where(mask > 0, src, x[b])
    return out


def fill_case(fam, model, x, mask, lift, rng, cls):
    """x float32 [13,64,64] DN -> forged float32 [13,64,64] (before as_dn)."""
    out = x.copy()
    if fam == "lama_rgb":
        u, _ = stretch(x[RGB])
        out = compose_rgb(x, mask, model.fill(u[None], mask)[0], lift)
    elif fam == "sd_rgb":
        u, prompt, seed = sd_request(x, rng)
        out = compose_rgb(x, mask, model.fill(u, mask, prompt, seed), lift)
    elif fam == "lama_all":
        order = list(range(13)) + [0, 1]                    # 5 triplets covering all 13 bands
        u, inv = stretch(x)
        trips = np.stack([u[order[k:k + 3]] for k in range(0, 15, 3)])
        g = model.fill(trips, mask).reshape(15, 64, 64)[:13]
        out = np.where(mask[None] > 0, inv(g), x)
    else:
        raise ValueError(fam)
    return out.astype(np.float32)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.genfill")
    ap.add_argument("--split", default="bench", help="bench | final (sealed) | train_gen (defender's training forgeries)")
    ap.add_argument("--family", required=True, choices=["lama_rgb", "lama_all", "sd_rgb"])
    ap.add_argument("--limit", type=int, default=0); ap.add_argument("--seed", type=int, default=23)
    ap.add_argument("--masks", default="blob", choices=["blob", "varied", "small"],
                    help="blob: benchmark masks 12-32 px; varied: training mix (small, medium, several, strokes); small: 4-12 px test")
    ap.add_argument("--name", default="", help="output name (default genfill_<family>[_<masks>])")
    a = ap.parse_args(argv)
    from .splits import all_tiles, splits
    if a.split == "final" and os.environ.get("TW_OPEN_FINAL") != "yes":
        sys.exit("the final split is sealed")
    X, y, _ = all_tiles(); S = splits()
    rng = np.random.default_rng(a.seed)
    if a.split == "train_gen":
        # defender's own training forgeries: 2,000 train-split tiles, defender-fitted ranges and regression
        src = np.random.default_rng(99).choice(S["train"], a.limit or 2000, replace=False)
        atk = np.random.default_rng(a.seed + 1).choice(S["train"], 800, replace=False)
        a.seed += 1
    else:
        src = S[a.split][:a.limit] if a.limit else S[a.split]
        atk = S["attacker"]
    LO, HI = value_range(atk, X, rng)
    lift = A.SpectralLift(np.stack([np.asarray(X[i], np.float32) for i in rng.choice(atk, 600, replace=False)]), rng)
    model = Lama() if a.family.startswith("lama") else SD()
    name = a.name or (f"genfill_{a.family}" + ("" if a.masks == "blob" else f"_{a.masks}")
                      + (f"_n{a.limit}" if a.limit and a.split != "train_gen" else ""))
    if a.split == "train_gen" and a.masks != "blob":
        src = np.random.default_rng(199).choice(np.setdiff1d(S["train"], src), len(src), replace=False)  # new sources
    mask_fn = {"blob": A._blob_mask, "varied": A.varied_mask, "small": A.small_mask}[a.masks]
    d = bench_dir(a.split); os.makedirs(d, exist_ok=True)
    BX = np.lib.format.open_memmap(os.path.join(d, f"{name}_X.part.npy"), "w+", np.uint16, (len(src), 13, 64, 64))
    masks = np.zeros((len(src), 512), np.uint8)
    t0, fails, kind = time.time(), 0, np.array(["main"] * len(src), dtype=object)
    for k, gi in enumerate(src):
        r = np.random.default_rng([a.seed, int(gi)])
        x = np.asarray(X[gi], np.float32)
        m = mask_fn(r)
        try:
            xf = fill_case(a.family, model, x, m, lift, r, int(y[gi]))
        except RuntimeError:
            fails += 1; xf = x.copy(); m[:] = 0; kind[k] = "failed"   # excluded from scoring, counted in the log
        BX[k] = as_dn(xf, x, LO, HI).astype(np.uint16); masks[k] = np.packbits(m)
        if k % 200 == 0:
            print(f"[{time.time() - t0:5.0f}s] {a.family} {k}/{len(src)}", flush=True)
    BX.flush(); del BX
    os.replace(os.path.join(d, f"{name}_X.part.npy"), os.path.join(d, f"{name}_X.npy"))
    n = len(src)
    np.savez(os.path.join(d, f"{name}_meta.npz"), kind=kind.astype(str), attack=np.array([a.family + ("" if a.masks == "blob" else f"_{a.masks}")] * n),
             label=np.ones(n, int), src=np.asarray(src, int), cls=y[src], op=np.array([""] * n), level=np.zeros(n), mask=masks)
    print(json.dumps({"family": a.family, "cases": n, "failed": fails, "seconds": round(time.time() - t0)}))


if __name__ == "__main__":
    main()
