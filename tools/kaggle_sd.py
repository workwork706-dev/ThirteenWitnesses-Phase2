"""Stable Diffusion fills on Kaggle (2x T4), because the local GTX 1650 returns empty images in fp16.

    python tools/kaggle_sd.py export             # -> D:/tw_kaggle/tw-sd-bundle/{cases.npz, dataset-metadata.json}
                                                 #    + D:/tw_kaggle/tw_sd_fill.ipynb
    (upload the bundle folder as a PRIVATE Kaggle dataset, attach it to the notebook, run all, download sd_out.npz)
    python tools/kaggle_sd.py import <sd_out.npz>   # -> bench case file genfill_sd_rgb + training cases sd_train

Only the stretched RGB view (0..1), the mask, the prompt and the seed leave this computer: no 13-band data,
no keys, no model. Everything forensic (inverse stretch, the other 10 bands, compositing, integer DN) is done here
with the same code as the other attacks (tw.genfill.compose_rgb).
Bench cases use the ATTACKER split's regression; training cases use the DEFENDER's own (train split).
"""
import json, os, sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tw import attacks as A                      # noqa: E402
from tw.bench import bench_dir, value_range       # noqa: E402
from tw.genfill import compose_rgb, sd_request    # noqa: E402
from tw.splits import all_tiles, splits           # noqa: E402
from tw.work import as_dn                         # noqa: E402

OUT = "D:/tw_kaggle"
SEED = 23            # same as tw.genfill, so bench SD cases share masks with the LaMa cases
N_TRAIN = 2000


def plan():
    """Deterministic list of (split, global index, mask, u, prompt, seed) for bench + training cases."""
    X, y, _ = all_tiles(); S = splits()
    rows = []
    for gi in S["bench"]:
        r = np.random.default_rng([SEED, int(gi)])
        m = A._blob_mask(r)
        u, p, s = sd_request(np.asarray(X[gi], np.float32), r)
        rows.append(("bench", int(gi), m, u, p, s))
    tr = np.random.default_rng(99).choice(S["train"], N_TRAIN, replace=False)
    for gi in tr:
        r = np.random.default_rng([SEED + 1, int(gi)])
        m = A._blob_mask(r)
        u, p, s = sd_request(np.asarray(X[gi], np.float32), r)
        rows.append(("train", int(gi), m, u, p, s))
    return rows


def export():
    rows = plan()
    d = os.path.join(OUT, "tw-sd-bundle"); os.makedirs(d, exist_ok=True)
    prompts = sorted({r[4] for r in rows})
    np.savez_compressed(os.path.join(d, "cases.npz"),
                        split=np.array([r[0] for r in rows]), gi=np.array([r[1] for r in rows]),
                        mask=np.stack([r[2] for r in rows]).astype(np.uint8),
                        rgb=np.stack([r[3] for r in rows]).astype(np.float16),
                        prompt_id=np.array([prompts.index(r[4]) for r in rows]), prompts=np.array(prompts),
                        seed=np.array([r[5] for r in rows], np.int64))
    json.dump({"title": "tw-sd-bundle", "id": "YOUR_KAGGLE_USERNAME/tw-sd-bundle", "licenses": [{"name": "other"}]},
              open(os.path.join(d, "dataset-metadata.json"), "w"), indent=1)
    write_notebook(os.path.join(OUT, "tw_sd_fill.ipynb"))
    mb = os.path.getsize(os.path.join(d, "cases.npz")) / 2**20
    print(json.dumps({"cases": len(rows), "bench": sum(r[0] == "bench" for r in rows),
                      "train": sum(r[0] == "train" for r in rows), "bundle_mb": round(mb, 1), "folder": d}))


def import_(path):
    o = np.load(path)
    X, y, _ = all_tiles(); S = splits()
    rows = plan()
    assert len(o["out"]) == len(rows) and np.array_equal(o["gi"], [r[1] for r in rows]), "output does not match this plan"
    rng = np.random.default_rng(SEED)
    LO_a, HI_a = value_range(S["attacker"], X, rng)
    lift_a = A.SpectralLift(np.stack([np.asarray(X[i], np.float32) for i in rng.choice(S["attacker"], 600, replace=False)]), rng)
    r2 = np.random.default_rng(SEED + 1)
    fit = r2.choice(S["train"], 800, replace=False)
    LO_d, HI_d = value_range(fit, X, r2)
    lift_d = A.SpectralLift(np.stack([np.asarray(X[i], np.float32) for i in fit[:600]]), r2)
    for split in ("bench", "train"):
        idx = [k for k, r in enumerate(rows) if r[0] == split]
        lift, LO, HI = (lift_a, LO_a, HI_a) if split == "bench" else (lift_d, LO_d, HI_d)
        Xo, masks, kind = [], [], []
        for k in idx:
            gi, m = rows[k][1], rows[k][2]
            x = np.asarray(X[gi], np.float32)
            g = o["out"][k].astype(np.float32)
            ok = bool(o["ok"][k]) if "ok" in o.files else bool(np.isfinite(g).all() and g.max() > 1e-3)
            xf = as_dn(compose_rgb(x, m, g, lift), x, LO, HI) if ok else x
            Xo.append(xf.astype(np.uint16)); masks.append(np.packbits(m if ok else np.zeros_like(m)))
            kind.append("main" if ok else "failed")
        src = np.array([rows[k][1] for k in idx])
        d = bench_dir("bench" if split == "bench" else "train_gen")
        os.makedirs(d, exist_ok=True)
        name = "genfill_sd_rgb" if split == "bench" else "sd_train"
        np.save(os.path.join(d, f"{name}_X.npy"), np.stack(Xo))
        np.savez(os.path.join(d, f"{name}_meta.npz"), kind=np.array(kind), attack=np.array(["sd_rgb"] * len(idx)),
                 label=np.ones(len(idx), int), src=src, cls=y[src], op=np.array([""] * len(idx)),
                 level=np.zeros(len(idx)), mask=np.stack(masks))
        print(json.dumps({"split": split, "cases": len(idx), "failed": kind.count("failed"), "file": os.path.join(d, name)}))


ORDER13 = list(range(13)) + [0, 1]          # 5 band triplets covering all 13 bands (same as tw.genfill lama_all)


def plan_all(small=False):
    """Unseen-generator test: Stable Diffusion fills ALL 13 bands, as 5 three-band images per benchmark tile.
    small=True: same tiles, small masks (tw.attacks.small_mask, 4-12 px), new seeds -> genfill_sd_all_small."""
    from tw.genfill import stretch
    X, y, _ = all_tiles(); S = splits()
    rows = []
    for gi in S["bench"]:
        r = np.random.default_rng([SEED + (8 if small else 7), int(gi)])
        m = A.small_mask(r) if small else A._blob_mask(r)
        x = np.asarray(X[gi], np.float32)
        _, prompt, seed = sd_request(x, r)
        u, _ = stretch(x)
        for k in range(5):
            rows.append(("bench", int(gi), m, u[ORDER13[3 * k:3 * k + 3]], prompt, seed + k))
    return rows


def export_all(small=False):
    rows = plan_all(small)
    name = "tw-sd-small-bundle" if small else "tw-sd-all-bundle"
    d = os.path.join(OUT, name); os.makedirs(d, exist_ok=True)
    prompts = sorted({r[4] for r in rows})
    np.savez_compressed(os.path.join(d, "cases.npz"),
                        split=np.array([r[0] for r in rows]), gi=np.array([r[1] for r in rows]),
                        mask=np.stack([r[2] for r in rows]).astype(np.uint8),
                        rgb=np.stack([r[3] for r in rows]).astype(np.float16),
                        prompt_id=np.array([prompts.index(r[4]) for r in rows]), prompts=np.array(prompts),
                        seed=np.array([r[5] for r in rows], np.int64))
    json.dump({"title": name, "id": f"YOUR_KAGGLE_USERNAME/{name}", "licenses": [{"name": "other"}]},
              open(os.path.join(d, "dataset-metadata.json"), "w"), indent=1)
    print(json.dumps({"images": len(rows), "tiles": len(rows) // 5, "bundle_mb": round(os.path.getsize(os.path.join(d, "cases.npz")) / 2**20, 1),
                      "folder": d, "notebook": "same tw_sd_fill.ipynb; attach ONLY this dataset"}))


def import_all(path, small=False):
    from tw.genfill import stretch
    z = np.load(path)
    o = {k: z[k] for k in z.files}                  # decompress once, not once per tile
    X, y, _ = all_tiles(); S = splits()
    rows = plan_all(small)
    fam = "genfill_sd_all_small" if small else "genfill_sd_all"
    assert len(o["out"]) == len(rows) and np.array_equal(o["gi"], [r[1] for r in rows]), "output does not match this plan"
    rng = np.random.default_rng(SEED)
    LO, HI = value_range(S["attacker"], X, rng)
    Xo, masks, kind, src = [], [], [], []
    for t in range(0, len(rows), 5):
        gi, m = rows[t][1], rows[t][2]
        x = np.asarray(X[gi], np.float32)
        ok = bool(o["ok"][t:t + 5].all()) if "ok" in o else True
        if ok:
            g = o["out"][t:t + 5].astype(np.float32).reshape(15, 64, 64)[:13]
            _, inv = stretch(x)
            xf = as_dn(np.where(m[None] > 0, inv(g), x), x, LO, HI)
        else:
            xf = x
        Xo.append(xf.astype(np.uint16)); masks.append(np.packbits(m if ok else np.zeros_like(m)))
        kind.append("main" if ok else "failed"); src.append(gi)
    d = bench_dir("bench")
    src = np.array(src)
    np.save(os.path.join(d, f"{fam}_X.npy"), np.stack(Xo))
    np.savez(os.path.join(d, f"{fam}_meta.npz"), kind=np.array(kind), attack=np.array(["sd_all_small" if small else "sd_all"] * len(src)),
             label=np.ones(len(src), int), src=src, cls=y[src], op=np.array([""] * len(src)), level=np.zeros(len(src)),
             mask=np.stack(masks))
    print(json.dumps({"cases": len(src), "failed": kind.count("failed"), "file": os.path.join(d, fam)}))


NOTEBOOK_SCRIPT = r'''
import argparse, glob, os, time
import numpy as np, torch, cv2
from PIL import Image
from diffusers import StableDiffusionInpaintPipeline

ap = argparse.ArgumentParser(); ap.add_argument("--gpu", type=int); ap.add_argument("--parts", type=int, default=2)
a = ap.parse_args()
src = glob.glob("/kaggle/input/**/cases.npz", recursive=True)[0]
C = np.load(src)
n = len(C["gi"]); mine = np.arange(n)[a.gpu::a.parts]
SIZE, BATCH = 384, 8
pipe = StableDiffusionInpaintPipeline.from_pretrained("stable-diffusion-v1-5/stable-diffusion-inpainting",
        variant="fp16", torch_dtype=torch.float16, safety_checker=None, requires_safety_checker=False).to(f"cuda:{a.gpu}")
pipe.set_progress_bar_config(disable=True)
up = lambda b: cv2.resize(b, (SIZE, SIZE), interpolation=cv2.INTER_CUBIC)
out, ok = np.zeros((len(mine), 3, 64, 64), np.float16), np.zeros(len(mine), bool)
t0 = time.time()
for s in range(0, len(mine), BATCH):
    ks = mine[s:s + BATCH]
    imgs, msks = [], []
    for k in ks:
        rgb = np.stack([up(b) for b in C["rgb"][k].astype(np.float32)]).transpose(1, 2, 0)
        imgs.append(Image.fromarray((rgb * 255).clip(0, 255).astype(np.uint8)))
        m = cv2.resize(C["mask"][k] * 255, (SIZE, SIZE), interpolation=cv2.INTER_NEAREST).astype(np.uint8)
        msks.append(Image.fromarray(cv2.dilate(m, np.ones((9, 9), np.uint8))))
    res = pipe(prompt=[str(C["prompts"][C["prompt_id"][k]]) for k in ks],
               negative_prompt=["text, watermark, clouds, people, cartoon, blurry"] * len(ks),
               image=imgs, mask_image=msks, height=SIZE, width=SIZE, num_inference_steps=20, guidance_scale=7.5,
               generator=[torch.Generator(f"cuda:{a.gpu}").manual_seed(int(C["seed"][k])) for k in ks]).images
    for j, im in enumerate(res):
        arr = np.asarray(im, np.float32) / 255.0
        good = np.isfinite(arr).all() and arr.max() > 1e-3
        small = np.stack([cv2.resize(arr[..., c], (64, 64), interpolation=cv2.INTER_AREA) for c in range(3)])
        out[s + j], ok[s + j] = small.clip(0, 1), good
    if s % (BATCH * 10) == 0:
        print(f"gpu{a.gpu} {s + len(ks)}/{len(mine)}  {time.time() - t0:.0f}s  empty so far {int((~ok[:s + len(ks)]).sum())}", flush=True)
np.savez(f"/kaggle/working/part{a.gpu}.npz", idx=mine, out=out, ok=ok)
print(f"gpu{a.gpu} done in {time.time() - t0:.0f}s", flush=True)
'''


def write_notebook(path):
    cells = [
        ("markdown", "# Thirteen Witnesses: Stable Diffusion fills (2x T4)\n\nAttach the private dataset **tw-sd-bundle** "
                     "(Add data), set **Accelerator = GPU T4 x2** and **Internet = On**, then Run All. "
                     "Download `/kaggle/working/sd_out.npz` at the end."),
        ("code", "!pip install -q diffusers accelerate\nimport torch; print(torch.__version__, torch.cuda.device_count(), "
                 "[torch.cuda.get_device_name(i) for i in range(torch.cuda.device_count())])"),
        ("code", "%%writefile /kaggle/working/sd_fill.py" + NOTEBOOK_SCRIPT),
        ("code", "# warm the model cache once, so the two GPU workers do not download it at the same time\n"
                 "from huggingface_hub import snapshot_download\n"
                 "snapshot_download('stable-diffusion-v1-5/stable-diffusion-inpainting', allow_patterns=['*.json','*.txt','*fp16.safetensors'],"
                 " ignore_patterns=['safety_checker/*'])"),
        ("code", "import subprocess, sys\nngpu = torch.cuda.device_count()\n"
                 "procs = [subprocess.Popen([sys.executable, '/kaggle/working/sd_fill.py', '--gpu', str(g), '--parts', str(ngpu)]) for g in range(ngpu)]\n"
                 "print([p.wait() for p in procs])"),
        ("code", "import numpy as np, glob\nC = np.load(glob.glob('/kaggle/input/**/cases.npz', recursive=True)[0])\n"
                 "n = len(C['gi']); out = np.zeros((n, 3, 64, 64), np.float16); ok = np.zeros(n, bool)\n"
                 "for f in sorted(glob.glob('/kaggle/working/part*.npz')):\n    p = np.load(f); out[p['idx']] = p['out']; ok[p['idx']] = p['ok']\n"
                 "np.savez_compressed('/kaggle/working/sd_out.npz', gi=C['gi'], split=C['split'], out=out, ok=ok)\n"
                 "print('cases', n, 'filled', int(ok.sum()), 'empty', int((~ok).sum()))"),
        ("code", "import matplotlib.pyplot as plt\nfig, ax = plt.subplots(2, 6, figsize=(14, 5))\n"
                 "for j in range(6):\n    ax[0, j].imshow(C['rgb'][j].astype(np.float32).transpose(1, 2, 0)); ax[0, j].set_title('before')\n"
                 "    ax[1, j].imshow(out[j].astype(np.float32).transpose(1, 2, 0)); ax[1, j].set_title('after')\n"
                 "for a_ in ax.ravel(): a_.axis('off')\nplt.show()"),
    ]
    nb = {"cells": [{"cell_type": t, "metadata": {}, "source": s.splitlines(True),
                     **({"outputs": [], "execution_count": None} if t == "code" else {})} for t, s in cells],
          "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
                       "kaggle": {"accelerator": "nvidiaTeslaT4", "isInternetEnabled": True}},
          "nbformat": 4, "nbformat_minor": 5}
    json.dump(nb, open(path, "w"), indent=1)


if __name__ == "__main__":
    if sys.argv[1:2] == ["export"]:
        export()
    elif sys.argv[1:2] == ["import"] and len(sys.argv) == 3:
        import_(sys.argv[2])
    elif sys.argv[1:2] == ["export-all"]:
        export_all()
    elif sys.argv[1:2] == ["import-all"] and len(sys.argv) == 3:
        import_all(sys.argv[2])
    elif sys.argv[1:2] == ["export-small"]:
        export_all(small=True)
    elif sys.argv[1:2] == ["import-small"] and len(sys.argv) == 3:
        import_all(sys.argv[2], small=True)
    else:
        sys.exit(__doc__)
