"""Kaggle run p2e: retrain with small + evasive forgeries, score everything, run the evasion attack (all CPU work).

    python tools/kaggle_p2e.py export-bench  -> D:/tw_kaggle/tw-p2e-bundle/  benchmark cases + p2c model (upload now)
    python tools/kaggle_p2e.py export-gen    -> D:/tw_kaggle/tw-p2e-gen/     varied LaMa fills + code (upload last)
                                                D:/tw_kaggle/tw_p2e.ipynb     (import as a notebook)
    On Kaggle: attach THREE datasets (tw-train-bundle, already uploaded, tw-p2e-bundle, tw-p2e-gen), Accelerator = TPU
    (for its large host CPU), Internet = On, Run All, download /kaggle/working/p2e_results.zip.
    python tools/kaggle_p2e.py check D:/tw_kaggle/p2e_results.zip   -> unpacks outputs_p2e/ and outputs_bench/*

The bundle adds what tw-train-bundle lacks: the frozen benchmark cases (+ all extra families), the new varied-mask
LaMa training fills, the p2c model (to score and attack it on identical cases) and the code. No keys, no sealed split.
"""
import json, os, shutil, sys, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("TW_DATA", "D:/tw_data")
OUT = "D:/tw_kaggle"
PINS = ["numpy==2.4.6", "scipy==1.17.1", "scikit-learn==1.9.1", "threadpoolctl==3.8.0", "opencv-python-headless==5.0.0.93"]
EXTRAS = ["genfill_lama_rgb", "genfill_lama_all", "genfill_sd_rgb", "genfill_sd_all", "small_classical", "genfill_lama_all_small"]
NEW_GEN = ["genfill_lama_all_varied"]
TRAIN = ["--n-pix", "3000", "--n-tile", "8000", "--small-share", "0.3", "--evade-share", "0.3", "--gen-weight", "2",
         "--gen", "genfill_lama_all", "genfill_lama_all_varied"]
RESULTS = ["outputs_p2e", "outputs_bench/p2e_full", "outputs_bench/p2c_full", "outputs_bench/p2e_evasion",
           "outputs_bench/p2c_evasion"]


def _copy(b, files):
    for f in files:
        src, dst = os.path.join(DATA, f), os.path.join(b, "data", f)
        if not os.path.exists(src):
            sys.exit(f"missing {src}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if not os.path.exists(dst) or os.path.getsize(dst) != os.path.getsize(src):
            shutil.copyfile(src, dst)


def _meta(b, name):
    json.dump({"title": name, "id": f"YOUR_KAGGLE_USERNAME/{name}", "licenses": [{"name": "other"}]},
              open(os.path.join(b, "dataset-metadata.json"), "w"), indent=1)
    size = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(b) for f in fs)
    print(json.dumps({"bundle": b, "gb": round(size / 2**30, 2), "notebook": os.path.join(OUT, "tw_p2e.ipynb")}))


def export_bench():
    b = os.path.join(OUT, "tw-p2e-bundle")
    _copy(b, ["bench/bench/X.npy", "bench/bench/meta.npz"] + [f"bench/bench/{e}_{s}" for e in EXTRAS for s in ("X.npy", "meta.npz")])
    os.makedirs(os.path.join(b, "models", "outputs_p2c"), exist_ok=True)
    for f in ("detector.pkl", "train.json"):
        shutil.copyfile(os.path.join(ROOT, "outputs_p2c", f), os.path.join(b, "models", "outputs_p2c", f))
    _meta(b, "tw-p2e-bundle")


def export_gen():
    b = os.path.join(OUT, "tw-p2e-gen")
    _copy(b, [f"bench/train_gen/{g}_{s}" for g in NEW_GEN for s in ("X.npy", "meta.npz")])
    with zipfile.ZipFile(os.path.join(b, "code.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        for d in ("tw", "tools"):
            for f in sorted(os.listdir(os.path.join(ROOT, d))):
                if f.endswith(".py"):
                    z.write(os.path.join(ROOT, d, f), f"{d}/{f}")
    write_notebook(os.path.join(OUT, "tw_p2e.ipynb"))
    _meta(b, "tw-p2e-gen")


def check(zpath):
    want = ("detector.pkl", "train.json", "train.log", "bench.json", "scores.npz", "evasion.json", "evasion_cases.json", "run.log")
    with zipfile.ZipFile(zpath) as z:
        for n in z.namelist():
            parts = n.replace("\\", "/").split("/")
            if n.endswith("/") or ".." in parts or parts[-1] not in want:
                continue
            if "outputs_p2e" in parts:
                rel = "/".join(parts[parts.index("outputs_p2e"):])
            elif "outputs_bench" in parts:
                rel = "/".join(parts[parts.index("outputs_bench"):])
            elif parts[-1] == "run.log":
                rel = "outputs_p2e/run.log"
            else:                                   # e.g. the bundled outputs_p2c copy: never write into the root
                continue
            dst = os.path.join(ROOT, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with z.open(n) as s, open(dst, "wb") as o:
                shutil.copyfileobj(s, o)
            print("->", rel)
    sys.path.insert(0, ROOT)
    from tw.cli import load_detector
    det = load_detector(os.path.join(ROOT, "outputs_p2e", "detector.pkl"))
    print("loaded:", type(det).__name__, det.threshold)


def write_notebook(path):
    run = ("import subprocess, os, sys, glob\n"
           "W = '/kaggle/working'; N = os.cpu_count()\n"
           "env = dict(os.environ, TW_DATA=W + '/data', TW_WORKERS=str(max(2, N - 2)), PYTHONUNBUFFERED='1')\n"
           "LOG = open(W + '/run.log', 'a')\n"
           "def run(*cmd):\n"
           "    print('$', ' '.join(cmd)); LOG.write('$ ' + ' '.join(cmd) + '\\n')\n"
           "    p = subprocess.Popen([sys.executable, *cmd], cwd=W, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)\n"
           "    for line in p.stdout:\n"
           "        print(line, end=''); LOG.write(line)\n"
           "    rc = p.wait(); LOG.flush(); print('exit', rc); assert rc == 0, cmd\n")
    cells = [
        ("markdown", "# Thirteen Witnesses p2e: retrain + score + evasion attack\n\nAttach **tw-train-bundle** and "
                     "**tw-p2e-bundle**, Accelerator = **TPU** (many host CPU cores; no accelerator code), Internet = On, "
                     "Run All (about 30-60 min). Download `/kaggle/working/p2e_results.zip`."),
        ("code", "import os, glob, shutil\nprint('CPU cores:', os.cpu_count())\n"
                 "base = os.path.dirname(glob.glob('/kaggle/input/**/data/all_X.npy', recursive=True)[0])\n"
                 "p2c = os.path.dirname(glob.glob('/kaggle/input/**/models/outputs_p2c/detector.pkl', recursive=True)[0])\n"
                 "print('base data:', base, '\\np2c model:', p2c)\n"
                 "W = '/kaggle/working'; D = W + '/data'\n"
                 "for sub in ('', '/bench/bench', '/bench/train_gen'):\n    os.makedirs(D + sub, exist_ok=True)\n"
                 "def link(src, dst):\n    if not os.path.exists(dst): os.symlink(src, dst)\n"
                 "for f in ('all_X.npy', 'all_meta.npz', 'splits_p2.npz'):\n    link(f'{base}/{f}', f'{D}/{f}')\n"
                 "for sub in ('bench/bench', 'bench/train_gen'):          # every attached dataset\n"
                 "    for f in glob.glob(f'/kaggle/input/**/data/{sub}/*', recursive=True):\n"
                 "        link(f, f'{D}/{sub}/' + os.path.basename(f))\n"
                 "shutil.copytree(p2c, W + '/outputs_p2c', dirs_exist_ok=True)\n"
                 "need = ['bench/bench/X.npy', 'bench/bench/meta.npz', 'bench/train_gen/genfill_lama_all_X.npy',\n"
                 "        'bench/train_gen/genfill_lama_all_varied_X.npy'] + [f'bench/bench/{e}_X.npy' for e in " + repr(EXTRAS) + "]\n"
                 "miss = [n for n in need if not os.path.exists(f'{D}/{n}')]\n"
                 "assert not miss, f'missing: {miss}'\n"
                 "import zipfile                                          # the NEW code (tw-train-bundle has an old code.zip)\n"
                 "z = [p for p in glob.glob('/kaggle/input/**/code.zip', recursive=True) if 'tools/evasion.py' in zipfile.ZipFile(p).namelist()]\n"
                 "print('code:', z)\n"
                 "if z:\n    shutil.unpack_archive(z[0], W)\n"
                 "else:\n    for d in ('tw', 'tools'):\n"
                 "        shutil.copytree(os.path.dirname(glob.glob(f'/kaggle/input/**/{d}/*.py', recursive=True)[0]), f'{W}/{d}', dirs_exist_ok=True)\n"
                 "!ls -la {D} {D}/bench/bench {D}/bench/train_gen {W}/tw | head -60"),
        ("code", "!pip install -q " + " ".join(PINS)),
        ("code", run + "run('-m', 'tw.train2', '--out', 'outputs_p2e', " + ", ".join(f"'{t}'" for t in TRAIN) + ")"),
        ("code", run + "for m in ('p2e', 'p2c'):\n"
                 "    run('-m', 'tw.bench', 'score', '--split', 'bench', '--detector', f'outputs_{m}/detector.pkl',\n"
                 "        '--out', f'outputs_bench/{m}_full', '--extra', " + ", ".join(f"'{e}'" for e in EXTRAS) + ")"),
        ("code", run + "for m in ('p2c', 'p2e'):\n"
                 "    run('tools/evasion.py', '--model', m, '--per-family', '40', '--budget', '200')\n"
                 "!cat {W}/outputs_bench/p2c_evasion/evasion.json {W}/outputs_bench/p2e_evasion/evasion.json"),
        ("code", "import zipfile\nW = '/kaggle/working'\n"
                 "with zipfile.ZipFile(W + '/p2e_results.zip', 'w', zipfile.ZIP_DEFLATED) as z:\n"
                 "    z.write(W + '/run.log', 'run.log')\n"
                 "    for d in " + repr(RESULTS) + ":\n"
                 "        for f in glob.glob(f'{W}/{d}/*'):\n"
                 "            z.write(f, os.path.relpath(f, W))\n"
                 "!ls -la {W}/p2e_results.zip"),
    ]
    nb = {"cells": [{"cell_type": t, "metadata": {}, "source": s.splitlines(True),
                     **({"outputs": [], "execution_count": None} if t == "code" else {})} for t, s in cells],
          "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
                       "kaggle": {"isInternetEnabled": True}}, "nbformat": 4, "nbformat_minor": 5}
    json.dump(nb, open(path, "w"), indent=1)
    if "kaggle" in os.path.basename(path) or path.endswith("tw_p2e.ipynb"):
        write_colab(os.path.join(os.path.dirname(path), "tw_p2e_colab.ipynb"), nb)


def write_colab(path, kaggle_nb):
    """Same run for Google Colab: inputs are the three bundle zips in Drive/tw_colab, results are copied back to
    Drive/tw_colab/results after every stage, and a stage whose results are already in Drive is skipped (resume)."""
    src = lambda c: "".join(c["source"])
    k = [src(c) for c in kaggle_nb["cells"]]
    fix = lambda s: s.replace("/kaggle/input", "/content/in").replace("/kaggle/working", "/content/work")
    save = ("\nimport shutil, os\n"
            "for d in " + repr(RESULTS) + ":\n"
            "    if os.path.isdir(f'{W}/{d}'):\n"
            "        shutil.copytree(f'{W}/{d}', f'{OUT}/{d}', dirs_exist_ok=True)\n"
            "shutil.copy(W + '/run.log', OUT + '/run.log')\nprint('saved to', OUT)\n")
    done = lambda f: f"os.path.exists(OUT + '/{f}')"
    cells = [
        ("markdown", "# Thirteen Witnesses p2e on Colab: retrain + score + evasion attack\n\n"
                     "1. Put `tw-train-bundle.zip`, `tw-p2e-bundle.zip`, `tw-p2e-gen.zip` in **My Drive/tw_colab/**.\n"
                     "2. Runtime > Change runtime type > **TPU** (v2-8 or v5e: large host CPU; no accelerator code) "
                     "or a CPU runtime with as many cores as you can get. Free 2-core CPU runtimes are far too slow.\n"
                     "3. Run all. Results land in **My Drive/tw_colab/results/** after each stage; if the runtime "
                     "disconnects, just Run all again: finished stages are skipped.\n"
                     "4. Download `My Drive/tw_colab/results/p2e_results.zip`."),
        ("code", "from google.colab import drive\ndrive.mount('/content/drive')\n"
                 "import os, glob, zipfile, shutil\n"
                 "SRC = '/content/drive/MyDrive/tw_colab'; OUT = SRC + '/results'; IN = '/content/in'; W = '/content/work'\n"
                 "os.makedirs(OUT, exist_ok=True); os.makedirs(W, exist_ok=True)\n"
                 "zips = sorted(glob.glob(SRC + '/*.zip'))\nprint(zips)\n"
                 "assert len(zips) >= 3, 'need tw-train-bundle.zip, tw-p2e-bundle.zip, tw-p2e-gen.zip in My Drive/tw_colab'\n"
                 "for z in zips:\n"
                 "    d = IN + '/' + os.path.basename(z)[:-4]\n"
                 "    if not os.path.exists(d + '/.done'):\n"
                 "        print('unzipping', z); zipfile.ZipFile(z).extractall(d); open(d + '/.done', 'w').close()\n"
                 "print('CPU cores:', os.cpu_count())\n!free -g\n!df -h /content | tail -1"),
        ("code", fix(k[1])),
        ("code", k[2]),
        ("code", fix(k[3]).replace("run('-m', 'tw.train2'", "OUT = '/content/drive/MyDrive/tw_colab/results'\n"
                 f"if {done('outputs_p2e/detector.pkl')}:\n"
                 "    shutil.copytree(OUT + '/outputs_p2e', W + '/outputs_p2e', dirs_exist_ok=True); print('p2e already trained: skipped')\n"
                 "else:\n    run('-m', 'tw.train2'") + save),
        ("code", fix(k[4]).replace("for m in ('p2e', 'p2c'):\n    run(",
                 "for m in ('p2e', 'p2c'):\n"
                 f"    if os.path.exists(f'{{OUT}}/outputs_bench/{{m}}_full/bench.json'):\n"
                 "        print(m, 'already scored: skipped'); continue\n    run(") + save),
        ("code", fix(k[5]).replace("for m in ('p2c', 'p2e'):\n    run(",
                 "for m in ('p2c', 'p2e'):\n"
                 f"    if os.path.exists(f'{{OUT}}/outputs_bench/{{m}}_evasion/evasion.json'):\n"
                 "        print(m, 'evasion done: skipped'); continue\n    run(") + save),
        ("code", "import glob, os, zipfile\nOUT = '/content/drive/MyDrive/tw_colab/results'\n"
                 "with zipfile.ZipFile(OUT + '/p2e_results.zip', 'w', zipfile.ZIP_DEFLATED) as z:\n"
                 "    z.write(OUT + '/run.log', 'run.log')\n"
                 "    for d in " + repr(RESULTS) + ":\n"
                 "        for f in glob.glob(f'{OUT}/{d}/*'):\n"
                 "            z.write(f, os.path.relpath(f, OUT))\n"
                 "!ls -la {OUT}"),
    ]
    nb = {"cells": [{"cell_type": t, "metadata": {}, "source": s.splitlines(True),
                     **({"outputs": [], "execution_count": None} if t == "code" else {})} for t, s in cells],
          "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
                       "accelerator": "TPU", "colab": {"provenance": []}}, "nbformat": 4, "nbformat_minor": 5}
    json.dump(nb, open(path, "w"), indent=1)


def zip_bundles():
    """tw-p2e-bundle.zip + tw-p2e-gen.zip next to the folders (stored, not compressed: npy barely compresses)."""
    for name in ("tw-p2e-bundle", "tw-p2e-gen"):
        b, z = os.path.join(OUT, name), os.path.join(OUT, name + ".zip")
        with zipfile.ZipFile(z, "w", zipfile.ZIP_STORED, allowZip64=True) as zf:
            for dp, _, fs in os.walk(b):
                for f in fs:
                    zf.write(os.path.join(dp, f), os.path.relpath(os.path.join(dp, f), b))
        print(z, round(os.path.getsize(z) / 2**30, 2), "GB")


if __name__ == "__main__":
    if sys.argv[1:2] == ["colab"]:
        write_notebook(os.path.join(OUT, "tw_p2e.ipynb")); zip_bundles()
        sys.exit()
    if sys.argv[1:2] == ["export-bench"]:
        export_bench()
    elif sys.argv[1:2] == ["export-gen"]:
        export_gen()
    elif sys.argv[1:2] == ["check"] and len(sys.argv) == 3:
        check(sys.argv[2])
    else:
        sys.exit(__doc__)
