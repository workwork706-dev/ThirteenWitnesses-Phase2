"""Train the final detector on a Kaggle machine with many CPU cores (TPU sessions have a large host CPU).

    python tools/kaggle_train.py export      -> D:/tw_kaggle/tw-train-bundle/  (upload as ONE private dataset)
                                                D:/tw_kaggle/tw_train.ipynb    (import as a notebook)
    (on Kaggle: attach the dataset, Accelerator = TPU, Internet = On, Run All, download outputs_p2d.zip)
    python tools/kaggle_train.py check D:/tw_kaggle/outputs_p2d.zip   -> unpacks to outputs_p2d/ and verifies it loads

The training itself is the same command as locally (python -m tw.train2), with the same pinned library versions,
so the pickled detector loads here unchanged. Bundle: the 21,600 tiles, the splits, the 2,000 LaMa and 2,000
Stable Diffusion training forgeries, and the tw package. No keys, no benchmark cases, no sealed final split labels
beyond what the training code itself reads.
"""
import json, os, shutil, sys, zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("TW_DATA", "D:/tw_data")
OUT = "D:/tw_kaggle"
PINS = ["numpy==2.4.6", "scipy==1.17.1", "scikit-learn==1.9.1", "threadpoolctl==3.8.0", "opencv-python-headless==5.0.0.93"]
GEN = ["genfill_lama_all", "sd_train"]


def export():
    b = os.path.join(OUT, "tw-train-bundle")
    os.makedirs(os.path.join(b, "data", "bench", "train_gen"), exist_ok=True)
    files = ["all_X.npy", "all_meta.npz", "splits_p2.npz"] + [f"bench/train_gen/{g}_{s}" for g in GEN for s in ("X.npy", "meta.npz")]
    for f in files:
        src, dst = os.path.join(DATA, f), os.path.join(b, "data", f)
        if not os.path.exists(src):
            sys.exit(f"missing {src}")
        if not os.path.exists(dst) or os.path.getsize(dst) != os.path.getsize(src):
            shutil.copyfile(src, dst)
    with zipfile.ZipFile(os.path.join(b, "code.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(os.listdir(os.path.join(ROOT, "tw"))):
            if f.endswith(".py"):
                z.write(os.path.join(ROOT, "tw", f), f"tw/{f}")
    json.dump({"title": "tw-train-bundle", "id": "YOUR_KAGGLE_USERNAME/tw-train-bundle", "licenses": [{"name": "other"}]},
              open(os.path.join(b, "dataset-metadata.json"), "w"), indent=1)
    write_notebook(os.path.join(OUT, "tw_train.ipynb"))
    size = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(b) for f in fs)
    print(json.dumps({"bundle": b, "gb": round(size / 2**30, 2), "notebook": os.path.join(OUT, "tw_train.ipynb")}))


def check(zpath):
    dst = os.path.join(ROOT, "outputs_p2d")
    os.makedirs(dst, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        for n in z.namelist():                     # only the expected files, never paths outside dst
            base = os.path.basename(n)
            if base in ("detector.pkl", "train.json", "train.log") and not n.endswith("/"):
                with z.open(n) as src, open(os.path.join(dst, base), "wb") as o:
                    shutil.copyfileobj(src, o)
    sys.path.insert(0, ROOT)
    from tw.cli import load_detector
    det = load_detector(os.path.join(dst, "detector.pkl"))
    print("loaded:", type(det).__name__, "thresholds", det.threshold, "classes", len(det.threshold_by_class))
    print(open(os.path.join(dst, "train.json")).read())


def write_notebook(path):
    cells = [
        ("markdown", "# Thirteen Witnesses: train the final detector\n\nAttach the private dataset **tw-train-bundle**, "
                     "set **Accelerator = TPU** (its host has many CPU cores; the GPU is not used) and **Internet = On**, "
                     "then Run All. Download `/kaggle/working/outputs_p2d.zip` at the end."),
        ("code", "import os, glob, shutil\nprint('CPU cores:', os.cpu_count())\n"
                 "# find the bundle wherever Kaggle unpacked it\n"
                 "B = os.path.dirname(os.path.dirname(glob.glob('/kaggle/input/**/data/all_X.npy', recursive=True)[0]))\n"
                 "print('bundle:', B)\n!ls -la {B} {B}/data {B}/data/bench/train_gen"),
        ("code", "!pip install -q " + " ".join(PINS) + "\n"
                 "z = glob.glob('/kaggle/input/**/code.zip', recursive=True)\n"
                 "if z:\n    shutil.unpack_archive(z[0], '/kaggle/working')\n"
                 "else:  # Kaggle unpacked code.zip itself\n"
                 "    shutil.copytree(os.path.dirname(glob.glob('/kaggle/input/**/tw/train2.py', recursive=True)[0]), '/kaggle/working/tw', dirs_exist_ok=True)\n"
                 "print(sorted(os.listdir('/kaggle/working/tw')))"),
        ("code", "import subprocess, os, sys\n"
                 "env = dict(os.environ, TW_DATA=B + '/data', TW_WORKERS=str(max(2, os.cpu_count() - 2)), PYTHONUNBUFFERED='1',\n"
                 "           OMP_NUM_THREADS=str(os.cpu_count()))\n"
                 "cmd = [sys.executable, '-m', 'tw.train2', '--out', 'outputs_p2d', '--n-pix', '3000', '--n-tile', '8000',\n"
                 "       '--gen', " + ", ".join(f"'{g}'" for g in GEN) + "]\n"
                 "with open('/kaggle/working/train.log', 'w') as log:\n"
                 "    p = subprocess.Popen(cmd, cwd='/kaggle/working', env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)\n"
                 "    for line in p.stdout:\n        print(line, end=''); log.write(line)\n"
                 "print('exit', p.wait())"),
        ("code", "import shutil\nshutil.copy('/kaggle/working/train.log', '/kaggle/working/outputs_p2d/train.log')\n"
                 "shutil.make_archive('/kaggle/working/outputs_p2d', 'zip', '/kaggle/working', 'outputs_p2d')\n"
                 "!ls -la /kaggle/working/outputs_p2d /kaggle/working/outputs_p2d.zip"),
    ]
    nb = {"cells": [{"cell_type": t, "metadata": {}, "source": s.splitlines(True),
                     **({"outputs": [], "execution_count": None} if t == "code" else {})} for t, s in cells],
          "metadata": {"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
                       "kaggle": {"isInternetEnabled": True}}, "nbformat": 4, "nbformat_minor": 5}
    json.dump(nb, open(path, "w"), indent=1)


if __name__ == "__main__":
    if sys.argv[1:2] == ["export"]:
        export()
    elif sys.argv[1:2] == ["check"] and len(sys.argv) == 3:
        check(sys.argv[2])
    else:
        sys.exit(__doc__)
