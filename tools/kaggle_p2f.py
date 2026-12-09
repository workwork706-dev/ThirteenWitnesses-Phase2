"""Kaggle run p2f = p2e + clean tiles through the evasive forger's whole-tile knobs (--clean-post 1), fixing p2e's
false alarms on requantised authentic tiles. Also runs the black-box evasion test on p2c, p2e and p2f.

    python tools/kaggle_p2f.py export        -> D:/tw_kaggle/tw-p2f-code/ (code.zip + p2e model, ~10 MB) + tw_p2f.ipynb
    On Kaggle: attach tw-train-bundle, tw-p2e-bundle, tw-p2e-gen AND tw-p2f-code; Accelerator = TPU (host CPUs),
    Internet = On, Run All. /kaggle/working/p2f_results.zip is rewritten after every stage: download it at the end
    (or whatever stage was reached).
    python tools/kaggle_p2f.py check D:/tw_kaggle/p2f_results.zip   -> outputs_p2f/, outputs_bench/*
"""
import json, os, shutil, sys, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kaggle_p2e import ROOT, OUT, PINS, EXTRAS, TRAIN   # noqa: E402

TRAIN_F = TRAIN + ["--clean-post", "1"]
RESULTS = ["outputs_p2f", "outputs_bench/p2f_full", "outputs_bench/p2c_evasion", "outputs_bench/p2e_evasion",
           "outputs_bench/p2f_evasion"]
MARK = "clean~p"                     # string only the new code contains: picks this code.zip over older ones


def export():
    b = os.path.join(OUT, "tw-p2f-code")
    os.makedirs(os.path.join(b, "models", "outputs_p2e"), exist_ok=True)
    for f in ("detector.pkl", "train.json"):
        shutil.copyfile(os.path.join(ROOT, "outputs_p2e", f), os.path.join(b, "models", "outputs_p2e", f))
    with zipfile.ZipFile(os.path.join(b, "code.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        for d in ("tw", "tools"):
            for f in sorted(os.listdir(os.path.join(ROOT, d))):
                if f.endswith(".py") and not f.startswith("make_report"):
                    z.write(os.path.join(ROOT, d, f), f"{d}/{f}")
    json.dump({"title": "tw-p2f-code", "id": "YOUR_KAGGLE_USERNAME/tw-p2f-code", "licenses": [{"name": "other"}]},
              open(os.path.join(b, "dataset-metadata.json"), "w"), indent=1)
    write_notebook(os.path.join(OUT, "tw_p2f.ipynb"))
    size = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(b) for f in fs)
    print(json.dumps({"bundle": b, "mb": round(size / 2**20, 1), "notebook": os.path.join(OUT, "tw_p2f.ipynb")}))


def check(zpath):
    with zipfile.ZipFile(zpath) as z:
        for n in z.namelist():
            parts = n.replace("\\", "/").split("/")
            if n.endswith("/") or ".." in parts:
                continue
            if "outputs_p2f" in parts:
                rel = "/".join(parts[parts.index("outputs_p2f"):])
            elif "outputs_bench" in parts:
                rel = "/".join(parts[parts.index("outputs_bench"):])
            elif parts[-1] == "run.log":
                rel = "outputs_p2f/run.log"
            else:
                continue
            dst = os.path.join(ROOT, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with z.open(n) as s, open(dst, "wb") as o:
                shutil.copyfileobj(s, o)
            print("->", rel)


def write_notebook(path):
    pack = ("import zipfile, glob, os\n"
            "def pack():\n"
            "    with zipfile.ZipFile(W + '/p2f_results.zip', 'w', zipfile.ZIP_DEFLATED) as z:\n"
            "        if os.path.exists(W + '/run.log'): z.write(W + '/run.log', 'run.log')\n"
            "        for d in " + repr(RESULTS) + ":\n"
            "            for f in glob.glob(f'{W}/{d}/*'):\n"
            "                z.write(f, os.path.relpath(f, W))\n"
            "    print('packed', W + '/p2f_results.zip', os.path.getsize(W + '/p2f_results.zip'))\n")
    run = ("import subprocess, os, sys, glob\n"
           "W = '/kaggle/working'; N = os.cpu_count()\n"
           "env = dict(os.environ, TW_DATA=W + '/data', TW_WORKERS=str(max(2, N - 2)), PYTHONUNBUFFERED='1')\n"
           "LOG = open(W + '/run.log', 'a')\n"
           "def run(*cmd):\n"
           "    print('$', ' '.join(cmd)); LOG.write('$ ' + ' '.join(cmd) + '\\n')\n"
           "    p = subprocess.Popen([sys.executable, *cmd], cwd=W, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)\n"
           "    for line in p.stdout:\n"
           "        print(line, end=''); LOG.write(line)\n"
           "    rc = p.wait(); LOG.flush(); print('exit', rc); assert rc == 0, cmd\n" + pack)
    cells = [
        ("markdown", "# Thirteen Witnesses p2f: retrain (+ clean whole-tile post-processing) + score + evasion on p2c/p2e/p2f\n\n"
                     "Attach **tw-train-bundle**, **tw-p2e-bundle**, **tw-p2e-gen**, **tw-p2f-code**. Accelerator = **TPU** "
                     "(host CPUs), Internet = On, Run All. `/kaggle/working/p2f_results.zip` is rewritten after every stage."),
        ("code", "import os, glob, shutil, zipfile\nprint('CPU cores:', os.cpu_count())\n"
                 "base = os.path.dirname(glob.glob('/kaggle/input/**/data/all_X.npy', recursive=True)[0])\n"
                 "W = '/kaggle/working'; D = W + '/data'\n"
                 "for sub in ('', '/bench/bench', '/bench/train_gen'):\n    os.makedirs(D + sub, exist_ok=True)\n"
                 "def link(src, dst):\n    if not os.path.exists(dst): os.symlink(src, dst)\n"
                 "for f in ('all_X.npy', 'all_meta.npz', 'splits_p2.npz'):\n    link(f'{base}/{f}', f'{D}/{f}')\n"
                 "for sub in ('bench/bench', 'bench/train_gen'):          # every attached dataset\n"
                 "    for f in glob.glob(f'/kaggle/input/**/data/{sub}/*', recursive=True):\n"
                 "        link(f, f'{D}/{sub}/' + os.path.basename(f))\n"
                 "for m in ('p2c', 'p2e'):\n"
                 "    p = os.path.dirname(glob.glob(f'/kaggle/input/**/models/outputs_{m}/detector.pkl', recursive=True)[0])\n"
                 "    shutil.copytree(p, f'{W}/outputs_{m}', dirs_exist_ok=True); print(m, 'model:', p)\n"
                 "need = ['bench/bench/X.npy', 'bench/bench/meta.npz', 'bench/train_gen/genfill_lama_all_X.npy',\n"
                 "        'bench/train_gen/genfill_lama_all_varied_X.npy'] + [f'bench/bench/{e}_X.npy' for e in " + repr(EXTRAS) + "]\n"
                 "miss = [n for n in need if not os.path.exists(f'{D}/{n}')]\n"
                 "assert not miss, f'missing: {miss}'\n"
                 "def is_p2f(p):\n"
                 "    zf = zipfile.ZipFile(p)\n"
                 "    return 'tw/work.py' in zf.namelist() and " + repr(MARK) + " in zf.read('tw/work.py').decode()\n"
                 "z = [p for p in glob.glob('/kaggle/input/**/code.zip', recursive=True) if is_p2f(p)]\n"
                 "assert z, 'tw-p2f-code not attached (no code.zip with the p2f code)'\n"
                 "print('code:', z[0]); shutil.unpack_archive(z[0], W)\n"
                 "!ls -la {D}/bench/bench {D}/bench/train_gen | head -40"),
        ("code", "!pip install -q " + " ".join(PINS)),
        ("code", run + "run('-m', 'tw.train2', '--out', 'outputs_p2f', " + ", ".join(f"'{t}'" for t in TRAIN_F) + ")\npack()"),
        ("code", run + "run('-m', 'tw.bench', 'score', '--split', 'bench', '--detector', 'outputs_p2f/detector.pkl',\n"
                 "    '--out', 'outputs_bench/p2f_full', '--extra', " + ", ".join(f"'{e}'" for e in EXTRAS) + ")\npack()"),
        ("code", run + "for m in ('p2f', 'p2e', 'p2c'):\n"
                 "    run('tools/evasion.py', '--model', m, '--per-family', '40', '--budget', '200')\n"
                 "    pack()\n"
                 "!cat {W}/outputs_bench/p2*_evasion/evasion.json"),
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
