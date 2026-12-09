"""Evasion-only Kaggle notebook (p2e + p2c), built from the p2f notebook's setup cells.

    python tools/kaggle_evasion.py   -> D:/tw_kaggle/tw_evasion.ipynb
Same four datasets as tw_p2f.ipynb. Results: /kaggle/working/p2f_results.zip (unpack with kaggle_p2f.py check).
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kaggle_p2f as F   # noqa: E402

src = os.path.join(F.OUT, "tw_p2f.ipynb")
F.write_notebook(src)
nb = json.load(open(src))
c = nb["cells"]
ev = "".join(c[5]["source"]).replace("for m in ('p2f', 'p2e', 'p2c'):", "for m in ('p2e', 'p2c'):")
assert "for m in ('p2e', 'p2c'):" in ev
c[5]["source"] = ev.splitlines(True)
md = {"cell_type": "markdown", "metadata": {},
      "source": ["# Thirteen Witnesses: black-box evasion test on p2e and p2c\n", "\n",
                 "Attach **tw-train-bundle**, **tw-p2e-bundle**, **tw-p2e-gen**, **tw-p2f-code**. Accelerator = **TPU** "
                 "(host CPUs), Run All. `/kaggle/working/p2f_results.zip` is rewritten after each model."]}
nb["cells"] = [md, c[1], c[2], c[5]]
out = os.path.join(F.OUT, "tw_evasion.ipynb")
json.dump(nb, open(out, "w"), indent=1)
print(out)
