#!/bin/sh
# Local p2f run: train -> score -> evasion (p2f, p2e, p2c). Log: outputs_p2f_local.log
cd "/d/CIS - GRSS/thirteen-witnesses-p2" || exit 1
PY=".venv/Scripts/python.exe"
export TW_DATA="D:/tw_data" TW_WORKERS=6 PYTHONUNBUFFERED=1
step() { echo "=== $(date '+%F %T') $*"; "$PY" "$@" || { echo "=== FAILED: $*"; exit 1; }; }
step -m tw.train2 --out outputs_p2f --n-pix 3000 --n-tile 8000 --small-share 0.3 --evade-share 0.3 --gen-weight 2 \
     --gen genfill_lama_all genfill_lama_all_varied --clean-post 1
step -m tw.bench score --split bench --detector outputs_p2f/detector.pkl --out outputs_bench/p2f_full \
     --extra genfill_lama_rgb genfill_lama_all genfill_sd_rgb genfill_sd_all small_classical genfill_lama_all_small
for m in p2f p2e p2c; do
  step tools/evasion.py --model $m --per-family 40 --budget 200
done
echo "=== $(date '+%F %T') ALL DONE"
