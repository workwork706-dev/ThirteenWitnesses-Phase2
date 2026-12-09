PY ?= python

.PHONY: setup data eval lofo figures selftest demo report all quick

setup:
	$(PY) -m pip install -r requirements.txt

data:            ## download EuroSAT-MS (13-band) shards from the Hugging Face mirror and cache them
	$(PY) -c "from tw.data import load; load('test'); load('train')"

eval:            ## every Phase 1 number: detection, false alarms, held-out, laundering, ablation, baselines, cost
	$(PY) -m tw.run_eval --n-pix 250 --n-tile 250 --n-val 200 --n-test 400 --n-launder 80 --out outputs

quick:           ## 2-minute smoke run
	$(PY) -m tw.run_eval --n-pix 20 --n-tile 20 --n-val 20 --n-test 15 --n-launder 4 --out outputs_quick

lofo:            ## leave-one-attack-FAMILY-out generalisation test -> outputs/lofo.json
	$(PY) -m tw.lofo --n-train 200 --n-test 200

figures:
	$(PY) -m tw.figures --out outputs

selftest:        ## provenance / trust-chain adversarial test cases
	$(PY) -m tw.selftest --out outputs/security_selftest.md

demo:            ## replayable crop-insurance fraud demo -> outputs/demo/index.html
	$(PY) -m tw.demo --out outputs/demo

report:          ## fill report/REPORT.md + README numbers from outputs/, then render report/REPORT.pdf (Chrome/Edge headless)
	$(PY) -m tw.fill_report
	$(PY) -m tw.make_pdf

all: data eval lofo figures selftest demo report

test:            ## input adapter, batch mode and service tests
	$(PY) -m unittest tests.test_io_batch tests.test_service

# ---------------- Phase 2
app:             ## analyst dashboard + live attack panel on http://127.0.0.1:8013
	$(PY) -m tw.service --detector outputs_p2e/detector.pkl --keydir keys --ledger ledger.jsonl

splits:          ## class-balanced splits over all 21,600 tiles (written once)
	$(PY) -m tw.splits

genfill:         ## LaMa forgeries: 400 benchmark (never trained on) + 2,000 for training (GPU)
	$(PY) -m tw.genfill --split bench --family lama_rgb
	$(PY) -m tw.genfill --split bench --family lama_all
	$(PY) -m tw.genfill --split train_gen --family lama_all

train2:          ## Phase 2 detector: 16k-tile split, all families, laundering, LaMa fills, per-class thresholds
	$(PY) -m tw.train2 --out outputs_p2c --gen genfill_lama_all

bench:           ## frozen benchmark, Phase 1 vs Phase 2 detector on identical cases
	$(PY) -m tw.bench build --split bench
	$(PY) -m tw.bench score --split bench --detector outputs_p2a/detector.pkl --out outputs_bench/p2a_gen --extra genfill_lama_rgb genfill_lama_all
	$(PY) -m tw.bench score --split bench --detector outputs_p2c/detector.pkl --out outputs_bench/p2c_gen --extra genfill_lama_rgb genfill_lama_all
	$(PY) tools/compare_bench.py outputs_bench/p2a_gen outputs_bench/p2c_gen

batch:           ## verdict for every file in a folder:  make batch DIR=path/to/folder
	$(PY) -m tw.batch $(DIR) --out $(DIR)/_tw_results --detector outputs_p2e/detector.pkl

bandcheck:       ## verify the band order against the pixels
	$(PY) tools/check_band_order.py test 400
