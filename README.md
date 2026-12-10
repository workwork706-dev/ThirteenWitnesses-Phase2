# Thirteen Witnesses: verifying Sentinel-2 evidence

*TSYP14 Technical Challenge, Track 3 "Trust the Pixel". Final phase. Team **3 Hours**: [names].*

> **Fakes are made for human eyes. Satellites have thirteen.**
> A Sentinel-2 tile is 13 spectral bands sensed at 10 m, 20 m and 60 m. Each band is an independent witness, bound to
> the others by physics and by the sensor's geometry. A forger has to fool all thirteen at once.

**What it does.** One Sentinel-2 tile in; out comes the verdict and how we knew: which seal check failed, which 8×8
blocks changed, and which physical witnesses disagree. A forger who pastes a patch, clones, or lets an AI repaint the
tile, or an insider who signs a doctored tile, is stopped at the step where it happens.

## Start the app

```bat
start_app.bat
```

or `python -m tw.service`, then open <http://127.0.0.1:8013>. Everything runs on the laptop CPU; nothing leaves the
computer.

- **Evidence:** drop a tile (`.npy`, GeoTIFF, PNG, JPEG) and, if you have it, its manifest. You get the verdict, the
  action, the kill-chain stage where the file was stopped, the 8×8 blocks whose seal broke, the forgery heatmap and the
  six witness maps.
- **Live attack:** click anywhere on one of four real signed tiles to splice, copy-move, edit the visible bands,
  inpaint, or run LaMa AI inpainting on all 13 bands. Optionally strip the manifest or turn on the replay ledger.
- **Verification dashboard:** `python -m tw.edge serve`, then <http://127.0.0.1:8090>. Keys space and 1-5 send a
  genuine tile or an attack; the screen shows the image, how we knew, and the verdict.
- **A whole folder:** `python -m tw.batch <folder>` writes `results.csv` (one verdict per file) and `summary.md`.

## How it decides

```
             ┌──────────────── PROVENANCE PATH (when a manifest exists) ─────────────────┐
 file ──► input adapter ─► Ed25519 seal ─► per-band SHA-256 ─► Merkle 8×8 blocks ─► robust fingerprint ─► replay ledger
   │      (format by content,  (trust list,     (exact)          (WHERE it changed)    (PROCESSED vs        (hash-chained)
   │       12 named rejections) revocation)                                             TAMPERED)
   │
   └──►  FORENSIC PATH (always runs; a valid seal never silences it)
          physics · resolution · atmosphere · noise · clone · spectral ─► pixel booster ─► heatmap ─► tile booster ─► score
                                                                                                             │
   verdict: VERIFIED · PROCESSED · UNVERIFIED · SUSPECT · TAMPERED · REJECTED  + kill-chain stage  ◄─────────┘
```

| Witness | Physical claim it checks |
|---|---|
| Resolution | 20 m and 60 m bands are upsampled and cannot hold a 10 m-sharp edge |
| Physics | each band is predictable from the other 12 |
| Atmosphere | B1, B9 and B10 image the air; ground texture must not leak into them |
| Noise | sensor noise is stationary across a tile |
| Clone | no 13-band patch reappears elsewhere in the tile |
| Spectral | foreign material is an outlier in the tile's own spectra |

| Kill-chain stage | Stopped by | Verdict |
|---|---|---|
| 3 Delivery | input checks, signer and signature checks | REJECTED, NO_MANIFEST |
| 4 Exploitation | block hashes, witnesses | TAMPERED, SUSPECT |
| 5 Installation | forensics on signed tiles, ledger only registers clean tiles | SUSPECT (valid seal, forged pixels) |
| 6 Command and control | trust list revocation | SIGNER_REVOKED |
| 7 Actions on objectives | quarantine, replay ledger | REPLAY_* |

Stages 1 and 2 (reconnaissance, weaponization) happen on the attacker's machine; we cover them by building the same
weapons first and training on them.

## Results

<!-- RESULTS:START -->
Frozen benchmark: 400 source tiles never used in training, each clean and under every attack; identical cases for
every model. Deployed model `outputs_p2e` (adversarially trained), deployed thresholds (per class, never below global),
laptop CPU. Every number has a source file listed in the report.

| | Phase 1 recipe | Phase 2, p2c | **Phase 2, p2e (deployed)** |
|---|---|---|---|
| Overall AUC, 8 classical attack families | 0.977 | 0.997 | **0.995** |
| False alarms on clean tiles at 5 % / 1 % thresholds | 2.8% / 0.5% | 2.8% / 0.0% | **3.0% / 0.75%** |
| LaMa on all 13 bands: caught at 5 % | 24% | 84% | **86%** |
| Stable Diffusion 1.5 on all 13 bands (never trained on): caught at 5 % | 51% | 93% | **97%** |
| Small forgeries (9 sets, 19-182 px edited): caught at 5 % | - | 67% | **75%** |
| Small Stable Diffusion fills on all bands (4-12 px blobs) | - | 34% | **58%** |
| Score-querying attacker, 280 forgeries: evaded within 10 / 200 queries | - | 70% / 94% | **24% / 68%** |
| False alarms on requantized clean tiles (16, 64, 128 DN) | 45% | 5.0% | 11.7% |

Sealed final split (2,161 tiles, opened once on 9 Dec after the freeze, 42,979 cases, p2e): AUC 0.9948 on the 8
classical families (benchmark 0.9950), false alarms 3.5 % at the 5 % threshold, LaMa all-band caught 87.4 %.

Provenance: 49/49 adversarial cases pass; manifest 14,035 B (13.2 % of the tile). Kill-chain simulation over HTTP:
0 of 7 forgeries accepted, the genuine tile verified. Forensics: about 165-205 ms per 64x64 tile on the laptop CPU,
205 MB of memory with the model loaded.
<!-- RESULTS:END -->

Final-phase report: [`report_v2/REPORT.md`](report_v2/REPORT.md) ([PDF](report_v2/REPORT.pdf)): threat model,
architecture, results per attack, false alarms, laundering, small forgeries, evasion, limitations. Phase 1 report:
[`report/REPORT.md`](report/REPORT.md). Provenance self-test: `outputs/security_selftest.md`.

## Install

Python 3.11 on Windows 11, tested on a 4-core Intel laptop. The detector and the app need no GPU.

```bat
py -3.11 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
set TW_DATA=D:/tw_data
```

Optional, only to generate AI forgeries (LaMa) and run the LaMa live attack, on an NVIDIA GPU (this replaces the CPU
`torch` wheel from `requirements.txt` with the CUDA build):

```bat
.venv\Scripts\pip install torch==2.14.1 --index-url https://download.pytorch.org/whl/cu126
.venv\Scripts\pip install -r requirements-gpu.txt
```

LaMa weights go in `D:/tw_models/lama/lama_fp32.onnx` (Hugging Face `Carve/LaMa-ONNX`; set `TW_MODELS` to move them).

## Reproduce

Data: EuroSAT-MS (13 bands, Sentinel-2 L1C), Hugging Face mirror `blanchon/EuroSAT_MSI`, downloaded on first use.

```bat
python tools\check_band_order.py test 400        :: confirms the band order against the pixels
python -m tw.splits                              :: class-balanced splits over all 21,600 tiles (written once)
python -m tw.genfill --split bench --family lama_all
python -m tw.genfill --split train_gen --family lama_all
python -m tw.genfill --split train_gen --family lama_all --masks varied
python -m tw.train2 --out outputs_p2e --n-pix 3000 --n-tile 8000 --small-share 0.3 --evade-share 0.3 --gen-weight 2 ^
       --gen genfill_lama_all genfill_lama_all_varied
python -m tw.bench build --split bench
python -m tw.bench score --split bench --detector outputs_p2e/detector.pkl --out outputs_bench/p2e_full ^
       --extra genfill_lama_rgb genfill_lama_all genfill_sd_rgb genfill_sd_all small_classical genfill_lama_all_small
python tools\score_extra.py --model p2e --extra genfill_sd_all_small
python tools\evasion.py --model p2e --per-family 40 --budget 200
python -m tw.selftest --out outputs/security_selftest.md
python -m tw.sim --save outputs_p2e/sim_run.json
python -m unittest tests.test_io_batch tests.test_service
```

p2e was trained on a Kaggle CPU notebook (`python tools\kaggle_p2e.py`, 371 s); on this laptop the same command takes
about 2 h. Earlier models (p2a-p2d, p2f) and their comparison are in the report, §5.2 and §6.3.

The same steps are `make` targets (`make splits genfill train2 bench test app`). Stable Diffusion forgeries are made on
Kaggle (2×T4): `python tools\kaggle_sd.py export`, run `tw_sd_fill.ipynb`, then `python tools\kaggle_sd.py import sd_out.npz`.

Single tile from the command line:

```bat
python -m tw.cli keygen --keydir keys --passphrase %PASS%
python -m tw.cli sign tile.tif --keydir keys --passphrase %PASS% --acquired 2026-07-14 --out tile.manifest.json
python -m tw.cli verify tile.tif --manifest tile.manifest.json --keydir keys --ledger ledger.jsonl --heatmap heat.png
```

## Layout

```
tw/io.py           input adapter: format by content, windows for any size, named rejections
tw/data.py         EuroSAT-MS shards -> memory-mapped arrays (band order verified)
tw/splits.py       class-balanced splits over all tiles; sealed final split
tw/attacks.py      classical forgeries, adaptive forgers, laundering
tw/genfill.py      AI forgeries: LaMa (GPU) and Stable Diffusion (via Kaggle)
tw/witnesses.py    the six witnesses -> per-pixel evidence maps
tw/fusion.py       pixel booster (heatmap), tile booster (score), per-class thresholds
tw/train2.py       Phase 2 training (parallel, laundering-aware, pre-generated forgeries)
tw/bench.py        frozen benchmark: identical cases for every model
tw/provenance.py   signed manifest, Merkle localisation, fingerprint, replay ledger, verdict policy
tw/batch.py        folder -> CSV of verdicts with kill-chain stage
tw/service.py      local service: dashboard, live attack panel, sign / verify / batch API
tw/selftest.py     42 adversarial cases for the trust chain, tagged by kill-chain stage
tw/cli.py          keygen / sign / verify
tools/             band-order check, report generator, Kaggle bundle, latency
tests/             input adapter, batch mode and service tests
```
