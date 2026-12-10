# Thirteen Witnesses: verifying Sentinel-2 evidence

*TSYP14 Technical Challenge, Track 3 "Trust the Pixel". Final phase. Team **3 Hours**: [names].*

> **Fakes are made for human eyes. Satellites have thirteen.**
> A Sentinel-2 tile is 13 spectral bands sensed at 10 m, 20 m and 60 m. Each band is an independent witness, bound to
> the others by physics and by the sensor's geometry. A forger has to fool all thirteen at once.

**What it does.** One Sentinel-2 tile in; out comes the verdict and how we knew: which seal check failed, which 8×8
blocks changed, and which physical witnesses disagree. A forger who pastes a patch, clones, or lets an AI repaint the
tile, or an insider who signs a doctored tile, is stopped at the step where it happens.

## Test it yourself

Windows, Python 3.11, no GPU. About five minutes from clone to first verdict.

```bat
py -3.11 -m venv .venv
.venv\Scripts\pip install -r requirements.txt
start_app.bat
```

The browser opens <http://127.0.0.1:8013>. In **Evidence**, drop a file from [`samples/`](samples/) (and, for 01 and
02, its `<file>.manifest.json`). [`samples/README.md`](samples/README.md) lists the ground truth and the verdict
each file got:

| Try | Ground truth | You should see |
|---|---|---|
| `01_genuine_signed.npy` + manifest | genuine, signed | VERIFIED |
| `02_spliced_after_signing.npy` + manifest | a patch pasted in after signing | TAMPERED, red 8×8 blocks where the patch is |
| `03_ai_fill_unsigned.npy` | Stable Diffusion repaint on all 13 bands, no seal | TAMPERED by forensics alone |
| `05_genuine_unsigned.npy` / `06_genuine_13band.tif` | genuine, no seal | UNVERIFIED (clean, but held: nothing proves its origin) |
| `07_genuine_rgb.png` | genuine, but only 3 bands | a false alarm: why we ask for 13 bands (below) |
| `11_twelve_bands_L2A.npy` | 12 bands (L2A) | REJECTED, `UNSUPPORTED_BANDS` |

Other ways in:

- **The verification dashboard:** `python -m tw.edge serve`, then <http://127.0.0.1:8090>. Space and keys 1-5 send a
  genuine tile or an attack (splice, Stable Diffusion repaint, replay, revoked key, unsigned); the screen shows the
  image, how we knew, and the verdict.
- **Live attack panel** (in the app): click on one of four real signed tiles to forge it yourself. The first use
  downloads EuroSAT-MS from Hugging Face once (about 1.8 GB, about 4 GB on disk with its cache; `TW_DATA` sets where).
- **A whole folder:** `python -m tw.batch <folder> --keydir samples/trust` writes `outputs/batch/results.csv`.
- **Your own Sentinel-2 image:** see the next section first.

### What to upload, and what will not work

The detector reads the physics of **Sentinel-2 L1C**, so a test image must be one:

| Input | Works? |
|---|---|
| Sentinel-2 **L1C, all 13 bands**, every band on the 10 m grid, uint16 DN, band order B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 **B8A**, 64×64 px or larger, as `.npy` or TIFF | **Yes.** This is what the model was trained and measured on. Up to 64 MB in the app (about 1,500×1,500 px), up to 4,096 px a side in batch mode. Thresholds are set per 64×64 window, so a large image has a higher chance of one false alarm |
| The same, but in Copernicus product order (B8A after B8), as float reflectance, or with the +1000 DN offset of products processed since 25 Jan 2022 | **Yes, after** `python tools/s2_prepare.py <file-or-folder-or-zip> out.npy [--offset 1000]`. It reorders the bands, converts reflectance to DN, removes the offset, and also accepts a folder or zip of 13 single-band TIFFs (e.g. a Copernicus Browser download of all raw L1C bands). It warns when B10 shows the offset is still in |
| PNG or JPEG (RGB) | **Weaker.** The RGB fallback runs (AUC 0.892, about 6 % false alarms). It can raise an alarm but never clears a tile; `07_genuine_rgb.png` is one of its false alarms |
| Sentinel-2 **L2A** (12 bands, no B10) | **No:** rejected, `UNSUPPORTED_BANDS` |
| Landsat, PlanetScope, aerial or any other sensor | **No.** Other band sets and other physics: rejected by band count, or meaningless if forced into 13 bands. The method transfers; this trained model does not (see "Why Sentinel-2") |
| 4-band exports (e.g. B2 B3 B4 B8) | **No.** Read as RGB plus alpha, with the band meaning wrong. Use all 13 bands |

Not measured yet: full post-2022 Copernicus downloads end to end. Our measured tiles are EuroSAT-MS (2017-2018). On
the sample tile, the wrong band order raised the score from 0.06 to 0.31 and the leftover offset to 0.09 (alarm at
0.53): both are preparation errors to avoid, not tested rates.

## Why Sentinel-2

- **It has the most physics to check.** 13 bands from 443 to 2,190 nm, sensed at three resolutions (10, 20 and 60
  m), including three bands that see the air rather than the ground (B1 aerosol, B9 water vapour, B10 cirrus). Each
  of those is a constraint a forger must satisfy at once: that is what our six witnesses check. A sensor with fewer
  bands gives fewer witnesses, and RGB gives almost none (AUC 0.892 against 0.995).
- **It is the reference data of this track** (EuroSAT-MS), free and open, global, calibrated (L1C), and archived
  since 2015, so every result here can be reproduced by anyone.
- **Building on the strongest sensor makes the others easier, not harder.** The attack generators, the two boosters,
  the conformal calibration and the verdict policy are sensor-agnostic code. The seal's design (a hash per band, a
  Merkle tree over 8×8 blocks) does not depend on the band count, but today's code is set to 13 bands. Moving to another sensor is the same recipe on
  its tiles: (1) read its band list, pixel sizes and noise; (2) re-fit the witnesses on its clean tiles; (3) forge
  with our attack code; (4) train both boosters on disjoint tiles; (5) calibrate the thresholds per land-cover class.
  A sensor with fewer bands is a subset of this problem: its witnesses are a subset of ours. Not measured on another
  satellite yet.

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

## Security: signing, trusted time and the kill chain

**How a tile is signed at the source** (`tw/provenance.py`, `tw/c2pa_seal.py`):

1. A **manifest** is built: the claim (source, acquisition time, tile id, processing steps), a SHA-256 hash of the
   tile and of each of the 13 bands, a **Merkle root over 8×8 blocks** per band (to say *where* pixels changed), and a
   **robust fingerprint** (the mean of each 8×8 block, to tell a benign re-encoding from an edit).
2. The canonical JSON is signed with **Ed25519**. The key is encrypted with a passphrase (scrypt/AES): a software
   trust anchor, as the rules allow.
3. For GeoTIFF, the manifest travels inside an official **C2PA** manifest (ES256 certificate under a local test CA)
   with an **RFC 3161 timestamp** from a public timestamp authority.

C2PA and our envelope do different jobs. C2PA binds the whole file, names the signer and proves *when* it was signed.
Our envelope says *which band and which 8×8 block* changed, and whether the change was benign.

**How it is checked on arrival, in this order:** input checks (named rejections) → manifest schema and algorithm (no
`alg=none` downgrade) → signer in the trust list and not revoked → signature → content and band hashes → changed
blocks → fingerprint (PROCESSED or TAMPERED) → replay ledger. The first check that fails names the reason. The
forensic detector runs on every tile anyway, so a valid seal never silences it: an insider who signs a forgery with a
real key gets **SUSPECT**.

**Keys, revocation and replay.** The trust list keeps each key's status and revocation time. With the trusted
timestamp, revoking a stolen key does not void the honest tiles it signed earlier (`SIGNED_BEFORE_REVOCATION`); a tile
signed after the revocation is rejected (`SIGNER_REVOKED`). The replay ledger is append-only and hash-chained; it
catches the same manifest again (`REPLAY_MANIFEST`), the same pixels re-signed (`REPLAY_CONTENT`) and the same scene
nudged by a few DN and re-signed (`REPLAY_NEAR`). Only clean tiles are registered, so a forgery never becomes a
reference.

**Threat model (STRIDE).**

| Threat | In this chain | Our control |
|---|---|---|
| Spoofing | a tile claims an origin or a signer it never had | Ed25519 / C2PA signature, trust list |
| Tampering | pixel edits | band hashes, 8×8 block map, six witnesses |
| Repudiation | no record of who signed what, when | signed manifest, RFC 3161 time, hash-chained ledger |
| Information disclosure | not a concern for public imagery | keys never leave the machine |
| Denial of service | malformed files, floods of false alarms | named rejections, size limits, calibrated thresholds |
| Elevation of privilege | an insider re-signing forgeries, a stolen key | forensics on signed tiles (SUSPECT), revocation |

**Tested, not assumed.** The provenance self-test attacks the chain at every stage: **49/49** cases pass (40 attacks,
9 clean controls; `outputs/security_selftest.md`). The kill-chain simulation (`python -m tw.sim`, or "Run the kill
chain" in the app) runs a provider, a network and a receiver as separate HTTP servers, and an attacker who escalates
through the stages, each step tagged with its MITRE ATT&CK / ATLAS technique. Result: the genuine tile is verified,
7 forgeries are stopped at stages 3, 4, 5, 6 and 7, and none is accepted (`outputs_p2e/sim_run.json`).

Limits: the PKI is a local test PKI, the trust anchor is software (no HSM yet), and revocation is a manual analyst
action. Full detail: report §1.4–1.5, §3.2–3.5, §6.9–6.11.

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
