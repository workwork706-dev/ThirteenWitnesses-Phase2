# Thirteen Witnesses: verifying Sentinel-2 evidence

**Final-phase technical report.** TSYP14 Technical Challenge "Ground Truth Under Attack: Securing the Earth Observation
Chain", Track 3 "Trust the Pixel".

Team: **3 Hours** · Members: [[MEMBERS]] · Status of this document: submission version, 9 December 2026. Every number comes from a result file in the
repository, and each table names its file. What we did not do is stated as such and listed as future work (§11,
Appendix B).

> Fakes are made for human eyes. Satellites have thirteen.

---

## Summary

A Sentinel-2 L1C tile has 13 spectral bands sensed at 10 m, 20 m and 60 m. Physics and the sensor geometry tie the
bands to each other. Common image editors and generators work in RGB, so a forger who edits a tile usually changes
three bands well and the other ten badly, or edits all thirteen in a way that breaks how they relate. Thirteen
Witnesses checks every tile on two independent paths.

1. **Provenance.** At the source the tile is signed: an Ed25519 envelope with per-band SHA-256 hashes, a Merkle tree
   over 8×8 blocks, a robust fingerprint and a hash-chained replay ledger. The envelope is carried inside an official
   C2PA manifest in a GeoTIFF, with an ES256 certificate chain and an RFC 3161 timestamp. A broken seal says which
   bands and which blocks changed.
2. **Forensics.** Six physical "witnesses" produce per-pixel evidence maps. A pixel booster turns them into a heatmap,
   a tile booster turns them into a score, and conformal thresholds set per land-cover class turn the score into an
   alarm. Forensics always runs. A valid seal never silences it, which is how an insider who signs a forged tile gets
   caught.

Headline results for the deployed model `p2e` (adversarially trained, §5.2) on the frozen benchmark: 400 source tiles
never used in training, 5,520 classical cases, 1,600 generative-fill cases and 3,600 small-forgery cases.

| What | Result | Source |
|---|---|---|
| Overall AUC, 8 classical attack families | **0.9950** (95 % CI 0.9933–0.9965) | `report_v2/measured/p2e_vs_p2c.json` |
| **Sealed final split** (2,161 tiles, opened once after the freeze): AUC, 8 classical families | **0.9948** (benchmark 0.9950), false alarms 3.5 % | `report_v2/measured/final_split_p2e.json` |
| Standard-scenario AUC (splice, resampled splice, copy-move, inpaint, generate) | **0.9987** | same |
| False alarms on clean tiles at the 5 % / 1 % thresholds | **3.0 %** (CI 1.5–4.75 %) / **0.75 %** | same |
| LaMa inpainting on all 13 bands: caught at 5 % | **85.5 %** (Phase 1 recipe: 23.8 %) | same, `outputs_bench/p2a_all` |
| Stable Diffusion 1.5 on all 13 bands, a generator never seen in training: caught at 5 % | **97.0 %** (Phase 1 recipe: 51.2 %) | same |
| Small forgeries (9 sets, 19–182 px edited): caught at 5 % | **75.3 %** (previous model p2c: 66.7 %) | same |
| Score-querying attacker, 280 forgeries: evaded within 10 / 200 queries | **23.9 % / 67.5 %** (p2c: 70.0 % / 93.9 %) | `outputs_bench/{p2e,p2c}_evasion/evasion.json` |
| RGB-only fallback (PNG/JPEG/3-band input), overall AUC | **0.892** (Phase 1 RGB baseline 0.710) | `outputs_rgb/rgb_bench.json`, `outputs/results.json` |
| Provenance adversarial self-test | **49 / 49** cases pass | `outputs/security_selftest.md` |
| Kill-chain simulation over HTTP | 0 of 7 forgeries accepted; the genuine tile VERIFIED | `outputs_p2e/sim_run.json` |
| Service `/verify` latency, laptop CPU | median **164 ms**, p95 196 ms (p2c; p2e analyses at the same speed, ratio 1.01) | `outputs_p2c/service_latency.json`, `report_v2/measured/speed_paired.json` |

Where we are weak, stated up front (details in §11):

- **Score-querying evasion.** Adversarial training cut it a lot (evaded within 10 queries: 70 % → 24 %), but an
  attacker who reads our exact score still evades p2e in 2 of 3 cases within 200 queries, and inpainting in most cases
  within 10 (§6.8). The defence is operational (never expose the score) and the seal.
- **Small edits.** 4–12 px AI fills on all 13 bands are caught only 31 % (LaMa) and 58 % (Stable Diffusion) of the
  time (§6.7).
- **Requantized clean tiles.** p2e raises false alarms on authentic tiles requantized to coarse DN steps (11.7 %
  against 5.0 % for p2c, §6.3). A fix (p2f) removed this but doubled score-guided evasion, so we did not ship it.
- **Strong laundering.** After heavy blur or requantization, detection drops to 54–60 % (§6.6).
- **Missing data.** No real disaster scenes yet. All forgeries are ours: the jury's held-out patches are the first
  outside test.

### How this report maps to the challenge

The challenge asks for six deliverables (threat model; platform/architecture/trust anchor; signal/image processing;
AI or statistical detection; adversarial validation and response; documentation on the official reference datasets).
It also asks for detection quality, false alarms, latency, memory and security overhead. The final phase is scored
on seven criteria. Our weights match the published rubric (challenge paper and info-session slide 13).

| Phase 2 criterion (points) | Where in this report |
|---|---|
| End-to-end functional prototype (20) | §8 Prototype and operations |
| Provenance / security control (15) | §3 Architecture and trust anchor, §6.9 security self-test, §6.10 kill-chain simulation |
| Processing & local detection (15) | §4 Signal / image processing, §5 Detection |
| Held-out standard attack & evasion (20, first tie-break) | §6 Adversarial validation, §10 Held-out readiness |
| Metrics, efficiency & accessibility (10) | §9 Cost and accessibility, §6.5 false alarms (second tie-break) |
| Documentation & reproducibility (10) | §12 Reproducibility, Appendix A (source map) |
| Pitch & technical questions (10) | not part of this document |

---

## 1. Threat model and segment analysis

### 1.1 Segment and scenario

We chose the **imagery** segment (Track 3): *was this image altered or falsely attributed?* The official reference
data is **EuroSAT-MS**: Sentinel-2 L1C patches, 64×64 px at 10 m, all 13 bands, 10 land-cover classes. We use the
Hugging Face mirror (`blanchon/EuroSAT_MSI`), 21,600 tiles in all.

Our standard scenario is a **pipeline that takes a Sentinel-2 tile as evidence and acts on it**. A forger edits the
pixels (a pasted patch, a clone, an AI fill), or an insider signs a doctored tile, and the pipeline accepts it. The
failure is silent, as the challenge statement describes: the pipeline keeps running and the analyst sees a plausible
image. Our output for each tile is the verdict, and how we knew: which check failed, which 8×8 blocks changed, and
which physical witnesses disagree.

### 1.2 Assets, adversaries, entry points

| Element | Our answer |
|---|---|
| Asset | Integrity and origin of a Sentinel-2 tile used as evidence, and the time it was acquired |
| Adversary A: fraudster | Edits pixels with common tools (splice, clone, inpainting, diffusion fill), strips metadata, has no keys |
| Adversary B: informed forger | Knows Sentinel-2 physics and our method. Edits all 13 bands, predicts the invisible bands from RGB, launders, and may query our score (§6.8) |
| Adversary C: insider | Sits in the processing chain. Signs a forged tile with a real key, replays an old tile under a new date, or keeps using a stolen key |
| Entry points | Distribution (hub → network → receiver), processing pipeline, archive |
| Out of scope | Compromise of the satellite or of ESA's ground segment. Our "provider" in the simulation is our own server (§6.10) |

### 1.3 Post-capture integrity is not semantic truth

The Track 3 brief asks teams to keep two questions apart, and we do:

- **Post-capture integrity**: are these the pixels that were captured and signed? The seal answers this exactly for
  signed tiles. Forensics estimates it for unsigned tiles.
- **Semantic truth**: does the scene show what its metadata says, for example that place on that date?
  A perfectly authentic tile can still be the wrong evidence: an old acquisition, a neighbouring area, or a
  cloud-covered date. We cover only the parts of this that are attacks: replayed or re-dated tiles (exact and near-duplicate
  replay, §3.4) and the date claim bound by a trusted timestamp. What the scene shows is the downstream
  model's job, not ours. A real disaster must also not trigger our forgery alarm; we have **not** tested that on real
  disaster scenes yet (future work, §11).

### 1.4 STRIDE

| Threat | In this chain |
|---|---|
| Spoofing | A tile claims a Sentinel-2 origin or a signer it never had |
| Tampering | Pixel edits: the core of the challenge |
| Repudiation | No record of who signed or processed what, or when |
| Information disclosure | Not a concern for public imagery. Our keys never leave the laptop |
| Denial of service | Malformed files that crash the verifier, and false alarms that flood the analysts |
| Elevation of privilege | An insider re-signing forged tiles, or a stolen signing key |

### 1.5 Cyber kill chain: when each control acts

STRIDE says *what* can go wrong. The kill chain says *when* we stop it. The model was written for network intrusions,
so stages 6 and 7 are adapted. The "self-test cases" column counts cases in `outputs/security_selftest.md` (49 in
all: 40 attack cases and 9 controls with no attack).

| Stage | What the fraudster does | Our control | Verdict / reason | Self-test cases |
|---|---|---|---|---|
| 1 Reconnaissance | Learns what the pipeline accepts and how we verify | None. We assume the attacker knows our method | — | 0 (not observable) |
| 2 Weaponization | Builds the forgery offline and launders it | None directly. Our red-team benchmark builds the same weapons first and we train on them | — | 0 (covered by §6) |
| 3 Delivery | Submits the tile: seal kept, stripped, re-signed, or the file malformed | Input adapter, manifest and signer checks, C2PA trust chain | REJECTED (`BAD_SIGNATURE`, `UNKNOWN_SIGNER`, `C2PA_UNTRUSTED_SIGNER`, `BAD_SHAPE`, `NON_FINITE`, …), NO_MANIFEST | 22 |
| 4 Exploitation | Forged pixels accepted as true | Per-band hashes, Merkle block map, the six witnesses | TAMPERED (`CONTENT_EDITED`, `C2PA_DATA_HASH_MISMATCH`), SUSPECT | 7 |
| 5 Installation | The forged tile becomes a trusted record; an insider signs it | Forensics on signed tiles; the ledger registers only INTACT/PROCESSED tiles; ledger hash chain | SUSPECT (valid seal, forged pixels) | 2 |
| 6 Command and control | A stolen key is kept and reused | Trust list with revocation, judged against the trusted timestamp | `SIGNER_REVOKED`, `SIGNED_BEFORE_REVOCATION` | 4 |
| 7 Actions on objectives | The forged tile is acted on, or the same evidence is submitted twice | Verdict policy quarantines it; replay ledger | `REPLAY_MANIFEST`, `REPLAY_CONTENT`, `REPLAY_NEAR` | 5 |

### 1.6 Why Sentinel-2, and how the recipe moves to other sensors

We built and measured everything on **Sentinel-2 L1C** on purpose:

- **It has the most physics to check.** 13 bands from 443 to 2,190 nm, sensed at three resolutions (10, 20 and 60 m),
  three of them looking at the air rather than the ground (B1 aerosol, B9 water vapour, B10 cirrus). Each is a
  constraint a forger must satisfy at the same time, and each witness in §4 is one of those constraints: band-from-band
  physics, the resolution of each band, the atmosphere bands, sensor noise, clones, spectral outliers. With fewer bands
  there are fewer witnesses: on RGB alone our fallback reaches AUC 0.892 against 0.995 on 13 bands (§7).
- **It is the track's reference data** (EuroSAT-MS), and it is free, global, radiometrically calibrated at L1C and
  archived since 2015. Anyone can reproduce our numbers and test with their own tiles.
- **The strongest sensor is the right place to build the recipe.** Only the witness models encode Sentinel-2's
  physics. The attack generators, the two boosters, the conformal calibration and the verdict policy are
  sensor-agnostic code. The seal's design (a hash per band, a Merkle tree over 8×8 blocks) does not depend on the band
  count, but today's code and the input adapter are set to 13 bands. Moving to another sensor is the same five steps on its tiles:

  | Step | What changes for a new sensor |
  |---|---|
  | 1. Read the sensor | band list, pixel size per band, noise level, atmosphere bands if any |
  | 2. Re-fit the witnesses | band-from-band regressions and resolution limits learnt from its clean tiles; witnesses whose bands do not exist are dropped |
  | 3. Forge | our attack code unchanged (splice, copy-move, resample, LaMa / diffusion fills, laundering, evasion) |
  | 4. Train | pixel and tile boosters on disjoint tiles, as in §5 |
  | 5. Calibrate | conformal thresholds per land-cover class on its clean tiles, as in §5 |

  A sensor with fewer bands is a subset of this problem, so going down from Sentinel-2 (to Landsat 8/9, PlanetScope,
  or RGB) removes witnesses; it does not need new ones. **Not measured on another satellite yet.**

The trained model, however, is Sentinel-2 L1C only. A tester must use 13-band L1C tiles (§8.1): an L2A product (12
bands, no B10) is rejected, and imagery from another satellite carries different physics, so the model's verdict on it
would mean nothing even if the band count matched.

---

## 2. Data, splits and the standard scenario

**Data.** EuroSAT-MS, 21,600 tiles, 13 bands in L1C digital numbers (DN). The band order was checked against the
pixels, not taken from metadata. B10 (cirrus) is by far the darkest band at ground level, and the 60 m bands are the
least sharp (`tools/check_band_order.py`).

**Splits** (`tw/splits.py`, written once with seed 2026, disjoint, drawn per class). Sizes are from
`outputs_p2b/splits.json`.

| Split | Tiles | Use |
|---|---|---|
| bench | 400 | The 400 Phase 1 test sources. Frozen benchmark, never trained on |
| final | 2,161 | 10 % of each class, **sealed**. Opened once, after the feature freeze |
| attacker | 1,000 | Donor tiles and the attacker's spectral-lift regression. The defender never trains on them |
| calib | 2,000 | 200 clean tiles per class for the conformal thresholds |
| train | 16,039 | Everything the detector is trained on |

**Standard scenario.** The brief asks for detection of "a resampled/spliced image, a copy-move alteration, and a
generated/inpainted region", after clean patches have been authenticated. Our attack families map onto it as follows
(`tw/attacks.py`, `tw/genfill.py`, `tools/kaggle_sd.py`).

| Brief | Our families | Median edited area, frozen benchmark |
|---|---|---|
| Resampled / spliced | `splice`, `resample_splice` (donor rescaled ×0.6–1.6 and rotated ±30°), `smooth_splice` (aligned to the 60 m grid, feathered seam), `rgb_only` (visible bands only), `spectral_lift` (RGB edited, other 10 bands predicted by a regression trained on real data) | 282–450 px |
| Copy-move | `copy_move` (all 13 bands, mirrored 30 % of the time) | 255 px |
| Generated / inpainted | `inpaint` (OpenCV Telea/NS per band), `generate` (a texture-matched classical stand-in), **LaMa** and **Stable Diffusion 1.5 inpainting**, each either on RGB with the other 10 bands regressed (`*_rgb`) or on all 13 bands as 5 band triplets (`*_all`) | 364–379 px |
| Authenticate clean patches | Provenance path (§3) plus false alarms on clean tiles (§6.5) | — |

*Source: `report_v2/measured/mask_sizes.json`, extracted read-only from `D:/tw_data/bench/bench/*meta.npz`. A
64×64 tile has 4,096 px.*

The `generate` family, LaMa and Stable Diffusion fills are AI-style fills. Stable Diffusion was **never used to
train** the deployed model (`outputs_p2c/train.json` lists only `pre:genfill_lama_all`), so it is our unseen-generator
test.

---

## 3. Platform, architecture and trust anchor

![Architecture](fig/fig6_architecture.png)

*Figure 1. Two paths, one verdict. Drawn from the code: `tw/batch.py::analyse_file`, `tw/provenance.py`,
`tw/c2pa_seal.py`, `tw/fusion.py`.*

### 3.1 Input adapter (Delivery)

`tw/io.py` decides the file type from the file's first bytes, not its extension. It accepts `.npy`, 13-band
GeoTIFF/TIFF, PNG and JPEG. It returns a 13-band array, an RGB image, or a **named rejection**: `NOT_FOUND`,
`EMPTY_FILE`, `TOO_LARGE` (over 256 MiB), `UNKNOWN_FORMAT`, `DECODE_FAILED`, `UNSUPPORTED_BANDS` or
`TOO_MANY_PIXELS` (side over 4,096). Before any model sees the pixel values, `validate_tile` rejects NaN/Inf, fractional DN
(which would be silently truncated before hashing), values outside 0–30,000 and object arrays. Files larger than
64×64 are analysed in overlapping 64×64 windows, and the file score is the worst window.

### 3.2 Signed manifest (`tw/provenance.py`)

The manifest (`schema tw.manifest/1`) holds:

- the **claim**: source, acquisition time, tile id, geography, processing steps;
- a SHA-256 hash of the content and of each band;
- per band, a **Merkle root over 8×8 blocks** plus the packed 64-bit leaves. These localise a change; integrity
  itself rests on the full band hashes;
- a **robust fingerprint**: the mean of each 8×8 block in each band. Benign requantization or lossless re-encoding
  stays within ±(0.2 % + 2 DN) and reads as PROCESSED. An edit beyond that reads as TAMPERED;
- the forensic score at signing time;
- a link to the previous manifest (processing log).

The canonical JSON is signed with **Ed25519**. Verification order: input checks → manifest schema and algorithm (no
`alg=none` downgrade) → signer in the trust list and not revoked → signature → content hash. If the content hash
fails, the result names which bands and which 8×8 blocks changed, then the fingerprint decides PROCESSED or TAMPERED.

### 3.3 Official C2PA packaging and trusted time (`tw/c2pa_seal.py`)

The envelope travels as a custom assertion, `org.thirteenwitnesses.seal`, inside a **C2PA manifest embedded in the
GeoTIFF**. The file is signed with `c2pa-python` using **ES256** under a local test root CA. Each file carries an
**RFC 3161 timestamp** from a public timestamp authority (default `timestamp.digicert.com`). The two signatures have
different jobs:

- **C2PA** binds the whole file (data hash), names the signer by certificate, and proves *when* the file was signed.
- **Our envelope** says *where* the pixels changed, whether a change was benign, and whether the tile was already
  claimed.

The trusted timestamp closes a gap that the kill-chain simulation exposed. Without trusted time, revoking a stolen key
also voids every honest tile that key signed earlier. With it, a tile whose timestamp predates the revocation (by at
least 60 s of allowed clock skew) stays valid with the reason `SIGNED_BEFORE_REVOCATION`. A tile signed after the
revocation, or signed offline without a timestamp by a revoked key, is rejected (self-test cases 47–49). If the
timestamp server cannot be reached, the tile is still signed, without a timestamp, and the strict rule applies.

The PKI is a test PKI, generated locally. A real deployment would use the data provider's CA.

### 3.4 Trust anchor, ledger and revocation

- **Trust anchor.** This is a software-emulated anchor, which the rules allow ("a software or emulated trust anchor
  and local laptop execution are valid"). The Ed25519 key is PKCS#8 encrypted with a passphrase (scrypt/AES), and so
  is the ES256 C2PA key. A wrong passphrase is refused (self-test case 18). We did **not** reach the planned
  PKCS#11/SoftHSM non-exportable key (plan item C2); this is listed in §11.
- **Trust list.** Each key has a status of active or revoked, plus the time it was revoked.
- **Replay ledger.** An append-only, hash-chained JSONL file. Each entry stores the manifest id, the content hash, the
  claim time and the fingerprint. It answers three questions: the same envelope again (`REPLAY_MANIFEST`), the same
  pixels re-signed under a new claim (`REPLAY_CONTENT`), and the same scene shifted by a few DN and re-signed
  (`REPLAY_NEAR`). Editing or deleting an entry breaks the chain (case 37). Only INTACT or PROCESSED tiles are
  registered, so a forgery never becomes a reference. Near-duplicate lookup is a linear scan; the planned
  locality-sensitive-hashing index (C3) was not built.

### 3.5 Verdict policy (seal × forensics)

| Seal | Forensic score ≥ 1 % thr. | ≥ 5 % thr. | below | Action |
|---|---|---|---|---|
| REJECTED or REPLAY | REJECTED | REJECTED | REJECTED | quarantine |
| TAMPERED | TAMPERED | TAMPERED | TAMPERED | quarantine; analyst gets the block map and heatmap |
| INTACT | **SUSPECT** (insider) | VERIFIED | VERIFIED | escalate / release |
| PROCESSED | SUSPECT | SUSPECT | PROCESSED | analyst / release with a note |
| NO_MANIFEST | TAMPERED | SUSPECT | UNVERIFIED | quarantine / analyst / hold for a manual check |

*Source: `tw/provenance.py::verdict`. Each verdict is also tagged with the kill-chain stage at which the file was
stopped (`tw/batch.py::kill_chain_stage`).*

---

## 4. Signal / image processing: the six witnesses

Each witness turns a 13-band tile into one or more 64×64 evidence maps (`tw/witnesses.py`), 11 maps in all. Higher
values mean more suspicious.

| Witness | Physical claim | Maps |
|---|---|---|
| **Physics** | Each band can be predicted from the other 12. A ridge regression on linear, log and square features is fitted on clean pixels from the defender's own data. A forged spectrum leaves a residual, measured in robust standard deviations | `phys_max`, `phys_rgb`, `phys_coarse` |
| **Resolution** (grid) | The 20 m and 60 m bands were upsampled and cannot hold a 10 m-sharp edge. The witness compares the Laplacian energy of the coarse bands with that of the fine bands, normalised per band | `res60`, `res20`, `res60_abs`, `res20_abs` |
| **Atmosphere** | B1 (aerosol), B9 (water vapour) and B10 (cirrus) image the air. Ground texture leaking into them, measured as the local correlation of their high-pass with B4, is a forger's blind spot | `atmo_leak` |
| **Noise** | Sensor noise is stationary across a tile. The witness compares local median-filter residuals on the 10 m bands with the tile's median | `noise_dev` |
| **Clone** | No 13-band 5×5 patch should reappear elsewhere in the tile. A random projection of each 325-value patch is matched against every non-local patch at least 6 px away | `clone` |
| **Spectral** | Foreign material is an outlier among the tile's own spectra. The witness takes the Mahalanobis distance to the tile's median spectrum | `spec_out` |

**Why 13 bands matter.** In Phase 1 we ran an ablation (`outputs/results.json`, Phase 1 model, 400 test sources). No
single witness reaches the full model's AUC of 0.977; the best alone, resolution, reaches 0.911. Removing the
resolution witness costs the most (AUC 0.912), and removing the atmosphere witness costs the most on held-out families
(0.905 versus 0.943). Baselines on the same cases: ELA on RGB (Forensically-style) 0.576, an isolation forest on band
statistics (PyOD-style) 0.534, and an RGB-only learner with the same booster 0.710. This ablation was **not re-run on
the Phase 2 models**; re-running it and the leave-one-family-out test on p2e is future work (§11).

---

## 5. AI / statistical detection

### 5.1 Model

`tw/fusion.py`, trained by `tw/train2.py`:

1. **Pixel booster.** A `HistGradientBoostingClassifier` (200 iterations, 31 leaves) over 33 per-pixel features: each
   of the 11 maps raw, smoothed 9×9, and divided by the tile median. It outputs the **heatmap**, the "where".
2. **Tile booster.** A second booster (400 iterations, 15 leaves, L2 regularisation 1.0) over 5 percentiles/ratios
   of each map plus 3 heatmap statistics. It outputs the **tile score**, the "whether". It is trained on source tiles
   **disjoint** from the pixel stage's, so there is no stacking leak. Classes are balanced by weight.
3. **Land-cover model.** A booster on band means, spreads and textures predicts one of the 10 classes. Its accuracy
   on the calibration split is 0.9115 (`outputs_p2c/train.json`). It only selects a threshold.
4. **Conformal thresholds.** Split-conformal quantiles of clean calibration scores at α = 5 % and 1 %, computed both
   globally and per predicted class (Mondrian). The deployed policy, **"max"**, uses max(class threshold, global
   threshold): a class may raise its bar but never lower it. A tile that is blurred or recompressed and then misread
   as a low-threshold class (Forest's 5 % threshold is 0.043) therefore cannot fall below the global bar.

### 5.2 Training data and model generations

Negatives include 2 **laundered** copies of each clean source (blur, noise, requantization or resampling at random
strength), so benign processing is not learnt as forgery. 30 % of the forgeries are laundered too, so blurring alone
does not hide one.

| Model | Pixel / tile sources | Tile rows | Families | Pre-generated AI fills | Train time | Size |
|---|---|---|---|---|---|---|
| p2a, Phase 1 recipe re-run | 250 / 250 tiles from a 5,400-tile pool | 1,250 | 4 training families (Phase 1) | none | 351 s | 1.4 MB |
| p2b | 1,500 / 4,000 | 44,000 | all 8 | none | 9,118 s | 5,874 KB |
| p2c (deployed until 9 Dec) | 1,500 / 4,000 | 45,000 | all 8 | 2,000 LaMa all-band fills | 3,780 s (laptop) | 5,723 KB |
| p2d | 3,000 / 8,000 | 90,000 | all 8 | 2,000 LaMa + 2,000 Stable Diffusion | 589 s (Kaggle CPU) | 5,907 KB |
| **p2e (deployed)** | 3,000 / 8,000 | 90,500 | all 8, 30 % small, 30 % evasion post-processed | 2,000 LaMa all-band + 3,000 varied-mask LaMa, weight 2 | 371 s (Kaggle CPU) | 5,907 KB |
| p2f | 3,000 / 8,000 | 98,500 | as p2e, plus 1 clean tile per source passed through the forger's whole-tile knobs (launder, requantize) as a negative | as p2e | 7,560 s (laptop, 6 workers) | 5,907 KB |

*Sources: `outputs_p2a_run.log`, `outputs_p2b/train.json`, `outputs_p2c/train.json`, `outputs_p2d/train.json`,
`outputs_p2e/train.json` and `outputs_p2e/run.log`, `outputs_p2f/train.json` and `outputs_p2f_local.log`.*

**Why p2c and not p2d.** p2d was trained on twice the data and on Stable Diffusion fills. It cut clean false alarms
(2.5 % against 2.75 %) but caught fewer all-band AI fills: LaMa 79.0 % against 83.5 %, SD 90.2 % against 93.2 % (§6.3).
It also loads more slowly (11.8 s against 2.67 s, `outputs_p2d/service_latency.json`). And once p2d has seen SD, SD
is no longer an unseen-generator test for it. We kept p2c deployed at that point.

**Why p2e is deployed, and not p2c or p2f.** All three were compared on identical frozen-benchmark cases and on the same
280 score-guided evasion cases (§6.3, §6.8):

| | p2c | **p2e** | p2f |
|---|---|---|---|
| False alarms, clean tiles (5 % / 1 % thr.) | 2.75 % / 0.0 % | 3.0 % / 0.75 % | 2.75 % / 0.25 % |
| False alarms, requantized clean tiles | 5.0 % | 11.7 % | 6.2 % |
| Small forgeries caught | 66.7 % | **75.3 %** | 75.2 % |
| AI fills caught (4 sets) | 94.2 % | **95.6 %** | 94.1 % |
| Evaded within 10 / 200 score-guided queries | 70.0 % / 93.9 % | **23.9 % / 67.5 %** | 47.1 % / 79.6 % |

p2e is the most robust model on every axis we attack it on. Its clean false-alarm rate is not distinguishable from
p2c's (p = 1). Its one regression is on authentic tiles that were coarsely requantized. p2f was trained to remove that
regression and did, but it learnt "whole-tile requantization or laundering means authentic", which a forger can apply on
purpose: score-guided evasion within 10 queries doubled against p2e (67 cases only p2f lets through, 2 only p2e,
p < 10⁻¹⁶). We judged that trade not worth it. A requantized sealed tile also no longer matches its seal, so the
provenance path covers part of the residual false-alarm risk. The switch was made on 9 December, after the feature
freeze and before the sealed split is opened; no threshold was tuned on the benchmark.

---

## 6. Adversarial validation and response

### 6.1 Protocol: the frozen benchmark

`tw/bench.py build` forges the benchmark **once** (seed 7) and scores every model on exactly the same cases.

- 400 benchmark sources × (1 clean + 8 classical families) = **3,600 main cases**.
- The first 80 sources also go through every laundering operation at 3 strengths (blur σ 0.5/0.8/1.2; noise
  2/5/10 % of band SD; requantization step 16/64/128 DN; resample ×0.9/0.75/0.5). Each is applied to the clean tile
  and to one forgery: **1,920 laundering cases**. Total: **5,520**.
- Generative families are added as separate case files on the same 400 sources: `lama_rgb`, `lama_all`, `sd_rgb`,
  `sd_all` (400 each, so 7,120 cases with all four).
- Donors and the spectral-lift regression come from the **attacker** split only. Forgeries are saved as plausible
  integer DN (`tw/work.py::as_dn`).
- `tools/small_bench.py check` re-forges a random sample and must match bit for bit.
- Confidence intervals come from a bootstrap over **source tiles** (300 resamples), so a source and its forgeries
  move together.

### 6.2 Results per attack family (model p2c)

*The per-family breakdowns in §6.2 and §6.4–§6.6 were measured on p2c, deployed until 9 December. The deployed model
p2e is compared with p2c on the same cases in §6.3, §6.7 and §6.8.*

| Family | AUC | Caught at 1 % thr. | Caught at 5 % thr. | Pixel IoU | Pixel F1 | Phase 1 recipe (p2a): caught at 5 % |
|---|---|---|---|---|---|---|
| splice | 1.0000 | 99.5 % | 99.8 % | 0.532 | 0.676 | 100 % |
| resample_splice | 1.0000 | 100 % | 100 % | 0.541 | 0.686 | 100 % |
| copy_move | 0.9979 | 93.8 % | 98.5 % | 0.331 | 0.490 | 95.3 % |
| inpaint | 0.9979 | 79.0 % | 97.5 % | 0.674 | 0.795 | 97.3 % |
| generate | 0.9978 | 85.8 % | 98.0 % | 0.673 | 0.794 | 30.0 % |
| rgb_only | 0.9793 | 67.2 % | 87.7 % | 0.596 | 0.719 | 85.0 % |
| spectral_lift | 1.0000 | 100 % | 100 % | 0.594 | 0.731 | 100 % |
| smooth_splice | 0.9993 | 92.7 % | 99.0 % | 0.482 | 0.634 | 99.3 % |
| lama_rgb | 1.0000 | 99.5 % | 100 % | 0.528 | 0.678 | 100 % |
| **lama_all** | **0.9793** | **46.8 %** | **83.5 %** | 0.668 | 0.784 | 23.8 % |
| sd_rgb (unseen generator) | 1.0000 | 100 % | 100 % | 0.534 | 0.682 | 100 % |
| **sd_all (unseen generator)** | **0.9904** | **38.0 %** | **93.2 %** | 0.628 | 0.761 | 51.2 % |
| Clean tiles: false alarms | — | **0.0 %** | **2.75 %** | — | — | 0.5 % / 2.75 % |

*Source: `outputs_bench/p2c_all/bench.json` (`per_class_thresholds`, the deployed "max" policy) and
`outputs_bench/p2a_all/bench.json` (`global`; p2a has no per-class thresholds). Pixel IoU/F1 compare the heatmap
thresholded at 0.5 with the true mask.*

![TPR at 5 %](fig/fig1_tpr5_generations.png)

*Figure 2. Share of forgeries caught at the deployed 5 % threshold, for three model generations on identical cases.
Source: `outputs_bench/{p2a_all,p2c_all,p2d_all}/bench.json`.*

How to read this table:

- **Attacks on RGB alone are easy.** Every fill applied to RGB with the other bands regressed (`lama_rgb`, `sd_rgb`,
  `spectral_lift`) is caught at 100 %. This is the thesis: a forger who works in RGB has to invent ten bands, and the
  physics witness sees the invention.
- **AI fills on all 13 bands are the hard case.** At the strict 1 % threshold only 38–47 % are caught. At 5 % we catch
  83.5 % (LaMa) and 93.2 % (SD). Phase 2 more than tripled LaMa all-band detection at 5 % (23.8 % → 83.5 %).
- **Copy-move is detected but poorly localised** (IoU 0.33). The source and target regions are identical, so the clone
  map lights up both.
- `rgb_only` is the weakest classical family at 1 % (67 %). An RGB-only paste from a similar donor leaves small
  residuals.

![ROC](fig/fig2_roc_p2c.png)

*Figure 3. ROC of p2c, all clean benchmark tiles against each group. The ROC uses the raw score, so its operating
points differ slightly from the per-class thresholded rates in the table. Source: `outputs_bench/p2c_all/scores.npz`.*

### 6.3 Model generations on the same cases

| Model | Overall AUC, 8 classical (95 % CI) | Standard AUC | FAR at 5 % thr. (95 % CI) | FAR at 1 % | LaMa-all caught at 5 % | SD-all caught at 5 % |
|---|---|---|---|---|---|---|
| Phase 1 report (original run) | 0.977 (0.972–0.981) | 0.972 | 3.0 % (1.4–4.8 %) | 0.75 % | — | — |
| p2a, Phase 1 recipe, frozen benchmark | 0.9766 (0.9700–0.9818) | 0.9704 | 2.75 % (1.37–4.38 %) | 0.5 % | 23.8 % | 51.2 % |
| p2b | 0.9966 (0.9952–0.9978) | 0.9990 | 3.75 % (2.25–5.75 %) | 0.5 % | 38.5 % | — |
| p2c (deployed until 9 Dec) | 0.9965 (0.9949–0.9976) | 0.9987 | 2.75 % (1.25–4.5 %) | 0.0 % | 83.5 % | 93.2 % |
| p2d | 0.9968 (0.9954–0.9979) | 0.9990 | 2.5 % (1.0–4.25 %) | 0.0 % | 79.0 % | 90.2 % |
| **p2e (adversarial + small, deployed)** | **0.9950 (0.9933–0.9965)** | **0.9987** | **3.0 % (1.5–4.75 %)** | **0.75 %** | **85.5 %** | **97.0 %** |
| p2f (p2e + post-processed clean negatives) | 0.9953 (0.9936–0.9967) | 0.9988 | 2.75 % (1.5–4.5 %) | 0.25 % | 82.3 % | 94.0 % |

*Sources: `outputs/results.json` (Phase 1); `outputs_bench/p2a/bench.json`; `outputs_bench/p2b/bench.json` and
`p2b_gen` (p2b was not scored on `sd_all`); `outputs_bench/p2c/bench.json` and `p2c_all`; `outputs_bench/p2d/bench.json`
and `p2d_all`; p2e: `report_v2/measured/p2e_vs_p2c.json`; p2f: `report_v2/measured/p2f_compare.json`; both computed from `outputs_bench/p2e_full/scores.npz` with the
same definitions as `tw/bench.py` (the same script reproduces the p2c row exactly from `outputs_bench/p2c_full`).
p2a uses the global threshold, p2b–p2f the "max" policy. The Phase 1 figure is on the same 400 sources but a different
forging run.*

**p2c against p2e, paired on identical cases** (deployed 5 % thresholds; exact McNemar test on the cases only one
model catches; `report_v2/measured/p2e_vs_p2c.json`):

| Cases | n | p2c | p2e | Only p2e / only p2c catches | p |
|---|---|---|---|---|---|
| Clean tiles (false alarms) | 400 | 2.75 % | 3.0 % | 4 / 3 | 1.0 |
| 8 classical families, normal size | 3,200 | — | — | see AUC above | — |
| AI fills, normal size (4 sets) | 1,600 | 94.2 % | 95.6 % | 38 / 15 | 0.002 |
| Small forgeries (9 small sets) | 3,600 | 66.7 % | **75.3 %** | 342 / 31 | < 10⁻⁶⁰ |
| `lama_all_small` | 400 | 13.5 % | **31.2 %** | 74 / 3 | < 10⁻¹⁷ |
| Laundered **clean** tiles, requantization | 240 | 5.0 % | **11.7 %** | 20 / 4 | 0.002 |
| Laundered forged tiles, resampling | 240 | 69.6 % | 64.2 % | 3 / 16 | 0.004 |
| Laundered forged tiles, noise | 240 | 72.9 % | 77.9 % | 14 / 2 | 0.004 |

What p2e changed:
- **Small edits and AI fills improved, with certainty.** At the strict 1 % threshold, SD all-band fills caught went
  from 38.0 % to 72.3 %.
- **Clean false alarms did not change** (3.0 % against 2.75 %, p = 1), and the 8-family AUC is the same within its
  confidence interval.
- **One regression:** requantized authentic tiles trip the alarm twice as often (11.7 % against 5.0 %). Cause: the
  adversarial forger's "requantize the whole tile" knob was only ever applied to forgeries, so the model learnt it as
  a forgery cue. A follow-up model p2f applies the same whole-tile knobs to clean training tiles
  (`tw/train2.py --clean-post`, `tw/work.py` "clean~p").

**p2f against p2e and p2c, paired on identical cases** (deployed 5 % thresholds unless stated; exact McNemar test;
`report_v2/measured/p2f_compare.json`):

| Cases | n | p2c | p2e | p2f | p2f vs p2e: only p2f / only p2e, p | p2f vs p2c: only p2f / only p2c, p |
|---|---|---|---|---|---|---|
| Clean tiles (false alarms) | 400 | 2.75 % | 3.0 % | **2.75 %** | 1 / 2, p = 1.0 | 4 / 4, p = 1.0 |
| Clean tiles at the 1 % threshold | 400 | 0.0 % | 0.75 % | 0.25 % | | |
| Laundered **clean**, requantization | 240 | 5.0 % | 11.7 % | **6.2 %** | 4 / 17, p = 0.007 | 8 / 5, p = 0.58 |
| Laundered clean, all 4 operations | 960 | 2.8 % | 5.0 % | 3.3 % | 6 / 22, p = 0.004 | 16 / 11, p = 0.44 |
| 8 classical families, normal size | 3,200 | 97.6 % | 97.6 % | 97.7 % | 10 / 7, p = 0.63 | 22 / 18, p = 0.64 |
| Small forgeries (9 small sets) | 3,600 | 66.7 % | 75.3 % | **75.2 %** | 55 / 58, p = 0.85 | 345 / 37, p < 10⁻⁶⁰ |
| `lama_all_small` | 400 | 13.5 % | 31.2 % | 30.7 % | 17 / 19, p = 0.87 | 75 / 6, p < 10⁻¹⁵ |
| AI fills, normal size (4 sets) | 1,600 | 94.2 % | **95.6 %** | 94.1 % | 9 / 34, p = 0.0002 | 27 / 29, p = 0.89 |
| AI fills at the 1 % threshold | 1,600 | 71.1 % | 81.6 % | 76.8 % | | |
| Laundered forged, all 4 operations | 960 | 68.9 % | 69.8 % | 67.4 % | 16 / 39, p = 0.003 | 23 / 37, p = 0.09 |

What p2f changed:
- **The requantization regression is gone**: 6.2 % false alarms on requantized clean tiles, not distinguishable from
  p2c's 5.0 %. At the strict 1 % threshold, clean false alarms are 0.25 % (1 tile in 400).
- **The small-forgery gain is kept**: 75.2 % against 66.7 % for p2c, same as p2e.
- **The price** is part of p2e's AI-fill gain: p2f is back to p2c's level at 5 % (94.1 % against 94.2 %), still better
  at the 1 % threshold (76.8 % against 71.1 %), and catches 2.4 points fewer laundered forgeries than p2e.
- **And it is much easier to evade with score feedback** (§6.8), which is why p2e, not p2f, is deployed (§5.2).

### 6.4 Generative fills in detail

- **LaMa** (ONNX). Used in training for p2c, so it is a *seen* generator. 2,000 training fills took 4,495 s to
  generate (`genfill_train_lama_all.log`).
- **Stable Diffusion 1.5 inpainting.** 20 steps, guidance 7.5, generated on Kaggle (2×T4) because the local GTX 1650
  returned empty images in fp16. Only the stretched RGB view, the mask, the prompt and the seed leave the laptop: no
  13-band data and no keys (`tools/kaggle_sd.py`). **Never trained on by p2c or p2e.** p2c catches 93.2 % of
  SD all-band fills at 5 %, more than it catches of LaMa, the generator it was trained on (83.5 %). The physical
  witnesses generalise across generators better than the generator-specific training does. The deployed p2e catches
97.0 % of SD all-band fills and 85.5 % of LaMa (§6.3).
- The original Phase 1 classical stand-in, `generate`, went from 30 % to 98 % caught at 5 %.

### 6.5 False alarms (second tie-break)

| Land-cover class | Phase 1 recipe p2a (global thr.) | p2c (deployed, "max") |
|---|---|---|
| AnnualCrop | 10.6 % | 2.1 % |
| Forest | 0.0 % | 0.0 % |
| HerbaceousVegetation | 0.0 % | 0.0 % |
| Highway | 2.7 % | **10.8 %** |
| Industrial | 2.8 % | 5.6 % |
| Pasture | 0.0 % | 0.0 % |
| PermanentCrop | 2.8 % | 0.0 % |
| Residential | 1.9 % | 1.9 % |
| River | 5.9 % | 5.9 % |
| SeaLake | 0.0 % | 2.2 % |
| **All clean tiles** | **2.75 %** | **2.75 %** |

*Source: `outputs_bench/p2a_all/bench.json` and `outputs_bench/p2c_all/bench.json`, `fpr5_per_class`. Each class has
about 40 clean benchmark tiles, so one tile is 2–3 points: per-class rates are noisy.*

![False alarms per class](fig/fig4_fpr_per_class.png)

*Figure 4. False alarms per land-cover class at the 5 % threshold.*

**Threshold policy.** Measured on saved scores, without re-scoring:

| Policy (p2c) | FAR, clean | Caught, forged | FAR, laundered clean | Caught, laundered forged | Worst class FAR | Worst laundering FAR |
|---|---|---|---|---|---|---|
| global | 3.25 % | 98.2 % | 4.5 % | 73.1 % | 10.8 % | 11.3 % (requant@64) |
| class (Mondrian) | 3.25 % | 97.8 % | **14.9 %** | 75.4 % | 10.8 % | **41.3 %** (requant@64) |
| **max (deployed)** | **2.75 %** | 97.6 % | **2.8 %** | 68.9 % | 10.8 % | 11.3 % (requant@64) |

*Source: `outputs_bench/p2c/policy.json` (`tools/threshold_policy.py`).*

The pure per-class policy looks fine on clean tiles but **fails badly on laundered clean tiles**: 41 % false alarms
after requantization at 64 DN. Coarse requantization makes tiles look like a low-threshold class. The "max" policy
keeps laundered false alarms at 2.8 % for 0.6 points of detection, and we deploy it. The **highest per-class rate is
Highway at 10.8 %**, about twice the 5 % target. We report it rather than tune it away on the benchmark.

### 6.6 Laundering

![Laundering](fig/fig3_laundering.png)

*Figure 5. Laundered forged tiles against laundered clean tiles. Top row: AUC. Bottom row: false alarms on laundered
clean tiles at the 5 % threshold. Source: `outputs_bench/{p2a_all,p2c_all}/bench.json`, `laundering`.*

| Operation @ strength | p2c AUC | p2c caught at 5 % | p2c FAR at 5 % | p2a AUC | p2a FAR at 5 % |
|---|---|---|---|---|---|
| blur σ 0.5 / 0.8 / 1.2 | 0.988 / 0.930 / 0.820 | 87.5 / 63.7 / 55.0 % | 2.5 / 2.5 / 2.5 % | 0.899 / 0.812 / 0.738 | 6.2 / 8.7 / 20.0 % |
| noise 2 / 5 / 10 % | 0.990 / 0.963 / 0.915 | 81.2 / 70.0 / 67.5 % | 1.3 / 1.3 / 2.5 % | 0.928 / 0.874 / 0.826 | 3.7 / 1.3 / 2.5 % |
| requant 16 / 64 / 128 DN | 0.969 / 0.871 / 0.838 | 78.7 / 60.0 / 53.7 % | 2.5 / **11.3** / 1.3 % | 0.868 / 0.691 / 0.597 | 2.5 / 41.2 / **90.0** % |
| resample ×0.9 / 0.75 / 0.5 | 0.958 / 0.939 / 0.888 | 77.5 / 73.8 / 57.5 % | 2.5 / 1.3 / 2.5 % | 0.842 / 0.836 / 0.770 | 8.7 / 8.7 / 12.5 % |

*Source: same files. 80 laundered clean and 80 laundered forged tiles per row.*

Training on laundered negatives removed the Phase 1 failure in which benign processing raised alarms: requant@128
went from 90 % false alarms to 1.3 %. **Detection after strong laundering is still only 54–60 %.** A forger who
accepts a visibly degraded tile escapes about 4 times in 10. Under the threat model, the defence for that case is the
provenance path: a laundered tile no longer matches its seal, and an unsigned, degraded tile is UNVERIFIED and held,
not accepted.

### 6.7 Small forgeries

The benchmark regions are 255–450 px. The plan noted that a paste under 12 px could pass the forensic-only path
(plan item A7). Small-region test sets are now **built** on the same 400 sources:

| Set | Cases | Median edited area (p10–p90) |
|---|---|---|
| `small_classical`: 8 families, region scaled to 25–60 % | 3,200 | 24–84 px depending on family (19–182 px) |
| `genfill_lama_all_small`: blobs 4–12 px across | 400 | 73 px (35–137) |
| `genfill_sd_all_small` | 400 | 69 px (35–135) |

*Source: `report_v2/measured/mask_sizes.json`.*

Results of the 13-band detector (deployed 5 % threshold; in brackets: the same family at normal size):

| Small set | p2c caught | p2e caught | p2e AUC | p2f caught | p2f AUC |
|---|---|---|---|---|---|
| splice_small | 97.0 % (99.8 %) | 99.8 % | 0.9993 | 99.8 % | 0.9991 |
| resample_splice_small | 97.8 % (100 %) | 99.8 % | 0.9999 | 100 % | 1.0000 |
| spectral_lift_small | 98.3 % (100 %) | 100 % | 1.0000 | 100 % | 1.0000 |
| smooth_splice_small | 90.7 % (99.0 %) | 97.8 % | 0.9977 | 97.2 % | 0.9976 |
| copy_move_small | 79.0 % (98.5 %) | 89.7 % | 0.9781 | 88.8 % | 0.9810 |
| rgb_only_small | 41.2 % (87.7 %) | 58.5 % | 0.8731 | 58.8 % | 0.8742 |
| inpaint_small | 40.5 % (97.5 %) | 52.2 % | 0.8877 | 51.5 % | 0.8916 |
| generate_small | 42.2 % (98.0 %) | 49.0 % | 0.8676 | 50.5 % | 0.8778 |
| **lama_all_small** | **13.5 %** (83.5 %) | **31.2 %** | 0.7929 | **30.7 %** | 0.7974 |
| **sd_all_small** | **33.8 %** (93.2 %) | **58.3 %** | 0.9129 | — | — |

*Source: `report_v2/measured/p2e_vs_p2c.json` and `p2f_compare.json` (from `outputs_bench/{p2c,p2e,p2f}_full/scores.npz`);
`sd_all_small`: `outputs_bench/{p2c,p2e}_genfill_sd_all_small/summary.json` (`tools/score_extra.py`, AUC against the same
400 clean tiles; the script reproduces the `lama_all_small` p2e figures exactly). p2e against p2c on `sd_all_small`,
paired: 102 caught only by p2e, 4 only by p2c (p < 10⁻²⁴).*

Reading it honestly:
- Small **pastes** (splice, resampled splice, spectral lift) stay almost fully detected: the pasted pixels come from
  another scene, and the physics witnesses see them even over 20–80 px.
- Small **in-scene synthesis** (inpaint, generate, RGB-only and, worst, LaMa on all bands) is where the detector
  fails. A 4–12 px LaMa blob on all 13 bands is caught 1 time in 3, even after adversarial training (p2e and p2f
alike). A Stable Diffusion blob of the same size is caught more often (58 % by p2e, against 34 % by p2c), although p2e
never saw SD in training. Below roughly
  100 px of synthesized content, the forensic path alone is not a reliable defence.
- That is the case the provenance path exists for: any edit of a sealed tile, even one pixel, changes its block hash.

**Detection vs region size (p2e).** All 8,400 benchmark forgeries of every family (normal and small sets), grouped by
the area actually edited:

| Edited area | ≈ side | Cases | Caught at 5 % | Caught at 1 % |
|---|---|---|---|---|
| < 16 px | < 4 px | 96 | 30.2 % | 24.0 % |
| 16–35 px | 4–6 px | 730 | 76.6 % | 65.2 % |
| 36–63 px | 6–8 px | 961 | 65.8 % | 52.0 % |
| 64–143 px | 8–12 px | 1,475 | 80.7 % | 64.5 % |
| 144–255 px | 12–16 px | 1,288 | 93.9 % | 81.2 % |
| 256–575 px | 16–24 px | 3,027 | 97.0 % | 88.3 % |
| ≥ 576 px | ≥ 24 px | 823 | 98.5 % | 93.6 % |

*Source: `report_v2/measured/region_size_p2e.json` (`region_size.py`, from `outputs_bench/p2e_full/scores.npz` and the
benchmark masks).* The smallest reliable size on the forensic path alone is about **12×12 px (144 px)** for ≥ 90 %
caught, and about 8×8 px for ≥ 80 %. The bins mix families (the 16–35 px bin is mostly small pastes, which are easy),
so the curve is not perfectly monotonic.

### 6.8 Black-box evasion: an attacker who can query our score

`tools/evasion.py` assumes a stronger attacker than a real one. The attacker:

- knows the **exact** score and threshold of the deployed model;
- has a budget of 10–200 queries;
- searches 6 post-processing knobs: seam feathering, blur inside the region, matched noise, matching each band's
  region mean and SD to the surroundings, light laundering of the whole tile, and DN requantization.

The constraint is that at least 50 % of the original edit survives inside the region (L2 projection). The search is
20 % random draws followed by (1+1) Gaussian steps. A case counts as evaded when the score falls below the 5 % "max"
threshold.

**First smoke test** (p2c, **1 case per family, budget 10**, `outputs_bench/p2c_evasion_smoke/evasion.json`):

| Family | Evaded within 10 queries | First success at query | Best score / threshold |
|---|---|---|---|
| splice | yes | 1 | 0.335 |
| copy_move | yes | 3 | 0.124 |
| inpaint | yes | 1 | 0.016 |
| smooth_splice | yes | 1 | 0.398 |
| spectral_lift | **no** | — | 2.644 |
| lama_all | yes | 2 | 0.006 |
| sd_all | yes | 1 | 0.160 |
| **All** | **6 / 7** | | |

*Source: `outputs_bench/p2c_evasion_smoke/evasion.json` and `evasion_cases.json`.*

This is 7 cases, too few for a rate. But the direction is clear, and it is the most important weakness in this
report: **post-processing chosen with score feedback defeats the current tile booster quickly.** The knobs that won
were mostly noise, laundering and region matching (mean winning settings: noise 0.54, launder 0.59, match 0.43).
Spectral lift resisted: it stays physically inconsistent across bands, whatever the post-processing.

Our response, in order:

1. **Adversarial training.** p2e adds 30 % evasion-post-processed forgeries (`~e`, the same knob space with random
   settings that keep at least half the edit) and 30 % small forgeries (`tools/kaggle_p2e.py`). On the frozen
   benchmark it catches more small and AI-filled forgeries at the same clean false-alarm rate, but raised false alarms
   on requantized clean tiles. p2f removed that regression but was much easier to evade, so p2e is deployed (§5.2).
2. **Full evasion test** on p2c, p2e and p2f: 40 cases per family, 7 families (280 cases), budgets 10/25/50/100/200,
   the same cases and the same attacker seed for all three models (`outputs_bench/{p2c,p2e,p2f}_evasion/`; about
   6,100 s of laptop CPU per model).

   Share of the 280 forgeries evaded:

   | Queries | p2c | **p2e (deployed)** | p2f |
   |---|---|---|---|
   | 0 (no search) | 5.0 % | 3.6 % | 4.3 % |
   | 10 | 70.0 % | **23.9 %** | 47.1 % |
   | 25 | 77.1 % | **31.4 %** | 55.4 % |
   | 50 | 86.1 % | **44.6 %** | 66.4 % |
   | 100 | 91.8 % | **59.6 %** | 77.1 % |
   | 200 | 93.9 % | **67.5 %** | 79.6 % |

   Per family, evaded within 10 / within 200 queries:

   | Family | p2c | **p2e** | p2f |
   |---|---|---|---|
   | splice | 45 / 80 % | **12.5 / 37.5 %** | 20 / 52.5 % |
   | copy_move | 77.5 / 97.5 % | **20 / 80 %** | 55 / 90 % |
   | inpaint | 100 / 100 % | **62.5 / 100 %** | 97.5 / 100 % |
   | smooth_splice | 50 / 95 % | **2.5 / 65 %** | 30 / 75 % |
   | spectral_lift | 22.5 / 87.5 % | **5 / 40 %** | 10 / 62.5 % |
   | lama_all | 100 / 100 % | **42.5 / 85 %** | 72.5 / 95 % |
   | sd_all | 95 / 97.5 % | **22.5 / 65 %** | 45 / 82.5 % |

   Paired on the same cases (exact McNemar): within 10 queries, 129 forgeries evade p2c but not p2e and **none** evade
   p2e but not p2c (p < 10⁻³⁸); p2f against p2e: 67 against 2 (p < 10⁻¹⁶).

   Reading it honestly:
   - Adversarial training works: p2e cuts evasion within 10 queries from 70 % to 24 %, and never does worse than p2c
     on any case.
   - It does not make the detector robust. With 200 queries, two forgeries in three still get through. Inpainting is
     still evaded in most cases within 10 queries.
   - p2f shows how fragile this is. Teaching the model that whole-tile requantization and laundering are benign (to
     cut false alarms) gave the attacker a lever: the attacker's mean requantization setting rose from 0.35 (p2e) to
     0.58 (p2f), and evasion doubled.
3. **Operational mitigations** (not implemented yet). Do not show the raw score to submitters: the receiver should return
   only the verdict. Rate-limit and log repeated near-identical submissions; the near-replay fingerprint already links
   them. Hold UNVERIFIED tiles for a manual check instead of accepting them.

The provenance path is not affected by this attack: any post-processing of a signed tile breaks its seal.

### 6.9 Provenance security self-test: 49/49

`tw/selftest.py` → `outputs/security_selftest.md`, run on 3 December 2026. It uses synthetic 13×64×64 uint16 tiles, a
temporary key store and a temporary ledger.

| Group | Cases | Examples (expected → actual) |
|---|---|---|
| Controls (no attack) | 9 | intact → INTACT; ±1 DN requantization and cleared LSB → PROCESSED; lossless re-save and float round-trip → INTACT; authentic tile with a low score → VERIFIED; CLI keygen/sign/verify → VERIFIED |
| Delivery (stage 3) | 22 | stripped manifest; 1-bit signature flip; date swap; edited Merkle leaf; unknown signer; rogue key claiming a trusted id; `alg=none`; malformed JSON/base64; truncated signature; wrong shape or band count; NaN/Inf; fractional DN; out-of-range DN; object array; wrong passphrase; C2PA file re-signed by a rogue CA (`C2PA_UNTRUSTED_SIGNER`); C2PA stripped → NO_MANIFEST |
| Exploitation (stage 4) | 7 | single-pixel edit localised to block (4,2), band B4; 16×16 splice localised to 4 blocks; band reorder; manifest of tile A on tile B; unsigned tile with a high score → TAMPERED; splice inside a C2PA-signed GeoTIFF → `C2PA_DATA_HASH_MISMATCH` |
| Installation (stage 5) | 2 | ledger edit/delete detected; **insider signs a forged tile → seal INTACT, verdict SUSPECT** |
| Command and control (stage 6) | 4 | revoked key; tile timestamped before revocation → `SIGNED_BEFORE_REVOCATION`; stolen key used after revocation → `SIGNER_REVOKED`; revoked key, offline, no timestamp → `SIGNER_REVOKED` |
| Actions on objectives (stage 7) | 5 | replayed envelope; same pixels re-signed under a new date (`REPLAY_CONTENT`); ±1 DN then re-signed (`REPLAY_NEAR`); a different scene signed later is not a false replay; replay → REJECTED |

**Known, documented limit (case 4).** A pixel shuffle inside one 8×8 block keeps the block mean. The fingerprint
therefore reads it as PROCESSED, not TAMPERED. The Merkle map still localises the block (0,7), and the forensic path
still runs on the pixels.

The C2PA timestamp cases (43, 44, 47, 48) needed a network connection to the timestamp server.

### 6.10 Kill-chain simulation: a full attack over HTTP

`tw/sim.py` runs a provider, a network and the receiver as separate HTTP servers on the laptop. An attacker
playbook walks the kill chain with real forgeries: water from a real lake tile spliced onto a dry crop tile, seams
blurred. Each step is tagged with its MITRE ATT&CK / ATLAS technique.

| Step | Technique | Verdict | Stopped at stage |
|---|---|---|---|
| Genuine signed tile | — | **VERIFIED**, accepted | — |
| Tile swapped in transit, genuine manifest kept | T1557, T1565.002 | TAMPERED (`CONTENT_EDITED`) | 4 |
| Forgery uploaded with no manifest | T1565.001 | TAMPERED (score 0.9999) | 4 |
| Signed with a home-made key claiming the hub's id | T1553 | REJECTED (`BAD_SIGNATURE`) | 3 |
| Sensor-like noise added to evade, unsigned | AML.T0015 | TAMPERED | 4 |
| Insider signs the forgery with the real key | T1552.004, T1078 | **SUSPECT** (valid seal, score 0.9999) | 5 |
| Stolen key reused after the analyst revokes it | T1078 | REJECTED (`SIGNER_REVOKED`) | 6 |
| A genuine, already-accepted tile submitted again | T1565.001 | REJECTED (`REPLAY_CONTENT`) | 7 |
| Same tile ±1 DN, re-signed under a new date | T1565.001 | REJECTED (`REPLAY_NEAR`) | 7 |

*Source: `outputs_p2e/sim_run.json` (deployed p2e, 9 Dec; p2c gave identical verdicts, `outputs_p2c/sim_run.json`): 0 of 7 forgeries accepted; the genuine tile was accepted. The revocation
in stage 6 is a manual analyst action.*

The simulation's naive noise attack (step 5) did not evade the detector (score 0.99989). The score-guided attacker of
§6.8 is the stronger test, and the one we have not passed yet.

### 6.11 Response

Each verdict comes with an action (§3.5), a kill-chain stage, the reason codes, and, for analysts, the **Merkle block
map** (which 8×8 blocks and bands changed), the **forgery heatmap** and the **six witness maps**. TAMPERED and REJECTED
tiles are quarantined. SUSPECT tiles go to an analyst. UNVERIFIED tiles (no provenance,
forensically clean) are held for a manual check by default. Only VERIFIED and PROCESSED tiles are registered in the
ledger.

---

## 7. RGB fallback: weaker evidence, stated as such

If the jury's patches arrive as PNG/JPEG or as three bands, the 13 witnesses cannot run: there are no 20 m or 60 m
bands to cross-check, no air bands and no spectra. `tw/rgb.py` is a small U-Net (3 levels, 32/64/128 channels) with a
pixel head (heatmap) and a tile head (global pooling plus the top 40 pixels). It was trained for 25 epochs on 26,590
rendered images.

The renderings are deliberately varied, because we do not know how the jury will render RGB. They use joint or
per-band percentile stretch, fixed scaling with gamma, or raw 16-bit; JPEG at quality 60–100 or resampling; and
forgeries made either on the 13-band tile or directly on the 8-bit picture. Stable Diffusion fills are excluded from
training. The threshold is conformal on the calib split.

| Family | AUC | Caught at 5 % | Small variant: AUC | Small: caught at 5 % |
|---|---|---|---|---|
| splice | 0.992 | 96.8 % | 0.941 | 83.8 % |
| resample_splice | 0.995 | 97.5 % | 0.950 | 82.0 % |
| rgb_only | 0.992 | 96.8 % | 0.952 | 84.8 % |
| inpaint | 0.981 | 90.5 % | 0.803 | 50.0 % |
| smooth_splice | 0.960 | 84.8 % | 0.812 | 54.8 % |
| generate | 0.946 | 77.3 % | 0.752 | 40.3 % |
| copy_move | 0.890 | 67.8 % | 0.748 | 45.3 % |
| rgb_space_edit (edit made on the 8-bit picture) | 0.869 | 67.5 % | — | — |
| lama_all | 0.953 | 78.8 % | 0.781 | 42.0 % |
| lama_rgb | 0.860 | 54.8 % | — | — |
| sd_all (unseen generator) | 0.952 | 77.5 % | 0.775 | 38.5 % |
| sd_rgb (unseen generator) | **0.829** | **46.3 %** | — | — |
| **Overall** | **0.892** | false alarms **5.9 %** on 800 clean renders | | |

*Source: `outputs_rgb/rgb_bench.json`, `outputs_rgb/rgb_train.json`.*

![RGB fallback](fig/fig5_rgb_fallback.png)

*Figure 6. The RGB fallback on normal and small edits. Source: `outputs_rgb/rgb_bench.json`.*

The fallback has three clear weaknesses:

- **AI fills made in RGB.** It catches 46–55 % of `sd_rgb` and `lama_rgb`. In 13 bands the same fills are caught at
  100 %, because the invented bands give them away; in RGB there is nothing to cross-examine.
- **Small edits.** Only 39–55 % of small inpaints, fills and copy-moves are caught.
- **False alarms above budget.** 5.9 % on the benchmark renders, against the 5 % target.

So the dashboard and batch CSV label every RGB result `RGB_FALLBACK (weaker evidence: 3 bands, no physics
cross-checks)`, and an RGB-only tile can never be VERIFIED: with no manifest, the best it gets is UNVERIFIED. Our
policy stays **"no bands, no trust"**. RGB evidence can raise an alarm but cannot clear a tile. Overall the fallback
is still much better than the Phase 1 RGB baseline (AUC 0.892 against 0.710).

---

## 8. Prototype and operations (end-to-end)

Everything runs locally on the laptop's CPU, and nothing leaves the computer. The C2PA timestamp request is the one
exception: it contacts the timestamp server, and signing falls back to no timestamp when offline.

| Component | What it does | Code |
|---|---|---|
| Analyst service + dashboard | `start_app.bat` or `python -m tw.service` → <http://127.0.0.1:8013>, bound to 127.0.0.1 only. The model is loaded once. `POST /verify` takes a tile and an optional manifest and returns the verdict, action, kill-chain stage, block map, heatmap and witness maps. `POST /sign` returns a manifest, or with `c2pa=1` a C2PA-signed GeoTIFF with a timestamp. `POST /batch` runs a whole folder. `GET /health` reports status. Uploads go to a private temporary folder and are deleted after each request | `tw/service.py`, `tw/static/index.html` |
| Live attack panel | The jury clicks on one of four real signed tiles to splice, copy-move, edit the visible bands, inpaint, or run LaMa on all 13 bands. They can optionally strip the manifest or turn on the replay ledger | `tw/service.py` (`/demo/*`) |
| Kill-chain run | The "run the kill chain" button replays §6.10 | `tw/sim.py`, `/sim/run` |
| Verification dashboard | `python -m tw.edge serve` → <http://127.0.0.1:8090>. One tile per key press (genuine, splice, Stable Diffusion repaint, replay, revoked key, unsigned): the image as received with the broken 8×8 blocks, the forensic heatmap, the verdict, and how we knew (each seal check, the score against the per-class 5 % threshold, the witnesses that fired hardest) | `tw/edge.py`, `tw/static/edge.html` |
| Batch mode | `python -m tw.batch <folder>` writes `results.csv` with one row per file and `summary.md`. Columns: format, kind, shape, windows, seal, seal reasons, score, thresholds, verdict, action, stage, reject code, **c2pa** (state, signer, timestamp), ms. Nothing in the folder can stop the run: an internal error costs one row, not the run | `tw/batch.py` |
| CLI | `python -m tw.cli keygen / sign / verify` (`.npy`, GeoTIFF; heatmap PNG output) | `tw/cli.py` |
| Tests | 19 unit tests (14 input-adapter/batch, 5 service): `python -m unittest tests.test_io_batch tests.test_service` | `tests/` |

Test results on the frozen code (9 December 2026): **19/19** unit tests, **49/49** provenance self-test (§6.9) and
**24/24** dashboard self-test (every attack on every demo tile). Logs: `outputs_p2e/logs/unittest.log`,
`security_selftest.log`, `edge_selftest.log`.

**Multi-window files.** The thresholds are calibrated for **one** 64×64 window. A file with *k* windows can therefore
have up to *k* times the false-alarm rate, and `summary.md` says how many files were multi-window. A full-scene
heatmap with a scene-level false-alarm correction (sliding windows over a large Sentinel-2 crop) is future work.

### 8.1 Testing it yourself: samples and accepted inputs

**Steps.** On Windows with Python 3.11: `py -3.11 -m venv .venv`, `.venv\Scripts\pip install -r requirements.txt`,
`start_app.bat`. The browser opens <http://127.0.0.1:8013>; drop a file into **Evidence**, with its manifest if it has
one. No GPU and no network are needed. The live attack panel downloads EuroSAT-MS once (about 1.8 GB).

**Ready-made test files** (`samples/`, built by `tools/make_samples.py` from one benchmark tile never used in training;
the verdicts are what the deployed model returned, `samples/expected.csv`):

| File | Ground truth | Verdict |
|---|---|---|
| `01_genuine_signed.npy` + manifest | genuine, signed at the source | VERIFIED (score 0.06, alarm 0.53) |
| `02_spliced_after_signing.npy` + manifest | 26×26 px of lake water pasted in after signing | TAMPERED (`CONTENT_EDITED`, block map) |
| `03_ai_fill_unsigned.npy` | Stable Diffusion repaint on all 13 bands, no manifest | TAMPERED (forensics, 0.99) |
| `04_spliced_unsigned.npy` | the splice, no manifest | TAMPERED (forensics, 1.00) |
| `05_genuine_unsigned.npy`, `06_genuine_13band.tif` | genuine, no manifest (`.npy` and TIFF) | UNVERIFIED: clean, held |
| `07_genuine_rgb.png` | genuine, 3 bands only | TAMPERED: an RGB-fallback **false alarm** (0.91 > 0.68) |
| `08_ai_fill_rgb.png` | the Stable Diffusion fill, 3 bands | TAMPERED (0.94) |
| `09_wrong_band_order.npy` | genuine, B8A after B8 | UNVERIFIED, score 0.31 instead of 0.06 |
| `10_l1c_offset_1000.npy` | genuine, +1000 DN offset left in | UNVERIFIED, score 0.09 instead of 0.06 |
| `11_twelve_bands_L2A.npy` | 12 bands (L2A, no B10) | REJECTED (`UNSUPPORTED_BANDS`) |

The signed samples use a throwaway key whose private half was discarded; `start_app.bat` adds its public key to the
trust list. The app keeps a replay ledger, so uploading `01` twice gives REJECTED (`REPLAY_MANIFEST`) the second time.

**Accepted inputs.**

| Input | Result |
|---|---|
| Sentinel-2 L1C, 13 bands on the 10 m grid, uint16 DN, order B1–B12 then B8A, `.npy` or TIFF, 64×64 px or more | Full pipeline: what we trained and measured. Up to 64 MB per upload in the app, 4,096 px a side in batch mode. Each extra 64×64 window adds false-alarm risk (see above) |
| The same in Copernicus order (B8A after B8), as reflectance, with the post-2022 +1000 DN offset, or as 13 single-band TIFFs | Full pipeline after `tools/s2_prepare.py`, which reorders, rescales, removes the offset (`--offset 1000`) and warns when B10 shows the offset is still in |
| PNG / JPEG | RGB fallback (§7): weaker evidence, can raise an alarm, never clears a tile |
| L2A (12 bands), other satellites, 1-band, 4-band exports | Rejected by band count; a 4-band file is read as RGB plus alpha, so the band meaning is wrong: do not use |

Not tested yet: full post-2022 Copernicus downloads end to end. Rows 09 and 10 are a single tile each and show the
direction of a preparation error, not a measured rate.

---

## 9. Metrics, efficiency and accessibility

All figures are on one laptop: Intel64 Family 6 Model 158 (8 logical CPUs), Windows 11, Python 3.11. **No GPU is
needed** for detection, verification or the RGB fallback. The GPU was used only to generate LaMa forgeries.

| Metric | Value | Source |
|---|---|---|
| `/verify` end to end, 30 real tiles (median / p95 / max) | **164 / 196 / 218 ms** | `outputs_p2c/service_latency.json` |
| Service model load | 2.67 s | same |
| Forensic analysis of one 64×64 tile, in-process (median / p95) | 167 / 248 ms (p2c, 3 Dec); p2e takes the same time: 207 vs 205 ms when both models are interleaved on the same 40 tiles (ratio 1.01) | `report_v2/measured/memory_latency_p2c.json`, `speed_paired.json` |
| Same under 6 parallel benchmark workers (mean / p95) | 271 / 354 ms | `outputs_bench/p2c/bench.json` |
| Memory: process after loading the model (peak while analysing) | p2e **205 MB** (214 MB); p2c 189 MB (201 MB) | `report_v2/measured/memory_latency_p2e.json`, `memory_latency_p2c.json` |
| Memory with the RGB fallback loaded (includes PyTorch) | 670 MB | same |
| RGB fallback, one 64×64 image | 8.8 ms median (load 8.5 s) | same |
| Model size: p2e detector / RGB U-Net | 5,907 KB / 1,858 KB | `outputs_p2e/train.json`, same |
| Sign / verify intact / verify + localise tampered | **12.0 / 1.9 / 3.1 ms** (median of 20, one CPU thread; frozen code, 9 Dec) | `outputs/security_selftest.md` |
| Manifest size and overhead | 14,035 B for a 106,496 B tile: **13.2 %** | same |
| Training p2c / p2e / LaMa fills (2,000) | 3,780 s (laptop) / 371 s (Kaggle CPU) / 4,495 s | `outputs_p2c/train.json`, `outputs_p2e/train.json`, `genfill_train_lama_all.log` |
| Phase 1, for comparison | 159.5 ms per tile, 797 MB RSS, 1.4 MB model | `outputs/results.json` |

The signing and verification times vary between runs on the same laptop: an earlier run measured 33.6 / 5.0 / 7.9 ms and the
p2c self-test 9.8 / 1.6 / 4.2 ms (`outputs_p2c/security_selftest.md`). Either way, provenance costs milliseconds against about
165 ms for forensics. The memory figures were taken with short read-only scripts (`report_v2/measured/memory_latency.py`,
`speed_paired.py`), written next to this report. The service `/verify` latency has not been re-measured on p2e on an
idle laptop: the 9 December runs were disturbed by background load (p2c itself measured 263–313 ms in them), so we
report the paired in-process ratio instead. The costs above are on the frozen code; the `/verify` latency on p2e on an idle laptop is the one figure not re-measured.

**Accessibility.** A no-install web dashboard that works offline, one-click start (`start_app.bat`), a batch CSV for
non-programmers, and named reasons in plain words instead of bare scores. Three tiers of input are accepted: a full
13-band tile, an RGB picture (fallback, labelled weaker), and a malformed file (named rejection, never a crash).
Nothing needs to be bought: the trust anchor is software and the PKI is a test PKI.

---

## 10. Held-out readiness: the jury's patches

The 20 held-out points and the first tie-break depend on patches we have not seen. What we did about that:

| Risk | What we did | Status |
|---|---|---|
| Unknown file format | Format decided by content. `.npy`, 13-band TIFF, PNG and JPEG accepted; anything else is a named rejection | done (§3.1) |
| RGB-only patches | RGB fallback with its own conformal threshold, labelled weaker evidence | done, measured (§7) |
| Sizes other than 64×64 | 64×64 windows, file score = worst window | done; scene-level false-alarm correction is future work |
| Unknown generators | SD 1.5 never trained on, caught at 97.0 % (all bands, p2e) and 100 % (RGB + regression) | measured (§6.4) |
| Overfitting to our own benchmark | Sealed `final` split (2,161 tiles) opened once, after the freeze; the bench code refuses to build it unless `TW_OPEN_FINAL=yes` | **done**: AUC 0.9948 against 0.9950 on the benchmark (§10.1) |
| Real disasters raising false alarms | Real flood / burn-scar / cloud tiles from Copernicus, reported separately | not done: future work (§11) |
| Score-guided evasion | Adversarial training (p2e deployed), full evasion test on 3 models | evaded within 10 queries: p2c 70 %, p2e 24 %; within 200: 94 % / 68 % (§6.8) |
| Jury patch results | Batch mode produces one CSV row per patch: `python -m tw.batch <folder>` | run on the day, on the jury's patches |

### 10.1 The sealed final split

The `final` split (2,161 source tiles, class-balanced, never used for training, thresholds or model choice) was opened
once, on 9 December 2026, after the freeze and after p2e was chosen. We built the classical cases (`tw.bench build`), the
small classical set (`tools/small_bench.py build final`) and LaMa fills on RGB and on all 13 bands (`tw.genfill`), then
scored p2e once: **42,979 cases**. Stable Diffusion and small LaMa fills were not generated on this split,
so the comparison covers the families both splits share.

| | Benchmark split (400 tiles) | **Sealed final split (2,161 tiles)** |
|---|---|---|
| AUC, 8 classical families (95 % CI) | 0.9950 (0.9933–0.9965) | **0.9948** (0.9941–0.9955) |
| Standard-scenario AUC | 0.9987 | **0.9983** |
| False alarms at 5 % / 1 % (95 % CI at 5 %) | 3.0 % / 0.8 % (1.5 %–4.8 %) | **3.5 %** / 0.4 % (2.8 %–4.3 %) |
| LaMa on all 13 bands, caught at 5 % | 85.5 % | **87.4 %** |
| LaMa on RGB + regression, caught | 100.0 % | **100.0 %** |
| Small classical forgeries, caught | 80.8 % | **81.1 %** |
| Requantized clean tiles, false alarms | 11.7 % | 14.6 % |

*Source: `report_v2/measured/final_split_p2e.json` (`final_split.py`, from `outputs_bench/p2e_final/scores.npz` and
`outputs_bench/p2e_full/scores.npz`); run log `outputs_bench_p2e_final.log`.*

Every figure on the sealed split is within the benchmark's confidence interval or better, so the benchmark results are
not an artefact of tuning on it. Per land-cover class, with about 200 clean tiles each instead of 40, false alarms at
the 5 % threshold are River 5.5 %, AnnualCrop 5.4 %, Pasture 5.0 %, Industrial 4.0 %, Highway 3.5 %, PermanentCrop 3.5 %, HerbaceousVegetation 3.4 %, Residential 3.3 %, Forest 1.2 %, SeaLake 1.2 %. The Highway figure of 10.8 % in §6.5 (p2c, 37 tiles) does not reproduce at this size;
the highest classes, AnnualCrop and River, sit just above 5 %. The one regression that persists is requantized clean
tiles (§6.3).

---

## 11. Limitations (honest status)

1. **Score-querying evasion is our main open weakness.** Adversarial training (p2e) cut evasion within 10 queries from
   70 % to 24 % of 280 cases, but within 200 queries 67.5 % still evade, and inpainting falls in most cases within 10
   queries (§6.8).
2. **All-band AI fills at strict thresholds.** At 1 %, p2e catches 54 % (LaMa) and 72 % (SD). At 5 %, 85.5 % and
   97.0 %.
3. **Strong laundering.** 54–60 % caught after blur σ 1.2, requantization at 128 DN or resampling ×0.5. A visibly
   degraded tile can slip past the forensic path, though not past a seal.
4. **Small edits.** Small pastes are still caught (97–100 %), but small in-scene synthesis is not: 50–59 % for small
   inpaint, generate and RGB-only edits, 31 % for 4–12 px LaMa blobs and 58 % for SD blobs on all bands (p2e, §6.7). The RGB fallback catches
   39–55 % of small fills, inpaints and copy-moves.
5. **False alarms per class.** On the benchmark (about 40 clean tiles per class, p2c) Highway reached 10.8 %. On the
   sealed final split (about 200 per class, p2e) every class is at or below 5.5 % (AnnualCrop 5.4 %, River 5.5 %),
   overall 3.5 %. The RGB fallback is at 5.9 % overall.
6. **Benchmark realism.** All forgeries are ours, on EuroSAT patches resampled to 10 m. Native-resolution L1C products
   (plan D2), real disaster scenes and the jury's set are the true tests.
7. **Copy-move localisation** is coarse (IoU 0.33): both source and target light up.
8. **Trust anchor.** The keys are passphrase-sealed files, not the planned PKCS#11/SoftHSM non-exportable key. The PKI
   is a local test PKI. Revocation is a manual analyst action. The replay ledger is a linear scan with no LSH index.
   There are no in-toto step attestations.
9. **Mean-preserving shuffle inside one 8×8 block** reads as PROCESSED at the seal level (it is localised, and
   forensics still runs).
10. **Phase 1 analyses not re-run** on Phase 2 models: the ablation and leave-one-family-out (Phase 1 LOFO: copy-move
    0.896, inpaint 0.853, generate 0.724, RGB-only 0.654 when the whole family is unseen; `outputs/lofo.json`).

---

## 12. Documentation and reproducibility

**Environment.** Python 3.11, Windows 11. Pinned in `requirements.txt` (numpy 2.4.6, scikit-learn 1.9.1, OpenCV
5.0.0.93, cryptography 50.0.2, FastAPI 0.165.0, …). GPU extras are in `requirements-gpu.txt`. `requirements.txt` also
pins `c2pa-python` 0.39.0 (C2PA path), `requests` (verification dashboard) and the CPU `torch` 2.14.1 wheel (RGB fallback).
Data goes in `TW_DATA` (default `D:/tw_data`), downloaded on first use from the EuroSAT-MS Hugging Face mirror.

**Seeds.** splits 2026; benchmark 7; small benchmark 31; training 11; the bootstrap and the clone-witness projection
are seeded. `tools/small_bench.py check` verifies bit-for-bit re-forging of the frozen benchmark.

**Commands** (also `make` targets):

```bat
python tools\check_band_order.py test 400          :: band order from the pixels
python -m tw.splits                                :: class-balanced splits (written once)
python -m tw.genfill --split train_gen --family lama_all
python -m tw.train2 --out outputs_p2c --gen genfill_lama_all
python -m tw.bench build --split bench
python -m tw.bench score --split bench --detector outputs_p2c/detector.pkl --out outputs_bench/p2c_all ^
       --extra genfill_lama_rgb genfill_lama_all genfill_sd_rgb genfill_sd_all
python tools\threshold_policy.py p2c
python tools\kaggle_p2e.py export-bench               :: p2e (deployed) was trained on Kaggle CPU from this bundle
python tools\evasion.py --model p2e --per-family 40 --budget 200   :: also p2c, p2f
python -m tw.rgb data && python -m tw.rgb train && python -m tw.rgb bench
python -m tw.selftest --out outputs/security_selftest.md
python -m tw.sim --save outputs_p2e/sim_run.json
python tools\measure_latency.py --model p2c
python -m unittest tests.test_io_batch tests.test_service
python report_v2\make_figs.py                       :: the figures in this report
```

Stable Diffusion fills: `python tools\kaggle_sd.py export`, run the notebook on Kaggle, then
`python tools\kaggle_sd.py import sd_out.npz`. The p2e run: `tools\kaggle_p2e.py`. The p2f run (laptop): `tools/run_p2f_local.sh`; the paired comparison:
`python report_v2/measured/p2f_compare.py`.

**Official reference resources used.** EuroSAT (Sentinel-2) is the data. C2PA is the provenance model, implemented
with `c2pa-python`. Forensically-style ELA and a PyOD-style isolation forest are our baselines (Phase 1, §4). The
Copernicus Browser is the planned source of real disaster scenes (future work).

---

## 13. What changed since Phase 1

| Phase 1 | Phase 2 |
|---|---|
| 500-tile pool, 250 + 250 training sources | All 21,600 tiles, class-balanced splits, 1,500 + 4,000 training sources, disjoint pixel and tile stages, sealed final split |
| 4 training families, 4 held out | All 8 families + LaMa all-band fills; laundering as augmentation for negatives and positives |
| One global threshold; benign requantization at 128 DN raised 90 % false alarms (Phase 1 recipe) | Conformal per-class thresholds with the "max" policy: laundered clean tiles 2.8 % false alarms overall, requant@128 1.3 % |
| Classical "generate" stand-in only | Real LaMa and Stable Diffusion 1.5 fills, on RGB and on all 13 bands |
| `.npy` CLI, RGB rejected | Input adapter with named rejections; RGB U-Net fallback (AUC 0.892 against 0.710) |
| C2PA-style JSON manifest | Official C2PA in GeoTIFF, ES256 chain, RFC 3161 time, revocation judged on trusted time; 42 → 49 self-test cases |
| Demo script | Local service, dashboard, live attack panel, batch CSV, kill-chain simulation over HTTP |
| Overall AUC 0.977, generate caught 33.5 % at 5 % | Deployed p2e: AUC 0.995 on the 8 classical families, generate 98.5 %, LaMa-all 85.5 %, SD-all 97.0 % (p2c: 0.9965 overall, 98.0 %, 83.5 %, 93.2 %) |

---

## Appendix A. Source map for every number

| Section | Files |
|---|---|
| Summary, §6.2, §6.3, §6.5, §6.6 | `outputs_bench/{p2a,p2a_all,p2b,p2b_gen,p2c,p2c_all,p2d,p2d_all}/bench.json`; `outputs_bench/p2c/policy.json`; `outputs/results.json` |
| §2, §6.7 region sizes | `report_v2/measured/mask_sizes.json` (from `D:/tw_data/bench/bench/*meta.npz`); detection vs size: `report_v2/measured/region_size_p2e.json` |
| §5.2 training | `outputs_p2{b,c,d,e,f}/train.json`, `outputs_p2f_local.log`, `outputs_p2c_train.log`, `outputs_p2d/train.log`, `outputs_p2a_run.log` |
| §6.3, §6.7 p2e and p2f | `report_v2/measured/p2e_vs_p2c.json`, `report_v2/measured/p2f_compare.json` (from `outputs_bench/{p2c,p2e,p2f}_full/scores.npz`) |
| §10.1 sealed final split | `report_v2/measured/final_split_p2e.json`, `outputs_bench/p2e_final/bench.json`, `outputs_bench_p2e_final.log` |
| §6.8 evasion | `outputs_bench/p2c_evasion_smoke/evasion.json`, `outputs_bench/{p2c,p2e,p2f}_evasion/evasion.json` and `evasion_cases.json` |
| §6.9 self-test, §9 provenance cost, §8 tests | `outputs/security_selftest.md`, `outputs_p2c/security_selftest.md`, `outputs_p2e/logs/*.log` |
| §6.10 simulation | `outputs_p2e/sim_run.json`, `outputs_p2e_sim.log` (p2c: `outputs_p2c/sim_run.json`, same verdicts) |
| §7 RGB fallback | `outputs_rgb/rgb_bench.json`, `outputs_rgb/rgb_train.json`, `outputs_rgb.log` |
| §9 latency and memory | `outputs_p2c/service_latency.json`, `outputs_p2d/service_latency.json`, `report_v2/measured/memory_latency_{p2c,p2e}.json`, `report_v2/measured/speed_paired.json` |
| §4, §11 Phase 1 ablation and LOFO | `outputs/results.json`, `outputs/lofo.json` |
| Figures | `report_v2/make_figs.py` → `report_v2/fig/*.png` |

## Appendix B. Status of the plan items

Done for this submission (9 December 2026):
- Detection vs region size, and the smallest reliable size (§6.7).
- Sealed `final` split opened once, after the freeze, and scored with p2e (§10). AUC 0.9948 against 0.9950, false alarms 3.5 %.
- Unit tests, provenance self-test and dashboard self-test re-run on the frozen code, with logs (§8).
- `c2pa-python`, `requests` and the CPU `torch` wheel added to `requirements.txt`; a clean install from the tracked
  files into a fresh virtual environment was checked (19/19 unit tests in the fresh environment; `start_app.bat` served the dashboard and ran the kill chain).

Future work (not done, and not claimed anywhere in this report):
- Real Copernicus flood, burn-scar and cloud scenes, with a false-alarm rate per event type.
- Full-scene heatmap: sliding windows over a large Sentinel-2 crop, with a scene-level false-alarm correction.
- Ablation and leave-one-family-out re-run on p2e (plan A8); the Phase 1 numbers stand for the Phase 1 model only.
- Service `/verify` latency re-measured on p2e on an idle laptop (§9 gives the paired in-process ratio instead).
- Results on the jury's held-out patches: produced on the day with `python -m tw.batch <folder>`.
