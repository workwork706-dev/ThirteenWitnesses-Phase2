# Thirteen Witnesses: Provenance and Cross-Band Forensics for Sentinel-2 Evidence

*TSYP14 Technical Challenge "Ground Truth Under Attack", Track 3 "Trust the Pixel", Phase 1 anonymous technical report*

## Abstract

Optical satellite imagery is now consumed as automatic evidence: parametric insurance, subsidy control and disaster response pay out or act on a tile without a human looking at it. Almost every image-forgery tool, and most forgery detectors, operate in RGB. A Sentinel-2 Level-1C tile, however, carries 13 spectral bands at three native resolutions (10 m, 20 m, 60 m), bound together by physics and by sensor geometry. **Thirteen Witnesses** is a CPU-only verification layer with two always-on paths. (i) A **provenance path** binds each tile to an Ed25519-signed, C2PA-style manifest: per-band SHA-256 digests, a per-band Merkle tree over 8×8 blocks (so a broken seal says *where* it broke), a robust block-mean fingerprint (so benign reprocessing is distinguished from editing), a time/source claim and a hash-chained replay ledger, with a software-emulated trust anchor. (ii) A **forensic path** cross-examines the 13 bands with six signal-processing *witnesses* (band physics, native-resolution consistency, atmospheric bands, noise stationarity, 13-band clone detection, spectral outliers), fused by gradient boosting into a pixel heatmap and a calibrated tile score. Following the Track 3 standard test, we authenticate clean EuroSAT-MS patches and detect splicing, resampled splicing, copy-move and inpainted/generated regions; four of the eight forgery generators, including two adaptive attackers that know our physics, are never seen in training. We also measure robustness to four laundering operations applied to both clean and forged tiles. On 400 held-out test source tiles, the fused detector reaches **tile AUC 0.977** overall, **0.972** on the Track 3 standard scenario (splice, resampled splice, copy-move, inpaint, generate) and **0.967** on the four generators never seen in training, at a clean false-alarm rate of 0.8 % / 3.0 % (1 % / 5 % validation thresholds). The same booster restricted to RGB cues reaches 0.710 (held-out 0.690); ELA reaches 0.576. Cost: 160 ms per tile on a laptop CPU, 1384 KB model. Bootstrap 95 % intervals over test source tiles: overall AUC [0.972, 0.981], held-out AUC [0.961, 0.973], clean FPR at τ₅ [1.4 %, 4.8 %]. The pipeline is reproduced by one command on a laptop CPU with no purchased hardware.

---

## 1 Problem and threat model

### 1.1 Scenario: parametric crop-insurance fraud

A parametric crop-insurance product pays automatically when satellite evidence shows a trigger event (flood, burn, crop failure) on an insured parcel. No loss adjuster visits the field; the satellite tile *is* the claim. A claimant or broker able to supply or alter that tile can make a healthy field look flooded or bare, and the payout fires. The scenario touches two domains named in the brief (agriculture, insurance), has a clear monetary motive, and exhibits the **silent failure** the brief warns about: the forged tile is plausible, every downstream process (NDVI, change detection, payout rule) runs normally, and nothing raises an error.

### 1.2 Assets, adversaries, entry points

| Element | Definition |
|---|---|
| **Asset** | Post-capture integrity and origin of a Sentinel-2 tile submitted as claim evidence, together with its time/source claim |
| **Adversary A — fraudster** | Edits pixels with off-the-shelf tools (image editors, inpainting, generative fill), typically on the visible RGB bands; strips or rewrites metadata; no access to keys |
| **Adversary B — informed forger** | Knows Sentinel-2 band physics and resolutions; edits all 13 bands; aligns edits to the 60 m grid, feathers seams, predicts the non-visible bands from RGB with a model trained on real data; knows our witnesses (grey-box) |
| **Adversary C — insider** | Sits in the processing chain; can sign content it controls (a forgery made *before* signing) or replay an old genuine tile under a new date or parcel claim |
| **Entry points** | (1) distribution: download → claim portal (manifest stripped or replaced); (2) processing pipeline: reprojection, requantisation, cropping; (3) archive: replay of historic tiles |
| **Out of scope** | Compromise of the satellite, the ESA ground segment or the L1C processor; physical-world deception (e.g. actually flooding a field); theft of both a non-revoked signing key *and* its passphrase (see §8) |

### 1.3 STRIDE

| Threat | Instance in this scenario | Mechanism |
|---|---|---|
| **S**poofing | Tile claims Sentinel-2 origin or a signer it never had | Ed25519 signature checked against a trust list; unknown or revoked signer → REJECTED |
| **T**ampering | Splice, copy-move, inpaint / generative fill, RGB-only edit, spectral lift | Seal: band hash + Merkle block localisation; forensics: six witnesses |
| **R**epudiation | No record of who processed or submitted a tile | Signed processing log with `prev_manifest_sha256`; append-only hash-chained ledger |
| **I**nformation disclosure | Low: Copernicus imagery is public; claim metadata may be personal | Manifest carries only tile id and claim fields; not a Phase 1 design driver |
| **D**enial of service | Floods of malformed inputs; floods of false alarms that exhaust analysts or block legitimate claims | Input hardening before any model runs; thresholds calibrated at 1 % / 5 % clean FPR; per-class FPR reported |
| **E**levation of privilege | Insider re-signs a forgery or replays an old tile under a new claim | A valid seal never silences forensics; ledger flags manifest and content replay |

### 1.4 Post-capture integrity vs semantic truth

We separate two questions the brief asks us to distinguish:

* **Post-capture integrity** — *are these the pixels the sensor/processor produced?* The seal answers exactly (bit level) when a manifest exists; the forensic witnesses estimate it when it does not.
* **Semantic truth** — *does the scene show what the claim says?* A genuine, untouched tile can still be the wrong date, the wrong place, or a real event described falsely. Integrity checks cannot settle this. We address only the part that is mechanically checkable: the signed time/source claim and the replay ledger detect *reuse* of genuine pixels under a new claim. Cross-checking a claim against independent evidence (other passes, weather data) is outside Phase 1.

The verdict vocabulary (§2.6) reflects this: VERIFIED means "intact, from a trusted signer, forensically clean" — never "the claimed event happened".

### 1.5 Related work and the gap we fill

Satellite-image manipulation detection has so far been studied on RGB overhead imagery: anomaly/reconstruction-based detectors for spliced satellite images [10, 11] and spatial/frequency features against GAN-made "deepfake geography" [12]; recent remote-sensing generators (e.g. diffusion models such as DiffusionSat [14]) and million-scale RGB fake-imagery benchmarks keep raising the bar. Generic image-forensics models are trained on consumer-camera RGB and JPEG traces. We found **no public multispectral (13-band) forgery dataset and no generator that is consistent across all 13 Sentinel-2 bands** — which is exactly where a forger is weakest and where our witnesses operate. On the provenance side, C2PA [3] targets media files; raw multi-band EO products need band-level digests and block-level localisation, which our manifest adds as custom assertions.

---

## 2 Architecture and trust mechanism

### 2.1 Overview: two paths, always

```
                 tile (13 x H x W, uint16 DN)  +  optional manifest envelope
                                   |
                       [0] INPUT HARDENING  -- 13xNxN, N%8==0, N<=1024, integer-valued,
                                   |           finite, 0 <= DN <= 30000      -> REJECTED
              +--------------------+--------------------+
              |                                         |
   [A] PROVENANCE PATH                        [B] FORENSIC PATH (always runs)
   - parse envelope, schema, alg              - 6 witnesses -> 11 evidence maps
   - signer in trust list? revoked?           - pixel booster -> 64x64 heatmap
   - Ed25519 verify(canonical JSON)           - tile booster  -> score s
   - content SHA-256 == claimed?              - thresholds tau1 (1% FPR), tau5 (5% FPR)
     no -> per-band SHA-256 -> Merkle           calibrated on clean validation tiles
          leaves -> tampered 8x8 blocks
          -> robust fingerprint test
   - replay ledger (hash-chained)
              |  seal status                            |  score s, heatmap
              +-------------------+---------------------+
                                  |
                       [C] VERDICT POLICY (seal x forensics)
            VERIFIED | PROCESSED | UNVERIFIED | SUSPECT | TAMPERED | REJECTED
                                  |
          release / release-with-note / analyst (block map + heatmap) / quarantine
```

A valid seal changes how a forensic alarm is *interpreted*, never whether forensics *runs*. This is the central design rule: it covers adversary C, who can sign a forgery made before signing, and the operational reality that ESA does not ship per-tile manifests today, so most tiles reach a verifier unsigned.

### 2.2 Manifest (C2PA-style)

The manifest (`tw/provenance.py`, schema `tw.manifest/1`) follows the C2PA claim / assertion / signature model [3], adapted to a 13-band raster:

| Field | Content |
|---|---|
| `manifest_id`, `claim_generator`, `signer`, `signed_at` | UUID, tool version, key id, signing time |
| `claim` | Source (e.g. Sentinel-2 L1C), acquisition time, tile id, geolocation, processing level — the **time/source claim** |
| `asset.content_sha256` | SHA-256 over all 13 bands (little-endian uint16) — the **digest** |
| `asset.band_sha256` | One SHA-256 per band |
| `asset.merkle_root`, `asset.merkle_leaves` | Per band, a Merkle tree over 8×8 blocks; domain-separated leaves `H(0x00‖leaf)` and nodes `H(0x01‖l‖r)` (RFC 6962 style [6]); leaf = SHA-256(`band:i:j:` ‖ block bytes) truncated to 64 bits; leaves packed and base64-encoded per band |
| `asset.fingerprint` | Robust fingerprint: rounded 8×8 block means per band (13×8×8 uint16, base64) |
| `processing_log` | `prev_manifest_sha256` linking to the parent manifest, plus processing steps — the **verification chain** |
| `screening` | Forensic score at signing time (an auditor can see whether a signer signed an already-suspicious tile) |

The envelope is `{manifest, signature, alg: "Ed25519"}`; the signature covers the canonical JSON encoding (sorted keys, no whitespace, ASCII). Ed25519 [5] gives deterministic 64-byte signatures, 32-byte keys and fast constant-time CPU verification. Any `alg` other than Ed25519 (e.g. a `none` downgrade) is rejected.

### 2.3 Localised verification

When the content digest fails, the verifier does not stop at "tampered". For each band whose SHA-256 differs it recomputes the 64 block leaves and compares them with the signed ones, yielding a 13-band × 8×8 map of changed blocks, collapsed to a spatial block map for the analyst. The **truncated 64-bit leaves serve localisation only**: integrity rests on the full 256-bit band and content digests, and the leaves are themselves covered by the signature, so a truncated-leaf collision could at worst hide *where* a change is, never *that* it happened.

### 2.4 Robust fingerprint: PROCESSED vs TAMPERED

Legitimate pipelines requantise and reformat, and any such step breaks a cryptographic hash (tested: ±1 DN noise, LSB clearing, lossless TIFF re-save, float round-trip; resampling or reprojection exceeds the tolerance and must be re-signed with a `processing_log` step). When the digest fails, the verifier compares current 8×8 block means μ with the signed fingerprint μ_ref and accepts the change as benign if, for every block of every band, |μ − μ_ref| ≤ 0.002·|μ_ref| + 2 DN. Within tolerance the tile is **PROCESSED**; otherwise **TAMPERED** (content edited) with the block map attached. ±1 DN noise and dropping the least-significant bit pass; a single pixel changed by a few hundred DN does not. A mean-preserving edit inside one block (e.g. a pixel shuffle) can pass the fingerprint — the self-test documents this — so PROCESSED is not a clean bill of health: the policy escalates a PROCESSED tile to SUSPECT already at the 5 % FPR forensic threshold (§2.6), and the changed block is still localised.

### 2.5 Emulated trust anchor, ledger, input hardening

* **Trust anchor.** `TrustAnchor` stands in for an HSM/TPM: the Ed25519 private key is stored as passphrase-encrypted PKCS#8 (scrypt key derivation + AES), next to a `trust_list.json` of public keys with `active`/`revoked` status. Verification consults only the trust list, so revoking a key immediately invalidates all of its manifests (`SIGNER_REVOKED`). The brief explicitly allows a software trust anchor; Phase 2 moves the key behind PKCS#11 (SoftHSM).
* **Replay ledger.** Each accepted tile (INTACT or PROCESSED) appends `{prev, manifest_id, content digest, claim_time}` with `hash = SHA-256(canonical entry)`, chained through `prev` as in Certificate Transparency logs [6]; `check_chain()` detects any rewrite or deletion. A known `manifest_id` raises `REPLAY_MANIFEST`; known *content* under a new manifest raises `REPLAY_CONTENT` — the insider who re-signs an old genuine tile with a new date. Exact-hash lookup alone is evadable — an insider can perturb an old tile by ±1 DN and re-sign it — so each ledger entry also stores the tile's robust block-mean fingerprint (inside the hash chain), and a tile whose fingerprint matches a *different* registered manifest within the benign-reprocessing tolerance raises `REPLAY_NEAR`. Any replay reason → REPLAY → REJECTED, whether or not the digest matches. The self-test covers the ±1 DN re-sign attack and checks that a genuinely different scene is not flagged.
* **Input hardening.** Before any pixel reaches a model: ndarray of shape 13×N×N, N a multiple of 8 and ≤ 1024, integer-valued, finite, DN in [0, 30000]; otherwise REJECTED (`BAD_SHAPE`, `BAD_DTYPE`, `NON_INTEGER`, `NON_FINITE`, `OUT_OF_RANGE`). A malformed envelope (bad base64, wrong schema, wrong algorithm) is REJECTED as `MANIFEST_MALFORMED`. **No bands, no trust:** a tile claiming Sentinel-2 origin but delivered as 3-band RGB cannot be cross-examined and fails the shape check; it is never silently routed to an RGB-only fallback.

### 2.6 Verdict policy

τ₁ and τ₅ are the forensic thresholds at 1 % and 5 % clean false-positive rate (§4.3).

| Seal status | Forensic score | Verdict | Action |
|---|---|---|---|
| REJECTED (malformed, unknown/revoked signer, bad signature) or REPLAY | any | **REJECTED** | quarantine; payout blocked |
| TAMPERED (content edited beyond fingerprint tolerance) | any | **TAMPERED** | quarantine; analyst gets Merkle block map + forensic heatmap |
| INTACT (digest matches, trusted signer) | s ≥ τ₁ | **SUSPECT** | seal valid but pixels look forged *before* signing (insider) → escalate |
| INTACT | s < τ₁ | **VERIFIED** | release |
| PROCESSED (digest differs, fingerprint within tolerance) | s ≥ τ₅ | **SUSPECT** | reprocessed and anomalous → analyst |
| PROCESSED | s < τ₅ | **PROCESSED** | release with note |
| NO_MANIFEST | s ≥ τ₁ | **TAMPERED** | unsigned and forensically forged → quarantine |
| NO_MANIFEST | τ₅ ≤ s < τ₁ | **SUSPECT** | analyst review |
| NO_MANIFEST | s < τ₅ | **UNVERIFIED** | no provenance, forensics clean; policy decides (default: hold for manual check) |

Thresholds are stricter where the seal provides more assurance (INTACT uses τ₁) and looser where it provides less (PROCESSED uses τ₅). In no row does a valid seal suppress the forensic score.

---

## 3 Signal and image processing: the witnesses

**Data representation.** EuroSAT — the official Track 3 reference dataset listed in the challenge resources, alongside ELA/Forensically (our baseline) and C2PA (our manifest template) — in its multispectral release EuroSAT-MS [4] provides 64×64 Sentinel-2 L1C patches with all 13 bands on the 10 m grid, in original digital numbers (reflectance × 10⁴). We work on this multispectral release rather than the RGB one: RGB EuroSAT is JPEG-compressed, and RGB-only detectors trained on it tend to learn compression artefacts that an attacker's JPEG re-save (laundering) erases. Band resolutions follow the Sentinel-2 MSI specification [8]: 10 m (B2, B3, B4, B8), 20 m (B5, B6, B7, B8A, B11, B12), 60 m (B1, B9, B10). Each witness (`tw/witnesses.py`) maps a tile x (DN/10⁴) to one or more 64×64 evidence maps (higher = more suspicious); eleven maps in total.

### 3.1 Physics witness — leave-one-band-out regression

Reflectance spectra lie close to a low-dimensional manifold (vegetation, soil, water, built-up), so each band is largely predictable from the other twelve. For each band b we fit a ridge regression (λ = 10⁻⁶) on clean training pixels only (3·10⁵ sampled pixels):

  x̂_b = w_bᵀ φ(x₋b),  φ(v) = [1, v, log(1 + 10·v), v²]  (37 features)

and standardise the residual with a robust scale σ_b = 1.4826·MAD: z_b(p) = |x_b(p) − x̂_b(p)| / σ_b. Maps: `phys_max` = max_b z_b, `phys_rgb` = mean over B4/B3/B2, `phys_coarse` = mean over the 20 m and 60 m bands. An RGB-only edit breaks the visible bands' relation to NIR/SWIR. This is, by design, the witness that the *spectral-lift* attacker (§5) targets.

### 3.2 Resolution-consistency witness (the "grid witness")

**Day-1 test and honest pivot.** The original plan assumed that upsampling the 20 m / 60 m bands onto the 10 m grid leaves a periodic resampling signature (Popescu–Farid [1]) whose phase a splice would break. We measured second-difference energy per phase (period 6 and 2) on 400 clean tiles. EuroSAT shows only **weak periodicity**: a ≈1.25× energy bump at one phase of period 6 in B1, ≈1.1× in B10 and the 20 m bands, nothing in the 10 m control band. That is too weak for a per-pixel phase detector on 64×64 patches, so we dropped the periodicity test.

**What we kept — the physics of resolution.** Whatever the interpolator, a band sensed at 20 m or 60 m *cannot contain a 10 m-sharp edge*: its point-spread function removed that energy. A splice, pasted object or generated region written into the coarse bands at 10 m resolution (or whose seam is created at 10 m) adds high-frequency energy the coarse bands should not have. With h_b = |∇²x_b| / (std(x_b) + 10⁻⁴) and B₅ a 5×5 box filter:

  `res60` = B₅[mean_{b∈60 m} h_b] / (B₅[mean_{b∈10 m} h_b] + 0.02), and `res20` likewise for the 20 m bands.

The ratio compares coarse-band sharpness with local scene sharpness, so genuinely textured areas (where the 10 m bands are also sharp) are not penalised; two absolute maps (`res60_abs`, `res20_abs`) catch fills that are too smooth. Its contribution is measured in the ablation (§6.5). The intuition for the adaptive spectral-lift attacker: lifted bands may be spectrally right, but they are spatially too sharp.

### 3.3 Atmosphere witness — ground-texture leakage

B1 (coastal aerosol, 443 nm), B9 (water vapour, 945 nm) and B10 (cirrus, 1375 nm) are atmosphere-dominated and sensed at 60 m; B10 sits in a strong water-absorption band and barely sees the ground. Their high-frequency content should be nearly uncorrelated with ground texture. A forger pasting ground pixels into all 13 bands drags ground texture into them. We compute the local normalised cross-correlation (7×7 window) between the Laplacian of each air band and of B4:

  ρ_b = B₇[g_a·g_r] / √(B₇[g_a²]·B₇[g_r²]),  `atmo_leak` = |mean_{b∈{B1,B9,B10}} ρ_b|.

### 3.4 Noise-level stationarity witness

Sensor noise within a 640 m × 640 m tile from one acquisition is close to stationary. Splices, interpolated fills and generated texture carry a different noise level. On the four 10 m bands we estimate local noise as the 7×7 mean of |x − med₃(x)| and score its log-deviation from the tile median: `noise_dev` = |log((n(p) + ε) / (median n + ε))|.

### 3.5 Clone witness — 13-band copy-move

Every 5×5×13 patch (per-band z-scored, mean-centred, 325-D) is projected to 24 dimensions with a fixed Gaussian random projection (Johnson–Lindenstrauss, seed 7). Queries on a stride-2 grid are matched against all 3,600 patches by exact nearest neighbour, excluding spatial neighbours (offset < 6 px). With nn the nearest-neighbour distance and e the patch energy: `clone` = clip(1 − nn/e, 0, 1) · min(e / median(e), 1). The second factor suppresses matches between flat, textureless patches (water, uniform fields), the main false-alarm source of classical copy-move detectors; using 13 bands makes accidental duplicates far rarer than in RGB. Flipped copies (30 % of our copy-move cases) are a known weakness of this matcher.

### 3.6 Spectral-outlier witness

`spec_out` is the per-pixel Mahalanobis distance of the 13-D spectrum from the tile median under the tile's own covariance; it flags foreign material without training.

---

## 4 Detector design

### 4.1 Two-stage fusion

1. **Pixel model (where).** Each of the 11 maps contributes three per-pixel features (raw, 9×9 box-smoothed, divided by tile median): 33 features. A `HistGradientBoostingClassifier` (200 iterations, 31 leaves) predicts the forgery mask; each forged tile contributes 48 forged + 48 untouched pixels, each clean tile 24 pixels. Output: a 64×64 heatmap.
2. **Tile model (whether).** Each map is summarised by its 50/95/99/100th percentiles and the p99/p50 ratio (55 features), plus three heatmap features (max, top-2 % mean, fraction > 0.5): 58 features. A second booster (300 iterations, 15 leaves, L2 = 1.0, learning rate 0.05) outputs the tile score s ∈ [0, 1].

Gradient-boosted trees were preferred to a CNN for Phase 1: they train in seconds on a CPU, need few examples, are small, and operate on interpretable physical features, so every verdict traces back to witness maps an analyst can inspect. They are also non-differentiable, which raises the cost of gradient-based evasion — we do not claim robustness from this (§8).

### 4.2 Splits and leakage control

The pool is the EuroSAT-MS Hugging Face parquet release. Splits are **by source tile**: a source and every forgery derived from it — including donors for its splices, drawn from the same split — stay in one split.

| Split | Use | Sources |
|---|---|---|
| PIX | physics-regression fit (clean only) + pixel model | 250 |
| TILE | tile model (disjoint from PIX, so tile features come from heatmaps the pixel model has not memorised) | 250 |
| VAL | threshold calibration (clean only) | 200 |
| TEST | every reported number | 400 |

The adaptive attacker's regression is fitted on a **different shard** (600 tiles of the HF `train` shard) that the defender never sees.

### 4.3 Calibration

τ₅ and τ₁ are the 95th and 99th percentiles of tile scores on clean VAL tiles. This is split-conformal calibration on authentic data only [13]: because VAL and TEST clean tiles are exchangeable and VAL never touches training, the false-alarm rate on new authentic tiles is bounded by α up to a finite-sample term of order 1/(n_val + 1) (using the ⌈(n+1)(1−α)⌉-th order statistic makes the bound exact). This matters because the challenge's second tie-break is the lower false-alarm rate, and the bound holds whatever the booster learned. The code uses exactly that order statistic (`conformal()` in `run_eval.py`); the realised test FPR still carries binomial uncertainty, reported as a bootstrap interval. We report the false-alarm rate these thresholds produce on clean TEST tiles, overall and per land-cover class, so a class that is systematically penalised becomes visible.

### 4.4 Held-out protocol

Training sees **only four attack types**: `splice`, `copy_move`, `inpaint`, `rgb_only`. Testing adds four generators never seen in training — `resample_splice`, `generate`, `smooth_splice`, `spectral_lift` — mirroring the jury's held-out patches. We hold out *generators*, not whole *families*: a resampled splice is still a splice and generative fill starts from an inpainting base, so held-out results measure generalisation across manipulation pipelines and parameters. The two adaptive generators were designed specifically to defeat individual witnesses.

---

## 5 Standard scenario and adversarial evaluation

### 5.1 Standard scenario (Track 3)

1. **Bind** — the provenance path is exercised by 42 adversarial cases (intact, reprocessed, edited, replayed, re-signed, revoked, malformed; §6.6) and by the replayable demo on real EuroSAT-MS tiles (`make demo`). The forensic evaluation below deliberately runs *without* manifests — the worst case, where the chain was stripped.
2. **Authenticate clean patches** — clean TEST tiles give the false-alarm rate.
3. **Detect** a resampled/spliced image, a copy-move alteration and a generated/inpainted region, scored *without* a manifest (forensic path only — the worst case where the chain was stripped).

### 5.2 Attack suite (`tw/attacks.py`)

Every attack takes a 13×64×64 tile and returns `(forged, mask)`; all randomness comes from one `numpy.random.default_rng(seed)` stream (seed 0; laundering noise is seeded from tile content), so every case can be regenerated. A splice donor is never the source tile itself. **Every forged or laundered tile is saved as a plausible L1C product before the detector sees it** — rounded to integer DN and clipped to each band's natural range (0.1–99.9th percentile of training pixels, widened to the source tile's own range so untouched pixels never change) — so the detector cannot exploit float values, negative overshoots or saturated zeros instead of forensic evidence.

| Attack | Role | Generation | Split |
|---|---|---|---|
| `splice` | standard: splicing | 12–32 px rectangle from a donor tile (same split), all 13 bands, random offsets | train + test |
| `resample_splice` | standard: resampling/splicing | donor rotated U(−30°, 30°) and scaled U(0.6, 1.6) (bicubic), then a 12–32 px rectangle pasted | **held out** |
| `copy_move` | standard: copy-move | 10–24 px rectangle copied within the tile to a non-overlapping position, all 13 bands; 30 % flipped | train + test |
| `inpaint` | standard: inpainted | random ellipse mask, per-band OpenCV inpainting, Telea [9] or Navier–Stokes (50/50) | train + test |
| `generate` | standard: generated region | Navier–Stokes base + Gaussian-correlated synthetic texture scaled to each band's own high-pass noise level (generative-fill stand-in) | **held out** |
| `rgb_only` | naive forger (A) | `splice` on B4/B3/B2 only; other 10 bands untouched | train + test |
| `smooth_splice` | adaptive (B), anti-seam/grid | splice snapped to the 6-px (60 m) grid, alpha-blended with a Gaussian-feathered (σ = 2 px) mask | **held out** |
| `spectral_lift` | adaptive (B), anti-physics | RGB splice; the other 10 bands *predicted from RGB* by a quadratic regression fitted on 2·10⁵ pixels of a different data shard | **held out** |

### 5.3 Laundering (evasion by post-processing)

Each of 80 TEST sources is forged with one of {splice, copy-move, inpaint, generate} (cycled); **both the clean and the forged tile** pass through each operation, so we measure whether laundering *creates* false alarms as well as whether it hides forgeries.

| Operation | Strengths (weak → strong) |
|---|---|
| Gaussian blur, σ (px) | 0.5, 0.8, 1.2 |
| Additive Gaussian noise, σ as a fraction of band std | 0.02, 0.05, 0.1 |
| Requantisation step (DN) | 16, 64, 128 |
| Resampling (area-downscale, bilinear upscale back), factor | 0.9, 0.75, 0.5 |

For each operation and strength: AUC, and TPR / FPR at the unchanged τ₅.

### 5.4 Metrics and baselines

Tile level: ROC-AUC per attack against clean TEST tiles, TPR at τ₁ and τ₅, clean FPR overall and per class. Pixel level: IoU and F1 of the heatmap at 0.5 against the mask. Ablation: the tile model retrained without each witness group and with each group alone (heatmap features removed throughout, for fairness). Baselines on the same TEST rows: (i) error-level analysis on JPEG-re-encoded RGB (q = 90; Forensically-style); (ii) IsolationForest on per-band mean/std, fitted on clean tiles (PyOD-style); (iii) an **RGB-only forensic learner** — the same booster on the same training rows, using only cues an RGB detector can see (SRM-like high-pass energy [2], noise inconsistency, ELA). Baseline (iii) isolates the value of the ten non-visible bands.

---

## 6 Results

On 400 held-out test source tiles, the fused detector reaches **tile AUC 0.977** overall, **0.972** on the Track 3 standard scenario (splice, resampled splice, copy-move, inpaint, generate) and **0.967** on the four generators never seen in training, at a clean false-alarm rate of 0.8 % / 3.0 % (1 % / 5 % validation thresholds). The same booster restricted to RGB cues reaches 0.710 (held-out 0.690); ELA reaches 0.576. Cost: 160 ms per tile on a laptop CPU, 1384 KB model. Bootstrap 95 % intervals over test source tiles: overall AUC [0.972, 0.981], held-out AUC [0.961, 0.973], clean FPR at τ₅ [1.4 %, 4.8 %].

### 6.1 Detection per attack

| Attack | Split | AUC | TPR @1 % FPR | TPR @5 % FPR | Pixel IoU | Pixel F1 | ELA AUC |
|---|---|---|---|---|---|---|---|
| splice | train-type | 0.996 | 89.5 % | 99.0 % | 0.449 | 0.606 | 0.626 |
| copy_move | train-type | 0.989 | 70.5 % | 90.8 % | 0.334 | 0.494 | 0.560 |
| inpaint | train-type | 0.992 | 86.2 % | 97.8 % | 0.685 | 0.797 | 0.500 |
| rgb_only | train-type | 0.972 | 62.5 % | 89.5 % | 0.638 | 0.753 | 0.649 |
| **resample_splice** | HELD-OUT | 0.997 | 93.0 % | 99.0 % | 0.460 | 0.617 | 0.648 |
| **generate** | HELD-OUT | 0.889 | 11.0 % | 33.5 % | 0.444 | 0.587 | 0.495 |
| **spectral_lift** | HELD-OUT | 0.998 | 96.5 % | 100.0 % | 0.503 | 0.656 | 0.646 |
| **smooth_splice** | HELD-OUT | 0.984 | 66.8 % | 85.8 % | 0.394 | 0.551 | 0.488 |

![ROC curves per attack](../outputs/fig/roc_per_attack.png)

*Figure 1 — Tile-level ROC per attack against clean TEST tiles; dashed: held-out generators.*

### 6.2 False alarms

Clean TEST tiles flagged: **0.8 %** at τ₁ and **3.0 %** at τ₅.

| Land cover | FPR at τ₅ |
|---|---|
| AnnualCrop | 8.5 % |
| Forest | 0.0 % |
| HerbaceousVegetation | 0.0 % |
| Highway | 5.4 % |
| Industrial | 2.8 % |
| Pasture | 4.0 % |
| PermanentCrop | 0.0 % |
| Residential | 0.0 % |
| River | 11.8 % |
| SeaLake | 0.0 % |

### 6.3 Baselines

| Detector | AUC (all) | AUC (held-out) | splice | copy_move | inpaint | rgb_only | resample_splice | generate | spectral_lift | smooth_splice |
|---|---|---|---|---|---|---|---|---|---|---|
| ELA on RGB (Forensically-style) | 0.576 | 0.569 | 0.626 | 0.560 | 0.500 | 0.649 | 0.648 | 0.495 | 0.646 | 0.488 |
| IsolationForest on band stats (PyOD-style) | 0.534 | 0.544 | 0.583 | 0.499 | 0.496 | 0.517 | 0.583 | 0.497 | 0.557 | 0.539 |
| RGB-only forensic learner (same booster) | 0.710 | 0.690 | 0.779 | 0.554 | 0.821 | 0.768 | 0.784 | 0.496 | 0.796 | 0.683 |
| Thirteen Witnesses (ours) | 0.977 | 0.967 | 0.996 | 0.989 | 0.992 | 0.972 | 0.997 | 0.889 | 0.998 | 0.984 |

![AUC per attack, ours vs baselines](../outputs/fig/auc_vs_baselines.png)

*Figure 2 — Per-attack AUC of Thirteen Witnesses vs ELA, IsolationForest and the RGB-only learner.*

### 6.4 Laundering and evasion

| Laundering | AUC | TPR at τ₅ | FPR at τ₅ (clean, laundered) |
|---|---|---|---|
| blur@0.5 | 0.933 | 75.0 % | 5.0 % |
| blur@0.8 | 0.824 | 62.5 % | 16.2 % |
| blur@1.2 | 0.735 | 61.3 % | 27.5 % |
| noise@0.02 | 0.974 | 76.2 % | 1.2 % |
| noise@0.05 | 0.938 | 62.5 % | 1.2 % |
| noise@0.1 | 0.774 | 48.8 % | 5.0 % |
| requant@16 | 0.926 | 72.5 % | 3.8 % |
| requant@64 | 0.796 | 65.0 % | 17.5 % |
| requant@128 | 0.724 | 67.5 % | 31.2 % |
| resample@0.9 | 0.865 | 66.2 % | 7.5 % |
| resample@0.75 | 0.842 | 61.3 % | 13.8 % |
| resample@0.5 | 0.758 | 60.0 % | 21.2 % |

![Laundering curves](../outputs/fig/laundering.png)

*Figure 3 — AUC and FPR at τ₅ vs laundering strength, applied to both clean and forged tiles.*

### 6.4b Leave-one-family-out — the hardest generalisation test

Held-out *generators* (§4.4) share a family with a training attack. To answer "what if the jury's held-out attack belongs to a family you never trained on?", we retrain the tile model with an **entire attack family removed** and test only on that family (`python -m tw.lofo`; witness-map statistics only — heatmap features dropped because the pixel model saw all training families; same source-tile split, fresh forgeries). TPR is at the 5 % false-alarm point of the test clean tiles.

*200 training and 200 test source tiles.*

| Family removed from training | Attack tested | AUC | TPR @5 % FPR |
|---|---|---|---|
| splice family (splice, resample, smooth, spectral-lift, RGB-only) | splice | 0.991 | 96.0 % |
| splice family (splice, resample, smooth, spectral-lift, RGB-only) | resample_splice | 0.988 | 94.5 % |
| splice family (splice, resample, smooth, spectral-lift, RGB-only) | smooth_splice | 0.958 | 84.0 % |
| splice family (splice, resample, smooth, spectral-lift, RGB-only) | spectral_lift | 0.997 | 98.5 % |
| splice family (splice, resample, smooth, spectral-lift, RGB-only) | rgb_only | 0.654 | 14.0 % |
| copy-move | copy_move | 0.896 | 59.5 % |
| inpaint / generate | inpaint | 0.853 | 26.0 % |
| inpaint / generate | generate | 0.724 | 21.5 % |

**Reading.** With *no* splice of any kind in training, splices, resampled splices, feathered grid-aligned splices and spectral lifts are still caught at AUC ≈ 0.96–1.00: the resolution and atmosphere witnesses encode physics, not attack templates. Two cases degrade and we report them plainly: a never-seen **RGB-only edit** (≈ 0.65 — the physics witness flags it, but the booster has not learned to trust that witness without examples), and the **fill family** when *neither* inpainting nor generation was seen (≈ 0.85 / ≈ 0.72). Copy-move without any copy-move training stays at ≈ 0.90. The lesson for the jury's held-out set: train on every family the brief names (we do), and treat fills as the Phase 2 priority.

### 6.5 Ablation by witness

| Configuration | AUC (all) | AUC (held-out) |
|---|---|---|
| all witnesses (no heatmap feats) | 0.951 | 0.943 |
| without physics | 0.939 | 0.945 |
| only physics | 0.591 | 0.566 |
| without resolution | 0.912 | 0.905 |
| only resolution | 0.911 | 0.915 |
| without atmosphere | 0.931 | 0.905 |
| only atmosphere | 0.830 | 0.904 |
| without noise | 0.949 | 0.941 |
| only noise | 0.655 | 0.643 |
| without clone | 0.948 | 0.945 |
| only clone | 0.635 | 0.621 |
| without spectral | 0.950 | 0.941 |
| only spectral | 0.579 | 0.601 |
| full (with heatmap feats) | 0.977 | 0.967 |

![Ablation](../outputs/fig/ablation.png)

*Figure 4 — Overall and held-out AUC without each witness group, and with each group alone.*

### 6.6 Provenance and security checks

**42/42 adversarial provenance cases pass** (`python -m tw.selftest`; full table in `outputs/security_selftest.md`).

| Case | Expected | Obtained | Result |
|---|---|---|---|
| authentic tile, intact | INTACT | INTACT | PASS |
| single-pixel edit B4(37,21) +1500 DN | TAMPERED, block (4,2), band B4 | TAMPERED CONTENT_EDITED | PASS |
| 16x16 splice (all bands) at rows 16-31, cols 24-39 | TAMPERED, 2x2 blocks localised | TAMPERED CONTENT_EDITED | PASS |
| pixel shuffle inside one block (mean-preserving) | PROCESSED (known limit: block-mean fingerprint), block (0,7) localised | PROCESSED | PASS |
| band reorder (B2<->B3) | TAMPERED, bands B2,B3 | TAMPERED CONTENT_EDITED | PASS |
| manifest of tile A presented with tile B | TAMPERED | TAMPERED CONTENT_EDITED | PASS |
| requantization: +-1 DN noise | PROCESSED | PROCESSED BENIGN_REPROCESSING | PASS |
| bit-depth reduction (LSB cleared) | PROCESSED | PROCESSED BENIGN_REPROCESSING | PASS |
| lossless re-save (zlib TIFF, HWC layout) | INTACT | INTACT | PASS |
| reflectance float round-trip (x/1e4 -> *1e4) | INTACT | INTACT | PASS |
| manifest stripped | NO_MANIFEST | NO_MANIFEST MANIFEST_MISSING | PASS |
| signature single bit-flip | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |
| claim date swapped, not re-signed | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |
| Merkle leaf edited to hide a change | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |
| re-signed by unknown key (rogue-99) | REJECTED UNKNOWN_SIGNER | REJECTED UNKNOWN_SIGNER | PASS |
| rogue key claiming trusted key id | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |
| signed by revoked key | REJECTED SIGNER_REVOKED | REJECTED SIGNER_REVOKED | PASS |
| sign with wrong passphrase | key unseal refused | key unseal refused | PASS |
| algorithm downgrade (alg=none) | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |
| replay same envelope twice | INTACT then REPLAY | INTACT then REPLAY REPLAY_MANIFEST | PASS |
| same pixels re-signed with new date (valid insider key) | REPLAY REPLAY_CONTENT | REPLAY REPLAY_CONTENT | PASS |
| old tile +-1 DN, re-signed with new date (evades exact hash) | REPLAY REPLAY_NEAR | REPLAY REPLAY_NEAR | PASS |
| different scene signed later (no false replay) | INTACT | INTACT | PASS |
| replay -> verdict policy | REJECTED | REJECTED | PASS |
| wrong shape (13,64,48) | REJECTED BAD_SHAPE | REJECTED BAD_SHAPE | PASS |
| wrong band count (12 bands) | REJECTED BAD_SHAPE | REJECTED BAD_SHAPE | PASS |
| NaN injection (float32) | REJECTED NON_FINITE | REJECTED NON_FINITE | PASS |
| Inf injection (float64) | REJECTED NON_FINITE | REJECTED NON_FINITE | PASS |
| fractional DN injection (truncation collision) | REJECTED NON_INTEGER | REJECTED NON_INTEGER | PASS |
| out-of-range value (negative DN) | REJECTED OUT_OF_RANGE | REJECTED OUT_OF_RANGE | PASS |
| out-of-range value (65535 DN) | REJECTED OUT_OF_RANGE | REJECTED OUT_OF_RANGE | PASS |
| object array input | REJECTED BAD_DTYPE | REJECTED BAD_DTYPE | PASS |
| truncated / malformed manifest JSON | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |
| malformed base64 signature | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |
| truncated signature (5 bytes) | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |
| manifest missing signer field | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |
| ledger tampering (edit / delete entry) | clean=True edited=False deleted=False | clean=True edited=False deleted=False | PASS |
| insider signs forged tile, high forensic score | seal INTACT, verdict SUSPECT | seal=INTACT verdict=SUSPECT | PASS |
| authentic tile, low forensic score | verdict VERIFIED | seal=INTACT verdict=VERIFIED | PASS |
| unsigned tile, high forensic score | verdict TAMPERED | seal=NO_MANIFEST verdict=TAMPERED | PASS |
| reprocessed tile, mid forensic score | verdict SUSPECT | seal=PROCESSED verdict=SUSPECT | PASS |
| CLI keygen/sign/verify (.npy, env passphrase) | rc=0 VERIFIED | rc=0 verdict=VERIFIED mode=seal-only | PASS |

### 6.7 Reading the results — strengths and honest weak spots

* **The extra bands carry the decision.** With the same booster and training rows, RGB-only cues reach AUC ≈ 0.71 and ELA ≈ 0.58, against ≈ 0.98 for the 13-band witnesses. The gap is largest on the attacks a fraudster would actually use: copy-move (RGB ≈ 0.55 vs ≈ 0.99) and the feathered, grid-aligned splice (≈ 0.68 vs ≈ 0.98).
* **The adaptive attackers fail for the reason we predicted.** Spectral lift — non-visible bands *regressed from RGB on real data* — is caught with AUC ≈ 1.00: the predicted bands are spectrally plausible but spatially too sharp for 20 m / 60 m bands. In the ablation, physics alone is weak (≈ 0.59) but the resolution and atmosphere witnesses are the two that hurt most when removed (≈ 0.91 and ≈ 0.93 vs ≈ 0.95 for all witnesses), and the atmosphere witness alone reaches ≈ 0.90 on the held-out set: the forger's blind spot is real.
* **The pixel heatmap adds ≈ +0.03 AUC** over tile statistics alone (0.951 → 0.977), so localisation is not decoration: the tile decision uses it.
* **Weakest attack: `generate`** (AUC ≈ 0.89, but only ≈ 34 % of generated fills caught at the 5 % threshold). A fill with matched noise level and smooth structure leaves the weakest traces; this is the Phase 2 priority (learned 13-band witness, real LaMa/diffusion fills).
* **Localisation is seam-centred.** Pixel IoU is 0.33–0.68: the heatmap lights up the *boundary* of a splice (where the resolution witness fires) more than its interior (Figure 5). That is the right evidence for an analyst, but it understates IoU; a U-Net localiser over the witness maps is planned.
* **Laundering trades detection for false alarms.** Mild laundering (blur σ 0.5, 2 % noise, 16-DN requantisation) keeps AUC ≈ 0.93–0.97 at ≈ 1–5 % clean FPR. Strong laundering (blur σ 1.2, 128-DN requantisation) destroys the 10 m detail the witnesses rely on and raises clean FPR at the original threshold to 28–31 %; the forger also destroys the evidential value of the tile, and the verdict policy routes such tiles to an analyst rather than auto-denying a claim. The replayable demo shows this rule on the detector's weakest clean tile (scenario 7).
* **False alarms per class** range from 0 % (Forest, Herbaceous, PermanentCrop, Residential, SeaLake) to ≈ 12 % (River) at τ₅: rivers' thin, sharp water/land edges are the closest natural mimic of a splice seam — the class to watch in a flood-insurance deployment, and the reason SUSPECT routes to an analyst instead of denying a claim.

### 6.8 Qualitative examples

![Examples](../outputs/fig/qualitative_0.png)

*Figure 5 — RGB composite, ground-truth mask, fused heatmap and witness maps (physics, resolution-20 m, atmosphere, clone, noise) for clean, splice, copy-move, inpaint, generate and spectral-lift cases.*

---

## 7 Feasibility, affordability and local execution

| Measure | Value |
|---|---|
| Forensic analysis per 64×64×13 tile (mean / p95) | 160 / 235 ms |
| Process RSS during evaluation | 797 MB |
| Serialised detector (physics + 2 boosters) | 1384 KB |
| Seal: sign / verify intact / verify + localise tampered | 8.6 / 2.9 / 4.2 ms |
| Manifest size vs raw tile | 14035 B vs 106496 B (13.2%) |
| Full evaluation runtime | 19 min |
| CPU | Intel64 Family 6 Model 158 Stepping 10, GenuineIntel (8 threads), no GPU |

* **What the numbers cover:** latency is the forensic path only (6 witnesses + 2 boosters on one 64×64×13 tile, single process); seal cost is measured separately by the self-test; memory is the peak RSS of the whole evaluation process including the cached dataset, i.e. an upper bound for a verifier.
* **Hardware:** CPU-only laptop; no GPU, no purchased HSM/TPM; the trust anchor is emulated in software as the brief allows. All dependencies are free and open source (NumPy, SciPy, OpenCV, scikit-learn, `cryptography`, PyArrow, psutil, matplotlib).
* **Model:** a physics regression (13 × 37 weights) and two gradient-boosted ensembles, serialised together.
* **Security overhead:** the manifest is dominated by the 832 packed 64-bit Merkle leaves; its ratio to the raw tile is set by the block size, so 16×16 blocks would cut it about fourfold at coarser localisation. The signature itself is 64 bytes.

---

## 8 Limitations and honest failure modes

1. **Synthetic forgeries.** All manipulations are produced by our code; `generate` is a texture-matched stand-in, not a diffusion model, and `spectral_lift` uses a quadratic regression, not a learned generator. Real generative fill may have a different signature. Partial mitigation: half of the generators are held out at test time.
2. **Class coverage.** All ten EuroSAT classes are covered (AnnualCrop, Forest, HerbaceousVegetation, Highway, Industrial, Pasture, PermanentCrop, Residential, River, SeaLake), including River and SeaLake — the classes a fake-flood claim relies on. The evaluation uses the two Hugging Face *test* shards (5,400 tiles) as the pool; the remaining 21,600 EuroSAT tiles are unused here.
3. **False alarms on real disasters — the most dangerous failure.** A detector that learns "unusual = forged" may flag real floods, burn scars, snow and clouds, denying legitimate claims exactly when the insurance exists. FPR on such *rare-but-real* tiles is not yet measured; until it is, SUSPECT/TAMPERED verdicts route to an analyst and never deny a claim automatically.
4. **No white-box attack on the booster yet.** Our adaptive attackers are grey-box (they know the physics, not the trained model). Trees are non-differentiable, but surrogate or decision-based attacks are possible; Phase 2.
5. **Tile size.** 64×64 px (640 m) limits noise and clone statistics and enlarges border effects; forgeries cover 2.5–25 % of the tile.
6. **No geographic split.** The HF release carries no coordinates; the split is by source tile, not by location.
7. **Cryptographic scope.** Truncated Merkle leaves are for localisation only. The emulated anchor protects the key with a passphrase only; revocation is manual. A mean-preserving edit inside 8×8 blocks of a *signed* tile passes the fingerprint (documented in the self-test); the policy mitigates it by applying the stricter τ₅ to every PROCESSED tile.
8. **Semantic truth is out of scope** beyond replay: a genuine, unedited tile of the wrong date or place is caught only if the same (or a near-identical, within ±2 DN per block mean) scene was registered in the ledger before. The near-duplicate lookup is a linear scan; Phase 2 indexes it (e.g. locality-sensitive hashing on the fingerprint) for archive-scale ledgers.
9. **Held-out generators, not held-out families.** Our held-out attacks are new pipelines within the standard families (a resampled splice is still a splice; generative fill starts from an inpainting base). Leave-one-family-out validation and external generators are Phase 2. The adaptive attacker's regression is fitted on a different shard that covers fewer land-cover classes than the test pool, which may make spectral lift slightly easier to catch than with class-matched attacker data.
10. **Statistical resolution.** With 200 validation tiles, the 1 % threshold rests on a handful of tiles; we therefore report bootstrap 95 % intervals (resampling test *source tiles*) for the headline AUCs and false-alarm rates.

---

## 9 Phase 2 roadmap

1. **Full-resolution data:** crops of complete Sentinel-2 L1C products from the Copernicus Browser — native 20/60 m bands *before* resampling (making the resolution witness exact), real geolocation for a geographic split, larger tiles.
2. **Rare-but-real set:** real flood, burn-scar, snow and cloud tiles plus all ten EuroSAT classes; FPR reported separately.
3. **Learned 13-band witness:** a small U-Net with a Sentinel-2-pretrained 13-channel encoder (SSL4EO-S12 ResNet-18 [15], via TorchGeo / segmentation-models-pytorch, CPU-trainable on 64×64) trained on our attack generator *with laundering augmentation*, fed to the booster as a seventh witness; the ablation must show the physical witnesses still add value.
4. **Realistic generative attackers:** LaMa inpainting (ONNX, CPU) [16] applied across band triplets, and diffusion-generated RGB content (DiffusionSat [14]) with regression-filled remaining bands; plus leave-one-family-out validation and external RGB satellite-forgery sets as a cross-domain stress test.
5. **Adaptive black-box evasion:** HopSkipJump / decision-based attacks against the booster (Adversarial Robustness Toolbox), followed by adversarial retraining; evasion curves vs budget. Mondrian (per-class) conformal thresholds so no land-cover class carries an outsized false-alarm burden.
6. **Production trust stack:** official C2PA manifests via `c2pa-python` with our per-band Merkle as a custom assertion (verifiable by the jury with `c2patool`); non-exportable key behind PKCS#11 (SoftHSMv2); in-toto attestations for each processing step; ledger head anchored by RFC 3161 timestamping when online.
7. **Analyst dashboard:** verdict, Merkle block map, heatmap and per-witness explanations side by side.
8. **Live demo:** a forged-flood claim on a crop parcel, blocked end to end in real time.

---

## 10 Reproducibility

* **One command:** `make eval` (= `python -m tw.run_eval --n-pix 250 --n-tile 250 --n-val 200 --n-test 400 --n-launder 80`) downloads the public EuroSAT-MS parquet shards (`blanchon/EuroSAT_MSI` on Hugging Face), caches them, and writes `outputs/results.json`; `make figures selftest demo` regenerates the figures, the security table and the replayable demo; `python -m tw.fill_report` rebuilds this report from those files.
* **Seeds:** global `default_rng(0)` (splits, sampling, all attack parameters, donors); attacker data seed 1; clone projection seed 7; all boosters and IsolationForest `random_state = 0`.
* **Environment:** Python 3.11, pinned `requirements.txt`, CPU only; runtime and CPU identifier recorded in `results.json`.

---

## References

[1] A. C. Popescu and H. Farid, "Exposing digital forgeries by detecting traces of resampling," *IEEE Trans. Signal Processing*, 53(2):758–767, 2005.
[2] J. Fridrich and J. Kodovský, "Rich models for steganalysis of digital images," *IEEE Trans. Information Forensics and Security*, 7(3):868–882, 2012.
[3] Coalition for Content Provenance and Authenticity, *C2PA Technical Specification*, v2.x, 2024.
[4] P. Helber, B. Bischke, A. Dengel and D. Borth, "EuroSAT: A novel dataset and deep learning benchmark for land use and land cover classification," *IEEE JSTARS*, 12(7):2217–2226, 2019.
[5] D. J. Bernstein, N. Duif, T. Lange, P. Schwabe and B.-Y. Yang, "High-speed high-security signatures," *J. Cryptographic Engineering*, 2(2):77–89, 2012.
[6] B. Laurie, A. Langley and E. Kasper, "Certificate Transparency," IETF RFC 6962, 2013.
[7] R. C. Merkle, "A digital signature based on a conventional encryption function," *CRYPTO '87*, LNCS 293, pp. 369–378, 1987.
[8] European Space Agency, *Sentinel-2 User Handbook*, 2015.
[9] A. Telea, "An image inpainting technique based on the fast marching method," *J. Graphics Tools*, 9(1):23–34, 2004.
[10] J. Horváth, D. Güera, S. K. Yarlagadda, P. Bestagini, F. M. Zhu, S. Tubaro and E. J. Delp, "Anomaly-based manipulation detection in satellite images," *CVPR Workshops*, 2019.
[11] J. Horváth, S. Baireddy, H. Hao, D. Mas Montserrat and E. J. Delp, "Manipulation detection in satellite images using vision transformer," *CVPR Workshops*, 2021.
[12] B. Zhao, S. Zhang, C. Xu, Y. Sun and C. Deng, "Deep fake geography? When geospatial data encounter Artificial Intelligence," *Cartography and Geographic Information Science*, 48(4):338–352, 2021.
[13] A. N. Angelopoulos and S. Bates, "A gentle introduction to conformal prediction and distribution-free uncertainty quantification," arXiv:2107.07511, 2021.
[14] S. Khanna et al., "DiffusionSat: A generative foundation model for satellite imagery," *ICLR*, 2024.
[15] Y. Wang et al., "SSL4EO-S12: A large-scale multimodal, multitemporal dataset for self-supervised learning in Earth observation," *IEEE Geoscience and Remote Sensing Magazine*, 2023.
[16] R. Suvorov et al., "Resolution-robust large mask inpainting with Fourier convolutions (LaMa)," *WACV*, 2022.
