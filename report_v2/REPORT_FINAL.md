# Thirteen Witnesses

## Verifying Sentinel-2 evidence before anyone acts on it

**TSYP14 Technical Challenge "Ground Truth Under Attack: Securing the Earth Observation Chain" · Track 3 "Trust the
Pixel" · Final-phase report**

Team **3 Hours** · Members: Dhia zrelli , Sarah farjallah  · 10 December 2026

> **Fakes are made for human eyes. Satellites have thirteen.**

Every number in this report comes from a result file in the repository, and each table names its source. The full
technical report, with every per-family, per-class and per-strength table, is [`report_v2/REPORT.md`](REPORT.md).

---

## At a glance

**The problem.** Satellite tiles are now used as evidence: a parametric crop-insurance payout fires when imagery shows
a flooded field. A fraudster who edits a healthy field to look flooded, or an insider who signs a doctored tile, gets
paid, and nothing in the pipeline notices. The image looks plausible, so the failure is silent.

**The idea.** A Sentinel-2 L1C tile is not a photograph. It is **13 spectral bands** sensed at 10 m, 20 m and 60 m,
three of which look at the air rather than the ground. Physics and the sensor's geometry bind every band to the
others. Image editors and AI generators work on what humans see. A forger therefore has to fool **thirteen
independent witnesses at once**, and that is where we catch them.

**The system.** Every tile goes down two independent paths:

1. **Provenance** proves *who* produced the tile and *where* it changed since: an Ed25519 seal, a SHA-256 hash per
   band, a Merkle tree over 8×8 blocks, an official C2PA manifest with trusted time, key revocation and a replay ledger.
2. **Forensics** proves whether the pixels are *physically possible*: six physical witnesses, two gradient-boosted
   models, a heatmap and a calibrated score. It always runs, so **a valid signature never silences it**, which is how
   an insider who signs a forged tile gets caught.

**Five numbers.**

| Result | What it shows |
|---|---|
| **0.995 AUC** on 8 classical attack families, confirmed at **0.9948** on a sealed split of 2,161 tiles opened once after the freeze | detection holds on data we never tuned on |
| **97 %** of Stable Diffusion forgeries on all 13 bands caught, a generator the model **never saw** in training | the physics generalises; Phase 1 caught 51 % |
| **49 / 49** adversarial provenance test cases pass, tagged by kill-chain stage | every trust-chain attack we could build is stopped |
| **0 of 7** forgeries paid out in an end-to-end attack run over HTTP; the honest claim was paid | the whole chain works, not just the model |
| **~165 ms** per tile on a laptop CPU, **205 MB** memory, no GPU, nothing leaves the machine | deployable as is |

**Where to find each criterion.**

| Final-phase criterion (points) | Section |
|---|---|
| End-to-end functional prototype (20) | §2 The prototype |
| Provenance / security control (15) | §4 Architecture, §7.5 self-test, §7.6 kill-chain simulation |
| Processing & local detection (15) | §5 The six witnesses, §6 Detection |
| Held-out standard attack & evasion (20, first tie-break) | §7 Adversarial validation |
| Metrics, efficiency & accessibility (10) | §8 False alarms and cost |
| Documentation & reproducibility (10) | §10 Reproducibility, Appendix A |

---

## 1. The threat: a silent fraud

### 1.1 Scenario

A pipeline takes a Sentinel-2 tile as evidence and acts on it: an insurer pays, an agency releases aid, an analyst
files a damage report. Our reference data is the track's official dataset, **EuroSAT-MS**: 21,600 Sentinel-2 L1C
tiles, 64×64 px at 10 m, all 13 bands, 10 land-cover classes.

For each tile, the system answers three questions: **Is it genuine? If not, how do we know?** (which check failed,
which 8×8 blocks changed, which physical witnesses disagree) **And at which step of the attack did we stop it?**

### 1.2 Three adversaries

| Adversary | What they can do |
|---|---|
| **A. The fraudster** | Edits pixels with common tools: splice, clone, inpainting, diffusion fill. Strips metadata. Has no keys |
| **B. The informed forger** | Knows Sentinel-2 physics and our method. Edits all 13 bands, predicts the invisible bands from RGB, launders the result, and can query our score to optimise against it |
| **C. The insider** | Sits in the processing chain. Signs a forged tile with a real key, replays an old tile under a new date, or keeps using a stolen key |

Compromise of the satellite itself or of ESA's ground segment is out of scope.

### 1.3 Integrity is not truth, and we say which one we check

We keep two questions apart, as the Track 3 brief asks:

- **Post-capture integrity:** are these the pixels that were captured and signed? The seal answers this exactly for
  signed tiles; forensics estimates it for unsigned ones.
- **Semantic truth:** does the scene show what its metadata claims? An authentic tile can still be the wrong evidence
  (an old acquisition, a neighbouring field). We cover the parts of this that are attacks: replayed and re-dated tiles,
  and the acquisition date bound by a trusted timestamp. What the scene *means* is the downstream model's job.

### 1.4 STRIDE

| Threat | In this chain |
|---|---|
| Spoofing | A tile claims a Sentinel-2 origin or a signer it never had |
| Tampering | Pixel edits: the core of the challenge |
| Repudiation | No record of who signed or processed what, or when |
| Information disclosure | Not a concern for public imagery; our keys never leave the laptop |
| Denial of service | Malformed files that crash the verifier; false alarms that flood analysts |
| Elevation of privilege | An insider re-signing forged tiles, or a stolen signing key |

### 1.5 The kill chain: when each control acts

STRIDE says *what* can go wrong. The kill chain says *when* we stop it. Every verdict the system returns is tagged
with the stage at which the file was stopped.

| Stage | What the attacker does | Our control | Verdict | Test cases |
|---|---|---|---|---|
| 1 Reconnaissance | Learns how we verify | None: we assume the attacker knows our method | — | — |
| 2 Weaponization | Builds and launders the forgery offline | We build the same weapons first and train on them (§7) | — | — |
| 3 Delivery | Submits the tile: seal kept, stripped, re-signed or malformed | Input adapter, signature and signer checks, C2PA trust chain | REJECTED, NO_MANIFEST | 22 |
| 4 Exploitation | Forged pixels accepted as true | Per-band hashes, Merkle block map, six witnesses | TAMPERED, SUSPECT | 7 |
| 5 Installation | An insider signs the forgery so it becomes a trusted record | Forensics on signed tiles; the ledger only registers clean tiles | **SUSPECT** (valid seal, forged pixels) | 2 |
| 6 Command & control | A stolen key is reused | Trust list with revocation, judged on trusted time | `SIGNER_REVOKED` | 4 |
| 7 Actions on objectives | The payout fires, or the same evidence is claimed twice | Verdict policy quarantines; replay ledger | `REPLAY_*` | 5 |

---

## 2. The prototype: what the jury can run

Everything runs locally on a laptop CPU. No GPU, no cloud, no data leaves the computer.

### 2.1 Analyst dashboard

`start_app.bat` (or `python -m tw.service`) opens a dashboard at <http://127.0.0.1:8013>.

- **Evidence.** Drop a tile (`.npy`, 13-band GeoTIFF, PNG or JPEG) and, if it has one, its manifest. The answer comes
  back in about 165 ms: the **verdict**, the **action** (release, analyst, quarantine), the **kill-chain stage**, the
  **8×8 blocks whose seal broke**, the **forgery heatmap** and the **six witness maps**, with every reason in plain
  words.
- **Live attack.** Click anywhere on one of four real signed tiles to splice, copy-move, edit only the visible bands,
  inpaint, or run LaMa AI inpainting on all 13 bands. Optionally strip the manifest or turn on the double-claim ledger.
  The jury forges a tile themselves and watches it get caught.
- **Kill chain.** One button replays the full attack over HTTP (§7.6).

### 2.2 Ready-made test files

`samples/` holds eleven files built from one benchmark tile never used in training. The expected verdicts are in
`samples/expected.csv`.

| File | What it is | Verdict |
|---|---|---|
| `01_genuine_signed.npy` + manifest | genuine, signed at the source | **VERIFIED** |
| `02_spliced_after_signing.npy` + manifest | 26×26 px of lake water pasted in after signing | **TAMPERED**, with the changed blocks |
| `03_ai_fill_unsigned.npy` | Stable Diffusion repaint on all 13 bands, no manifest | **TAMPERED** (score 0.99) |
| `04_spliced_unsigned.npy` | the splice, no manifest | **TAMPERED** (score 1.00) |
| `05`, `06` | genuine, unsigned (`.npy` and TIFF) | UNVERIFIED: clean, held for a check |
| `07_genuine_rgb.png` | genuine, 3 bands only | TAMPERED: an RGB-fallback **false alarm**, shown on purpose |
| `08_ai_fill_rgb.png` | the Stable Diffusion fill, 3 bands | TAMPERED |
| `09`, `10` | genuine with a preparation error (wrong band order, +1000 DN offset) | UNVERIFIED, higher score |
| `11_twelve_bands_L2A.npy` | an L2A product (12 bands) | REJECTED (`UNSUPPORTED_BANDS`) |

Uploading `01` twice returns REJECTED (`REPLAY_MANIFEST`) the second time.

### 2.3 Batch mode and command line

- `python -m tw.batch <folder>` writes `results.csv` (one row per file: format, seal, score, thresholds, verdict,
  action, kill-chain stage, C2PA signer and timestamp, time) and a `summary.md`. A broken file costs one row, never the
  run. This is how the jury's held-out patches will be scored.
- `python -m tw.cli keygen / sign / verify` covers single tiles, with a heatmap PNG output.

### 2.4 The chain on the table: hardware demo

Three ESP32 boards act out the whole chain live:

```
 ESP32 #1 "Sentinel-2 downlink" --Wi-Fi--> [attacker in the middle] --> laptop ground station --> ESP32 #2 payout gate
   real 13-band tiles, sealed at          jury presses a button        seal checks + 13-band        servo, LEDs,
   the source (Ed25519)                   on ESP32 #2                  forensics + verdict          buzzer, LCD
 ESP32-CAM "field drone": photographs a printed map, sealed at capture
```

| Button | What the attacker does in transit | What stops it |
|---|---|---|
| HONEST | nothing | gate opens: seal intact, forensics clean |
| SPLICE | pastes a real lake patch ("fake flood") | the seal: changed 8×8 blocks shown in red; forensics also fires |
| AI FILL | replaces part of the tile with a Stable Diffusion fill | the seal; forensics also fires |
| REPLAY | re-sends an older genuine, correctly signed transmission | sequence number already used |
| STOLEN KEY | forges a tile and signs it with a stolen key | the key was revoked before the signature arrived |
| UNSIGNED | legacy feed with no seal, plus an AI edit | the 13-band forensic detector alone |

**Only the honest pass opens the gate.** Every button runs through the real verification code and the real detector;
the dashboard self-test passes every attack on every demo tile (**24/24**). Without hardware,
`python -m tw.edge serve --emulate` runs the same demo in a browser.

### 2.5 Tested on the frozen code

On the frozen submission code: **19/19** unit tests, **49/49** provenance self-test cases, **24/24** dashboard
self-test cases. A clean install into a fresh virtual environment was checked: the 19 tests pass and `start_app.bat`
serves the dashboard and runs the kill chain. Logs: `outputs_p2e/logs/`.

---

## 3. Two paths, one verdict

![Architecture](fig/fig6_architecture.png)

*Figure 1. Every file goes through the input adapter, then down both paths. Drawn from the code: `tw/batch.py`,
`tw/provenance.py`, `tw/c2pa_seal.py`, `tw/fusion.py`.*

The two paths answer different questions and fail in different ways, which is why we need both:

- **The seal is exact but needs cooperation.** It proves that not one bit changed since signing and says *where* a
  change happened, down to the band and the 8×8 block. But it cannot help with an unsigned tile, and it cannot tell
  that an insider signed a forgery.
- **Forensics needs no cooperation but is statistical.** It works on any tile, signed or not, and it catches the
  insider. But it gives a probability, and a determined attacker with score access can push it down (§7.4).

Combined, the weaknesses cancel: a laundered or evasion-tuned forgery breaks the seal, and a signed forgery still
fails the physics.

---

## 4. Provenance and the trust anchor

### 4.1 Input adapter: the first gate

`tw/io.py` decides the file type from its first bytes, never from its extension, and accepts `.npy`, 13-band
GeoTIFF, PNG and JPEG. Anything else gets a **named rejection** instead of a crash: `UNKNOWN_FORMAT`, `DECODE_FAILED`,
`UNSUPPORTED_BANDS`, `TOO_LARGE`, `TOO_MANY_PIXELS`… Before any model sees the pixels, NaN/Inf, fractional values
(which would be silently truncated before hashing), out-of-range values and object arrays are rejected. Larger files
are analysed in overlapping 64×64 windows.

### 4.2 The signed manifest

The manifest holds:

- the **claim**: source, acquisition time, tile id, geography, processing steps;
- a **SHA-256 hash** of the whole content and of **each band**;
- per band, a **Merkle root over 8×8 blocks**, so a broken seal says *which* blocks changed;
- a **robust fingerprint** (the mean of each 8×8 block per band) that separates benign processing, such as lossless
  re-encoding or light requantization (**PROCESSED**), from a real edit (**TAMPERED**);
- the forensic score at signing time and a link to the previous manifest.

The canonical JSON is signed with **Ed25519**. Verification runs in a fixed order: input checks, schema and algorithm
(no `alg=none` downgrade), signer in the trust list and not revoked, signature, content hash. The manifest costs
14,035 bytes for a 106,496-byte tile (13.2 %), and signing and verifying take milliseconds: 12.0 ms to sign, 1.9 ms
to verify an intact tile, 3.1 ms to verify and localise a tampered one.

### 4.3 Official C2PA and trusted time

The envelope travels inside an **official C2PA manifest embedded in the GeoTIFF**, signed with `c2pa-python` under
an **ES256 certificate chain**, with an **RFC 3161 timestamp** from a public timestamp authority. C2PA binds the whole
file and names the signer; our envelope says where pixels changed and whether the tile was already claimed.

The trusted timestamp solves a real problem that our own kill-chain simulation exposed: **without trusted time,
revoking a stolen key also voids every honest tile it signed earlier.** With it, a tile timestamped before the
revocation stays valid (`SIGNED_BEFORE_REVOCATION`), while a tile signed after it, or signed offline with no
timestamp by a revoked key, is rejected.

### 4.4 Trust anchor, revocation and the replay ledger

- **Trust anchor.** A software anchor, as the rules allow. The Ed25519 and ES256 keys are encrypted with a passphrase
  (scrypt + AES); a wrong passphrase is refused.
- **Trust list.** Each key is active or revoked, with its revocation time.
- **Replay ledger.** An append-only, hash-chained log. It catches the same envelope twice (`REPLAY_MANIFEST`), the same
  pixels re-signed under a new claim (`REPLAY_CONTENT`), and the same scene shifted by a few DN and re-signed
  (`REPLAY_NEAR`). Editing or deleting an entry breaks the chain. Only clean tiles are registered, so **a forgery can
  never become a reference**.

### 4.5 The verdict policy

| Seal | Forensic score above the 1 % threshold | above 5 % | below | Action |
|---|---|---|---|---|
| REJECTED or REPLAY | REJECTED | REJECTED | REJECTED | quarantine |
| TAMPERED | TAMPERED | TAMPERED | TAMPERED | quarantine; analyst gets the block map and heatmap |
| INTACT | **SUSPECT** (insider) | VERIFIED | VERIFIED | escalate / release |
| PROCESSED | SUSPECT | SUSPECT | PROCESSED | analyst / release with a note |
| NO_MANIFEST | TAMPERED | SUSPECT | UNVERIFIED | quarantine / analyst / hold |

The policy is deliberately conservative: **no tile is released on forensics alone.** An unsigned tile that looks clean
is UNVERIFIED and held for a manual check, never VERIFIED.

---

## 5. The six witnesses: physics as a lie detector

Each witness encodes one physical law of Sentinel-2 and turns a 13-band tile into per-pixel evidence maps
(`tw/witnesses.py`, 11 maps in all).

| Witness | The physical claim it checks | Why a forger fails it |
|---|---|---|
| **Physics** | Each band is predictable from the other 12 (a regression learnt on clean pixels) | An edited or generated spectrum leaves a residual, especially in the 10 bands the forger never looked at |
| **Resolution** | The 20 m and 60 m bands are upsampled and cannot hold a 10 m-sharp edge | A pasted or generated region brings sharp detail into bands that physically cannot have it |
| **Atmosphere** | B1, B9 and B10 image aerosols, water vapour and cirrus, not the ground | Ground texture leaking into the air bands is a forger's blind spot |
| **Noise** | Sensor noise is stationary across a tile | Pasted and generated regions carry different noise |
| **Clone** | No 13-band patch reappears elsewhere in the tile | Copy-move duplicates a patch in all 13 bands at once |
| **Spectral** | Foreign material is an outlier among the tile's own spectra | Material from another scene does not belong to this tile's spectral population |

![Witness maps](../outputs/fig/qualitative_0.png)

*Figure 2. One clean tile and five attacks (rows). From left: the RGB view, the true edited region, the fused heatmap,
then five of the witness maps. Each witness lights up on different attacks: resolution outlines the splice, the clone
map shows both copies of a copy-move, noise rings the inpainted region. No single witness catches everything; together
they do. (Phase 1 figure; the witnesses are computed the same way in Phase 2.)*

**Why thirteen bands matter, measured.** In the Phase 1 ablation (`outputs/results.json`), no single witness reached
the full model: the best alone scored AUC 0.911 against 0.977 for all six. Removing the atmosphere witness hurt most
on attack families held out of training. Baselines on the same cases: error-level analysis on RGB 0.576, an isolation
forest on band statistics 0.534, an RGB-only learner with the same model 0.710. **The extra ten bands are where the
evidence is.**

---

## 6. Detection: from evidence maps to a calibrated verdict

### 6.1 Model

1. **Pixel model.** A gradient-boosted classifier over 33 features per pixel (each map raw, smoothed and normalised)
   produces the **heatmap**: *where* the tile was edited.
2. **Tile model.** A second booster over percentiles of each map and heatmap statistics produces the **tile score**:
   *whether* the tile was edited. It is trained on source tiles **disjoint** from the pixel model's, so there is no
   stacking leak.
3. **Conformal thresholds per land cover.** Rivers and highways do not look like forests. A small land-cover model
   picks the class, and split-conformal thresholds at 5 % and 1 % false alarms are set per class on 2,000 clean
   calibration tiles. The deployed rule uses **max(class threshold, global threshold)**: a class may raise its bar but
   never lower it. This matters: a pure per-class rule produced 41 % false alarms on requantized clean tiles, because
   degradation made them look like an easy class. The "max" rule keeps that at 2.8 %.

The deployed model is 5.9 MB.

### 6.2 Training: we forge first

We built the weapons before the attacker does:

- **8 classical attack families** (`tw/attacks.py`): splice, resampled splice (rescaled and rotated), smooth splice
  (aligned to the 60 m grid, feathered seam), RGB-only edit, **spectral lift** (RGB edited, the other 10 bands
  predicted by a regression trained on real data: the informed forger's best move), copy-move, inpainting, and a
  generated fill.
- **Real AI forgeries** (`tw/genfill.py`): **LaMa** inpainting on all 13 bands, generated on GPU, and **Stable
  Diffusion 1.5** inpainting, generated on Kaggle and **kept out of training** as an unseen-generator test.
- **Laundering** (blur, noise, requantization, resampling) applied to clean tiles, so benign processing is not
  learnt as forgery, and to 30 % of forgeries, so blurring alone does not hide one.
- **Small forgeries** (30 %) and **evasion-style post-processing** (30 %), the adversarial training that defines the
  deployed model.

Data splits are drawn once (seed 2026), class-balanced over all 21,600 tiles and disjoint:

| Split | Tiles | Use |
|---|---|---|
| train | 16,039 | everything the detector learns from |
| calib | 2,000 | conformal thresholds |
| attacker | 1,000 | donor tiles and the attacker's regression; the defender never trains on them |
| bench | 400 | the frozen benchmark, never trained on |
| **final** | **2,161** | **sealed**, opened once after the feature freeze |

### 6.3 Six model generations, one chosen on evidence

We trained six models (p2a to p2f) and scored all of them on **identical frozen cases**, then chose with paired
statistical tests, not by eye.

| Model | What changed | Why it was not shipped / why it was |
|---|---|---|
| p2a | the Phase 1 recipe, re-run | baseline: AUC 0.977, LaMa all-band 24 % caught |
| p2b | all 21,600 tiles, all 8 families, laundering | AUC 0.997, but AI fills still weak |
| p2c | + 2,000 LaMa all-band fills | LaMa 83.5 %, SD 93.2 %; deployed until 9 Dec |
| p2d | 2× data + Stable Diffusion fills | no better on AI fills, 4× slower to load, and SD no longer unseen |
| **p2e** | **+ adversarial training: small and evasion-style forgeries** | **deployed: best on every axis we attack it on** |
| p2f | p2e + degraded clean tiles as negatives | fixed one false-alarm regression, but **doubled score-guided evasion**: rejected |

The p2f decision is worth stating. It removed p2e's one weakness (false alarms on coarsely requantized clean tiles,
11.7 % against 5.0 %), but it learnt that "a whole-tile requantization means authentic", which an attacker can apply
on purpose: evasion within 10 queries rose from 24 % to 47 %. **We chose robustness to an attacker over a cleaner
false-alarm figure**, and a requantized sealed tile no longer matches its seal anyway, so the provenance path covers
that case.

---

## 7. Adversarial validation

### 7.1 Protocol: built once, scored identically

- **The frozen benchmark** (`tw/bench.py`) forges its cases **once** (seed 7): 400 source tiles never used in
  training, each clean and under all 8 families, plus 1,920 laundering cases (four operations × three strengths):
  **5,520 classical cases**. LaMa and Stable Diffusion fills on RGB and on all 13 bands add **1,600 AI cases**, and
  nine small-forgery sets add **3,600**.
- Every model is scored on exactly the same cases. A re-forging check must match bit for bit.
- Confidence intervals come from a bootstrap over **source tiles**, so a tile and its forgeries move together.
- **The sealed final split** (2,161 tiles) was opened **once**, after the freeze and after p2e was chosen: 42,979
  more cases, scored a single time.

### 7.2 Results: the deployed model p2e

| Attack family (400 cases each) | AUC | Caught at 1 % false alarms | Caught at 5 % false alarms |
|---|---|---|---|
| splice | 0.9999 | 99.3 % | 99.8 % |
| resampled splice | 1.0000 | 99.3 % | 100 % |
| smooth splice | 0.9993 | 94.8 % | 99.8 % |
| spectral lift | 1.0000 | 100 % | 100 % |
| copy-move | 0.9989 | 94.0 % | 99.3 % |
| inpaint | 0.9971 | 87.3 % | 98.0 % |
| generated fill | 0.9978 | 88.0 % | 98.5 % |
| RGB-only edit | 0.9670 | 70.3 % | 85.5 % |
| LaMa, RGB + regressed bands | 1.0000 | 100 % | 100 % |
| **LaMa, all 13 bands** | **0.9765** | **54.3 %** | **85.5 %** |
| Stable Diffusion, RGB (**unseen**) | 1.0000 | 100 % | 100 % |
| **Stable Diffusion, all 13 bands (unseen)** | **0.9938** | **72.3 %** | **97.0 %** |
| **Clean tiles: false alarms** | — | **0.75 %** | **3.0 %** |
| **Overall, 8 classical families** | **0.9950** (95 % CI 0.9933–0.9965) | | |

*Source: `report_v2/measured/p2e_vs_p2c.json` (from `outputs_bench/p2e_full/scores.npz`), deployed per-class "max"
thresholds.*

![Phase 1 vs Phase 2](fig/fig7_phase1_vs_p2e.png)

*Figure 3. The same 400 unseen source tiles and the same forgeries, scored by the Phase 1 recipe and by the deployed
Phase 2 model. The three families labelled are the ones Phase 2 turned from failures into catches. Sources:
`outputs_bench/p2a_all/bench.json`, `report_v2/measured/p2e_vs_p2c.json`.*

Three things stand out:

- **A forger who works in RGB has no chance.** Every fill made on the visible bands with the other ten predicted by
  regression is caught at 100 %, Stable Diffusion included. The forger has to invent ten bands, and the physics
  witness sees the invention. This is the thesis of the project, measured.
- **The physics generalises across generators.** Stable Diffusion was never in training, yet it is caught more often
  (97.0 %) than LaMa (85.5 %), the generator the model *was* trained on. The witnesses check physical consistency, not
  a generator's fingerprint, so a new generator does not need a new model.
- **Phase 2 changed the outcome on AI forgeries.** Caught at 5 %: LaMa on all bands **24 % → 85.5 %**, Stable
  Diffusion on all bands **51 % → 97.0 %**, generated fill **30 % → 98.5 %**.

### 7.3 The sealed final split: no overfitting

| | Frozen benchmark (400 tiles) | **Sealed final split (2,161 tiles)** |
|---|---|---|
| AUC, 8 classical families (95 % CI) | 0.9950 (0.9933–0.9965) | **0.9948** (0.9941–0.9955) |
| Standard-scenario AUC | 0.9987 | **0.9983** |
| False alarms at 5 % / 1 % | 3.0 % / 0.8 % | **3.5 % / 0.4 %** |
| LaMa on all 13 bands, caught at 5 % | 85.5 % | **87.4 %** |
| LaMa on RGB + regression, caught | 100 % | **100 %** |
| Small classical forgeries, caught | 80.8 % | **81.1 %** |

*Source: `report_v2/measured/final_split_p2e.json`, run log `outputs_bench_p2e_final.log`.*

**Every figure on five times more unseen data is within the benchmark's confidence interval or better.** The results
are not an artefact of tuning on our own test set. With about 200 clean tiles per class instead of 40, every land-cover
class sits at or below 5.5 % false alarms.

### 7.4 The strongest attacker we could build

We went beyond the brief and attacked our own model with an adversary **stronger than a real one**
(`tools/evasion.py`): it sees the **exact score** and threshold of the deployed model, has up to 200 queries, and
tunes six post-processing knobs (seam feathering, blur, matched noise, per-band region matching, whole-tile
laundering, requantization) while keeping at least half of the edit. 280 forgeries, 7 families, the same cases and
attacker seed for every model.

![Evasion](fig/fig8_evasion.png)

*Figure 4. Share of 280 forgeries that evade detection as the attacker's query budget grows. Source:
`outputs_bench/{p2c,p2e,p2f}_evasion/evasion.json`.*

- **Adversarial training works.** Within 10 queries, evasion fell from **70 % to 24 %**. On the same cases, 129
  forgeries evade p2c but not p2e, and **none** evade p2e but not p2c (exact McNemar test, p < 10⁻³⁸).
- **Spectral lift, the informed forger's best tool, resists best:** 5 % evade within 10 queries. Once the invisible
  bands are invented, no post-processing makes them physically consistent.
- **It is not solved, and we say so.** With 200 queries and the exact score, two forgeries in three still get through
  the forensic path alone; inpainting is the weakest family.

**Why this does not reach a signed payout.** The attack only works on the unsigned path: any post-processing of a
signed tile breaks its seal, whatever the score says. On the unsigned path, the best it achieves is UNVERIFIED, which
is held for a manual check, not paid. It also needs the exact score: today the analyst service returns it, because
analysts need it. A deployment facing submitters would return only the verdict, and rate-limit near-identical
submissions, which the near-replay fingerprint already links together. These two operational rules are not
implemented yet.

### 7.5 Trust-chain self-test: 49 / 49

`tw/selftest.py` attacks the provenance path directly with 40 attack cases and 9 controls, each tagged by kill-chain
stage (`outputs/security_selftest.md`).

| Stage | Cases | Examples |
|---|---|---|
| Controls (no attack) | 9 | intact → INTACT; ±1 DN and cleared LSB → PROCESSED; lossless re-save → INTACT; CLI sign / verify → VERIFIED |
| Delivery | 22 | stripped manifest; 1-bit signature flip; date swap; edited Merkle leaf; unknown signer; rogue key claiming a trusted id; `alg=none`; malformed JSON; NaN/Inf; fractional DN; wrong passphrase; C2PA re-signed by a rogue CA |
| Exploitation | 7 | **a single-pixel edit localised to its block and band**; a 16×16 splice localised to 4 blocks; band reorder; manifest of tile A on tile B; splice inside a C2PA-signed GeoTIFF |
| Installation | 2 | ledger edit or deletion detected; **insider signs a forged tile → seal INTACT, verdict SUSPECT** |
| Command & control | 4 | revoked key; tile timestamped before revocation stays valid; stolen key used after revocation rejected; revoked key offline with no timestamp rejected |
| Actions on objectives | 5 | replayed envelope; same pixels re-signed under a new date; ±1 DN then re-signed; a different scene signed later is *not* a false replay |

### 7.6 The full attack, end to end over HTTP

`tw/sim.py` runs a data provider, a network and the receiver as separate HTTP servers. An attacker playbook walks
the kill chain with a real forgery, water from a real lake tile spliced onto a dry crop field, with each step tagged
by its MITRE ATT&CK / ATLAS technique.

| Step | Technique | Verdict | Stopped at |
|---|---|---|---|
| Genuine signed tile | — | **VERIFIED, paid** | — |
| Tile swapped in transit, genuine manifest kept | T1557, T1565.002 | TAMPERED | Exploitation |
| Forgery uploaded with no manifest | T1565.001 | TAMPERED (score 0.9999) | Exploitation |
| Signed with a home-made key claiming the hub's id | T1553 | REJECTED (`BAD_SIGNATURE`) | Delivery |
| Sensor-like noise added to evade, unsigned | AML.T0015 | TAMPERED | Exploitation |
| **Insider signs the forgery with the real key** | T1552.004, T1078 | **SUSPECT** (valid seal, score 0.9999) | Installation |
| Stolen key reused after the analyst revokes it | T1078 | REJECTED (`SIGNER_REVOKED`) | Command & control |
| A genuine, already-paid tile submitted again | T1565.001 | REJECTED (`REPLAY_CONTENT`) | Actions on objectives |
| Same tile ±1 DN, re-signed under a new date | T1565.001 | REJECTED (`REPLAY_NEAR`) | Actions on objectives |

**The attacker was paid nothing in 7 attempts; the honest claim was paid.** Source: `outputs_p2e/sim_run.json`.

---

## 8. False alarms, efficiency and accessibility

### 8.1 False alarms (second tie-break)

A detector that cries wolf is useless to an insurer. Ours is calibrated to a stated budget and measured against it:

| | Value |
|---|---|
| Clean tiles, 5 % / 1 % thresholds (benchmark) | **3.0 % / 0.75 %** |
| Clean tiles, sealed final split (2,161 tiles) | **3.5 % / 0.4 %** |
| Worst land-cover class, sealed split (~200 tiles each) | River 5.5 %, AnnualCrop 5.4 %; all others ≤ 5.0 % |
| Laundered clean tiles (blur, noise, requantization, resampling) | **5.0 %** (Phase 1 recipe: up to 90 % after coarse requantization) |

Training on laundered clean tiles removed the Phase 1 failure in which ordinary processing triggered alarms:
requantization at 128 DN went from **90 % false alarms to 1.3 %** (p2c). The deployed p2e is less tolerant of coarse
requantization (11.7 % over the three strengths, §9), a trade we made for robustness to evasion (§6.3).

### 8.2 Cost

All figures on one laptop (Intel, 8 logical CPUs, Windows 11, Python 3.11). **No GPU** is needed for detection,
verification or the RGB fallback.

| Metric | Value |
|---|---|
| `/verify` end to end, 30 real tiles (median / p95) | **164 / 196 ms** |
| Forensic analysis of one 64×64 tile | ~165–205 ms |
| Memory with the model loaded | **205 MB** (Phase 1: 797 MB) |
| Detector size | 5.9 MB |
| Sign / verify intact / verify and localise tampered | **12.0 / 1.9 / 3.1 ms** |
| Manifest overhead | 13.2 % of the tile |
| Training the deployed model | 371 s on a Kaggle CPU |

**Provenance costs milliseconds; forensics costs a sixth of a second.** Both run on hardware any insurer or agency
already owns.

### 8.3 Accessibility

- A web dashboard that works **offline**, with a one-click start.
- Reasons in **plain words** (`CONTENT_EDITED`, `SIGNER_REVOKED`, "8 blocks changed in B4") rather than bare scores.
- A **batch CSV** for non-programmers.
- **Three tiers of input**: a full 13-band tile; an RGB picture (handled by a fallback model, labelled weaker
  evidence); and a malformed file (a named rejection, never a crash).
- Nothing to buy: a software trust anchor and a test PKI.

### 8.4 When the jury sends only RGB

If patches arrive as PNG or JPEG, the 13 witnesses cannot run. A small U-Net (`tw/rgb.py`), trained on deliberately
varied renderings (different stretches, gamma, JPEG quality, resampling), takes over: **AUC 0.892**, against 0.710
for the Phase 1 RGB baseline. It is honestly weaker (46 % of RGB Stable Diffusion fills caught, 5.9 % false alarms),
so our policy is **"no bands, no trust"**: an RGB result can raise an alarm but **can never clear a tile**, and is
always labelled `RGB_FALLBACK (weaker evidence)`.

---

## 9. Limits, and what already covers them

We list what we did not solve, and for each, what in the system already limits the damage.

| Limit | Measured | What covers it today | Next step |
|---|---|---|---|
| **Score-guided evasion** of the forensic path | 68 % evade with 200 queries and the exact score (§7.4) | The seal breaks on any post-processing; an evading unsigned tile is at best UNVERIFIED and held | Return only the verdict to submitters; rate-limit near-identical submissions |
| **Very small AI fills** | 4–12 px LaMa blobs on all bands: 31 % caught; SD: 58 %. Reliable from about 12×12 px (≥ 90 % caught) | Any edit to a sealed tile, even one pixel, breaks its block hash | Pixel-level witnesses tuned for small regions |
| **Strong laundering** | 54–60 % caught after heavy blur or coarse requantization | A laundered tile no longer matches its seal; an unsigned degraded tile is UNVERIFIED and held, never paid | — |
| **Requantized clean tiles** | 11.7 % false alarms (p2e) | A requantized sealed tile reads PROCESSED at the seal; p2f proved the fix costs too much robustness | A fix that does not teach a lever to the attacker |
| **Benchmark realism** | All forgeries are ours, on EuroSAT patches | The sealed split and the unseen generator show generalisation | Real Copernicus flood and burn-scar scenes; the jury's patches |
| **Trust anchor** | Passphrase-encrypted key files, test PKI, manual revocation | Allowed by the rules; revocation already judged on trusted time | PKCS#11 / HSM non-exportable keys; the provider's CA |
| **Copy-move localisation** | IoU 0.33: source and copy both light up | Detection itself is 99.3 % | Tell source from copy |

**Beyond this challenge.** Only the witness models encode Sentinel-2's physics; the attack generators, the boosters,
the calibration and the verdict policy are sensor-agnostic. Moving to another sensor is five steps: read its bands,
re-fit the witnesses, forge, train, calibrate. A sensor with fewer bands removes witnesses; it does not need new ones.
A natural extension is **time**: a forger who fakes one acquisition must also fake a consistent history across the
satellite's earlier and later passes over the same field.

---

## 10. Reproducibility

- **Environment.** Python 3.11, Windows 11, every package pinned in `requirements.txt`; GPU extras (only to generate
  LaMa forgeries) in `requirements-gpu.txt`.
- **Seeds.** Splits 2026, benchmark 7, small benchmark 31, training 11. The benchmark re-forges bit for bit.
- **Every number has a source file** (Appendix A).
- **One command per step**, also available as `make` targets:

```bat
start_app.bat                                          :: dashboard + live attack, http://127.0.0.1:8013
python -m tw.batch <folder>                            :: one verdict per file -> results.csv
python -m tw.splits                                    :: class-balanced splits (written once)
python -m tw.genfill --split train_gen --family lama_all
python -m tw.bench build --split bench                 :: the frozen benchmark
python -m tw.bench score --split bench --detector outputs_p2e/detector.pkl --out outputs_bench/p2e_full
python tools\evasion.py --model p2e --per-family 40 --budget 200
python -m tw.selftest --out outputs/security_selftest.md
python -m tw.sim --save outputs_p2e/sim_run.json
python -m unittest tests.test_io_batch tests.test_service
```

**Official resources used.** EuroSAT-MS (Sentinel-2 L1C) is the data; C2PA, through `c2pa-python`, is the provenance
standard; Forensically-style error-level analysis and a PyOD-style isolation forest are the baselines.

---

## 11. What changed since Phase 1

| Phase 1 | Final phase |
|---|---|
| 500-tile pool | All 21,600 tiles, class-balanced splits, sealed final split |
| 4 training families | All 8 families, real LaMa and Stable Diffusion fills, laundering, adversarial training |
| One global threshold; ordinary requantization raised 90 % false alarms | Conformal thresholds per land cover, laundering-aware training: 1.3 % (p2c) |
| Generated fill caught 30 %; LaMa all-band 24 % | 98.5 %; 85.5 %; Stable Diffusion (unseen) 97.0 % |
| C2PA-style JSON manifest | Official C2PA in GeoTIFF, ES256 chain, RFC 3161 time, revocation on trusted time; 49 self-test cases |
| `.npy` only, RGB rejected | Any format by content, named rejections, RGB fallback |
| A demo script | Dashboard, live attack panel, batch mode, kill-chain simulation, hardware demo |
| AUC 0.977 | **0.995**, confirmed at **0.9948** on 2,161 sealed tiles |

---

## Conclusion

Thirteen Witnesses turns the one advantage a defender has over an image forger, **physics the forger cannot see**,
into a verdict a payout system can act on. The cryptographic seal says *who* and *where*; the six witnesses say
*whether it is physically possible*; the verdict says *what to do* and *at which step the attack was stopped*. We
measured it on data we never tuned on, against a generator we never trained on, and against an attacker who can read
our score, and we report where it still fails. It runs in a sixth of a second on a laptop.

> **Fakes are made for human eyes. Satellites have thirteen.**

---

## Appendix A. Source of every number

| Section | Files |
|---|---|
| At a glance, §7.2, Figure 3 | `report_v2/measured/p2e_vs_p2c.json` (from `outputs_bench/{p2c,p2e}_full/scores.npz`); `outputs_bench/p2a_all/bench.json` |
| §5 ablation and baselines | `outputs/results.json` |
| §6.2 splits | `outputs_p2b/splits.json` |
| §6.3 model generations | `outputs_p2{b,c,d,e,f}/train.json`; `report_v2/measured/p2f_compare.json` |
| §7.3 sealed final split | `report_v2/measured/final_split_p2e.json`, `outputs_bench/p2e_final/`, `outputs_bench_p2e_final.log` |
| §7.4 evasion, Figure 4 | `outputs_bench/{p2c,p2e,p2f}_evasion/evasion.json` and `evasion_cases.json` |
| §7.5 self-test | `outputs/security_selftest.md` |
| §7.6 kill-chain simulation | `outputs_p2e/sim_run.json` |
| §8.1 false alarms, §6.1 threshold policy | `outputs_bench/p2c/policy.json`, `report_v2/measured/p2e_vs_p2c.json`, `final_split_p2e.json` |
| §8.2 cost | `outputs_p2c/service_latency.json`, `report_v2/measured/memory_latency_p2e.json`, `speed_paired.json`, `outputs/security_selftest.md` |
| §8.4 RGB fallback | `outputs_rgb/rgb_bench.json` |
| §9 small forgeries and region size | `report_v2/measured/region_size_p2e.json`, `outputs_bench/p2e_genfill_sd_all_small/summary.json` |
| §2.5 tests | `outputs_p2e/logs/unittest.log`, `security_selftest.log`, `edge_selftest.log` |
| Figures 1, 3, 4 | `report_v2/make_figs.py`; Figures 3 and 4 from the files above |

## Appendix B. Full technical report

[`report_v2/REPORT.md`](REPORT.md) holds the complete evidence: results per attack family and per strength for every
model, per-class false alarms, the laundering curves, detection versus region size, the paired statistical tests
between model generations, the RGB fallback per family, and the full test-case list.
