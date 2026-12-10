# Test files: upload them and see

Eleven ready-made files with a known ground truth. They are built from one real Sentinel-2 L1C tile of the frozen
benchmark (EuroSAT-MS, class AnnualCrop, never used in training) by `python tools/make_samples.py`. The verdicts
below are what the deployed model actually returned when the files were made (`expected.csv`). They are not targets.

## How to use them

1. Start the app: `start_app.bat` (or `python -m tw.service`), then open <http://127.0.0.1:8013>.
2. In **Evidence**, drop a file. For 01 and 02, also drop the matching `<file>.manifest.json` as the manifest.
3. Read the verdict, the reasons, the red 8×8 blocks, the heatmap and the six witness maps.

`start_app.bat` adds the public key in `samples/trust/` to the trust list, so the signed sample verifies. The private
key was thrown away when the samples were made, so nobody can sign anything new with it.

Without the browser: `python -m tw.batch samples --keydir samples/trust` writes one verdict per file to
`outputs/batch/results.csv` (a manifest is picked up when it sits next to the file as `<file>.manifest.json`).

## What each file is, and what it gets

| File | Ground truth | Verdict | How we knew |
|---|---|---|---|
| `01_genuine_signed.npy` + manifest | genuine, signed at the source | **VERIFIED** | signature valid, all 64 block hashes match, forensic score 0.06 (alarm at 0.53) |
| `02_spliced_after_signing.npy` + its manifest | lake water pasted into 26×26 px after signing; the original manifest kept | **TAMPERED** | `CONTENT_EDITED`: the block hashes break where the patch is; forensic score 1.00 |
| `03_ai_fill_unsigned.npy` | part of the tile repainted by Stable Diffusion in all 13 bands, no manifest | **TAMPERED** | forensics alone: score 0.99 |
| `04_spliced_unsigned.npy` | the same splice as 02, no manifest | **TAMPERED** | forensics alone: score 1.00 |
| `05_genuine_unsigned.npy` | genuine, no manifest | **UNVERIFIED** | forensics clean (0.06), but no seal: held for a manual check |
| `06_genuine_13band.tif` | genuine, as a 13-band TIFF, no manifest | **UNVERIFIED** | same as 05: TIFF input works |
| `07_genuine_rgb.png` | genuine, true-colour PNG (3 bands) | **TAMPERED (false alarm)** | RGB fallback score 0.91 > 0.68. Without the other 10 bands the fallback is wrong on this tile; it raises alarms on about 6 % of genuine tiles |
| `08_ai_fill_rgb.png` | the Stable Diffusion fill, true-colour PNG | **TAMPERED** | RGB fallback score 0.94 |
| `09_wrong_band_order.npy` | genuine, but B8A placed after B8 (Copernicus product order) | UNVERIFIED | score 0.31 instead of 0.06: wrong band order distorts the evidence. Fix with `tools/s2_prepare.py` |
| `10_l1c_offset_1000.npy` | genuine, with the +1000 DN offset of post-2022 L1C left in | UNVERIFIED | score 0.09 instead of 0.06 on this tile. Fix with `tools/s2_prepare.py --offset 1000` |
| `11_twelve_bands_L2A.npy` | 12 bands, as in an L2A product (no B10) | **REJECTED** | `UNSUPPORTED_BANDS`: we need all 13 L1C bands |

Two things to know:

- **The replay ledger is on in the app.** Upload `01` twice and the second upload is REJECTED (`REPLAY_MANIFEST`). If
  `02` is uploaded after `01`, its manifest has already been used, so it is REJECTED (`REPLAY_MANIFEST`,
  `CONTENT_EDITED`) instead of TAMPERED. Either way the forgery is stopped. To start clean, stop the app and move
  `ledger.jsonl` away.
- Rows 09 and 10 are one tile each: they show the direction of the error, not how often it causes a false alarm.
