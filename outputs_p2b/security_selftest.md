# Security self-test: provenance layer

**42/42 adversarial cases passed.** Synthetic 13x64x64 uint16 tiles; temporary key store and ledger.

## Coverage per kill-chain stage

| Stage | Cases | Passed |
|---|---|---|
| 1 Reconnaissance | 0 | not observable by us |
| 2 Weaponization | 0 | offline; covered by the red-team benchmark |
| control (no attack) | 8 | 8 |
| 3 Delivery | 20 | 20 |
| 4 Exploitation | 6 | 6 |
| 5 Installation | 2 | 2 |
| 6 Command and control | 1 | 1 |
| 7 Actions on objectives | 5 | 5 |

| # | Stage | Case | Expected | Actual | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | - | authentic tile, intact | INTACT | INTACT | PASS |  |
| 2 | 4 | single-pixel edit B4(37,21) +1500 DN | TAMPERED, block (4,2), band B4 | TAMPERED CONTENT_EDITED | PASS | blocks=[[4, 2]] bands=['B4'] |
| 3 | 4 | 16x16 splice (all bands) at rows 16-31, cols 24-39 | TAMPERED, 2x2 blocks localised | TAMPERED CONTENT_EDITED | PASS | blocks=[[2, 3], [2, 4], [3, 3], [3, 4]] |
| 4 | - | pixel shuffle inside one block (mean-preserving) | PROCESSED (known limit: block-mean fingerprint), block (0,7) localised | PROCESSED | PASS | blocks=[[0, 7]]; fp_dev=0.00 |
| 5 | 4 | band reorder (B2<->B3) | TAMPERED, bands B2,B3 | TAMPERED CONTENT_EDITED | PASS | bands=['B2', 'B3'] |
| 6 | 4 | manifest of tile A presented with tile B | TAMPERED | TAMPERED CONTENT_EDITED | PASS |  |
| 7 | - | requantization: +-1 DN noise | PROCESSED | PROCESSED BENIGN_REPROCESSING | PASS | fp_dev=0.17 |
| 8 | - | bit-depth reduction (LSB cleared) | PROCESSED | PROCESSED BENIGN_REPROCESSING | PASS | fp_dev=0.17 |
| 9 | - | lossless re-save (zlib TIFF, HWC layout) | INTACT | INTACT | PASS | GeoTIFF (H,W,13) zlib round-trip is bit-exact |
| 10 | - | reflectance float round-trip (x/1e4 -> *1e4) | INTACT | INTACT | PASS |  |
| 11 | 3 | manifest stripped | NO_MANIFEST | NO_MANIFEST MANIFEST_MISSING | PASS |  |
| 12 | 3 | signature single bit-flip | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |  |
| 13 | 3 | claim date swapped, not re-signed | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |  |
| 14 | 3 | Merkle leaf edited to hide a change | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |  |
| 15 | 3 | re-signed by unknown key (rogue-99) | REJECTED UNKNOWN_SIGNER | REJECTED UNKNOWN_SIGNER | PASS |  |
| 16 | 3 | rogue key claiming trusted key id | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |  |
| 17 | 6 | signed by revoked key | REJECTED SIGNER_REVOKED | REJECTED SIGNER_REVOKED | PASS |  |
| 18 | 3 | sign with wrong passphrase | key unseal refused | key unseal refused | PASS | ValueError |
| 19 | 3 | algorithm downgrade (alg=none) | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |  |
| 20 | 7 | replay same envelope twice | INTACT then REPLAY | INTACT then REPLAY REPLAY_MANIFEST | PASS | second submission of same envelope |
| 21 | 7 | same pixels re-signed with new date (valid insider key) | REPLAY REPLAY_CONTENT | REPLAY REPLAY_CONTENT | PASS |  |
| 22 | 7 | old tile +-1 DN, re-signed with new date (evades exact hash) | REPLAY REPLAY_NEAR | REPLAY REPLAY_NEAR | PASS |  |
| 23 | 7 | different scene signed later (no false replay) | INTACT | INTACT | PASS |  |
| 24 | 7 | replay -> verdict policy | REJECTED | REJECTED | PASS | quarantine; payout blocked |
| 25 | 3 | wrong shape (13,64,48) | REJECTED BAD_SHAPE | REJECTED BAD_SHAPE | PASS |  |
| 26 | 3 | wrong band count (12 bands) | REJECTED BAD_SHAPE | REJECTED BAD_SHAPE | PASS |  |
| 27 | 3 | NaN injection (float32) | REJECTED NON_FINITE | REJECTED NON_FINITE | PASS |  |
| 28 | 3 | Inf injection (float64) | REJECTED NON_FINITE | REJECTED NON_FINITE | PASS |  |
| 29 | 3 | fractional DN injection (truncation collision) | REJECTED NON_INTEGER | REJECTED NON_INTEGER | PASS |  |
| 30 | 3 | out-of-range value (negative DN) | REJECTED OUT_OF_RANGE | REJECTED OUT_OF_RANGE | PASS |  |
| 31 | 3 | out-of-range value (65535 DN) | REJECTED OUT_OF_RANGE | REJECTED OUT_OF_RANGE | PASS |  |
| 32 | 3 | object array input | REJECTED BAD_DTYPE | REJECTED BAD_DTYPE | PASS |  |
| 33 | 3 | truncated / malformed manifest JSON | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |  |
| 34 | 3 | malformed base64 signature | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |  |
| 35 | 3 | truncated signature (5 bytes) | REJECTED BAD_SIGNATURE | REJECTED BAD_SIGNATURE | PASS |  |
| 36 | 3 | manifest missing signer field | REJECTED MANIFEST_MALFORMED | REJECTED MANIFEST_MALFORMED | PASS |  |
| 37 | 5 | ledger tampering (edit / delete entry) | clean=True edited=False deleted=False | clean=True edited=False deleted=False | PASS | edit of entry 2 and deletion of entry 2 |
| 38 | 5 | insider signs forged tile, high forensic score | seal INTACT, verdict SUSPECT | seal=INTACT verdict=SUSPECT | PASS | forensic score 0.95 |
| 39 | - | authentic tile, low forensic score | verdict VERIFIED | seal=INTACT verdict=VERIFIED | PASS | forensic score 0.1 |
| 40 | 4 | unsigned tile, high forensic score | verdict TAMPERED | seal=NO_MANIFEST verdict=TAMPERED | PASS | forensic score 0.95 |
| 41 | 4 | reprocessed tile, mid forensic score | verdict SUSPECT | seal=PROCESSED verdict=SUSPECT | PASS | forensic score 0.6 |
| 42 | - | CLI keygen/sign/verify (.npy, env passphrase) | rc=0 VERIFIED | rc=0 verdict=VERIFIED mode=seal-only | PASS | keygen -> sign -> verify |

## Cost (median of 20 runs, single CPU thread)

| Sign (ms) | Verify intact (ms) | Verify + localise tampered (ms) | Manifest (bytes) | Raw tile (bytes) | Overhead |
|---|---|---|---|---|---|
| 15.9 | 2.8 | 4.5 | 14035 | 106496 | 13.2% |
