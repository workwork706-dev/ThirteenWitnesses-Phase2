# Security self-test: provenance layer

**49/49 adversarial cases passed.** Synthetic 13x64x64 uint16 tiles; temporary key store and ledger.

## Coverage per kill-chain stage

| Stage | Cases | Passed |
|---|---|---|
| 1 Reconnaissance | 0 | not observable by us |
| 2 Weaponization | 0 | offline; covered by the red-team benchmark |
| control (no attack) | 9 | 9 |
| 3 Delivery | 22 | 22 |
| 4 Exploitation | 7 | 7 |
| 5 Installation | 2 | 2 |
| 6 Command and control | 4 | 4 |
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
| 43 | - | C2PA-signed GeoTIFF, trusted root + RFC 3161 timestamp | INTACT, C2PA Trusted, timestamped | INTACT | PASS | C2PA Trusted, signer c2pa-hub, timestamp 2026-12-09T17:00:18+00:00 |
| 44 | 4 | C2PA GeoTIFF: 16x16 splice written into the signed file | TAMPERED, C2PA data hash mismatch | TAMPERED CONTENT_EDITED,C2PA_DATA_HASH_MISMATCH | PASS | C2PA Invalid, signer c2pa-hub, timestamp 2026-12-09T17:00:18+00:00 |
| 45 | 3 | C2PA GeoTIFF re-signed by a rogue CA under the hub's key name | REJECTED C2PA_UNTRUSTED_SIGNER | REJECTED C2PA_UNTRUSTED_SIGNER | PASS | C2PA Valid, signer c2pa-hub, timestamp none |
| 46 | 3 | C2PA manifest stripped, forged pixels saved as plain GeoTIFF | NO_MANIFEST | no C2PA manifest -> NO_MANIFEST | PASS | embedded manifest absent |
| 47 | 6 | key revoked later: tile timestamped before revocation | INTACT SIGNED_BEFORE_REVOCATION | INTACT SIGNED_BEFORE_REVOCATION | PASS | C2PA Trusted, signer c2pa-hub, timestamp 2026-12-09T17:00:18+00:00 |
| 48 | 6 | stolen key used after revocation (fresh timestamp) | REJECTED SIGNER_REVOKED | REJECTED SIGNER_REVOKED | PASS | C2PA Trusted, signer c2pa-hub, timestamp 2026-12-09T17:00:31+00:00 |
| 49 | 6 | key revoked, tile signed offline (no timestamp) | REJECTED SIGNER_REVOKED | REJECTED SIGNER_REVOKED | PASS | C2PA Trusted, signer c2pa-hub, timestamp none |

## Cost (median of 20 runs, single CPU thread)

| Sign (ms) | Verify intact (ms) | Verify + localise tampered (ms) | Manifest (bytes) | Raw tile (bytes) | Overhead |
|---|---|---|---|---|---|
| 12.0 | 1.9 | 3.1 | 14035 | 106496 | 13.2% |
