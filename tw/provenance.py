"""Provenance layer: C2PA-style signed manifest for a 13-band Sentinel-2 tile.

manifest = {claim (source, time, geo, processing log), per-band SHA-256, per-band Merkle root + leaves over 8x8 blocks,
            robust per-band fingerprint, sign-time forensic screening} + Ed25519 signature over canonical JSON.
A broken seal is *localized* (which bands, which 8x8 blocks), and the robust fingerprint separates legitimate
reprocessing (requantization, re-encoding) from content editing.
"""
import base64, hashlib, json, os, time, uuid
import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .data import BANDS

SCHEMA = "tw.manifest/1"
BLOCK = 8
LEAF_BYTES = 8           # truncated per-block leaf hash (64-bit) - localisation only; full band hash covers integrity
FP_TOL, FP_ABS = 0.002, 2.0   # robust fingerprint tolerance per 8x8 block mean: |d| <= FP_TOL*|ref| + FP_ABS DN
MAX_DN = 30000
REVOKE_SKEW = float(os.environ.get("TW_REVOKE_SKEW", "60"))  # s; a timestamp must predate revocation by this margin


# ---------------------------------------------------------------- canonical encoding & hashing
def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def h(b):
    return hashlib.sha256(b).digest()


def band_bytes(x, b):
    return np.ascontiguousarray(x[b].astype("<u2")).tobytes()


def merkle_leaves(x, b):
    a = x[b].astype("<u2")
    n = a.shape[0] // BLOCK
    return [h(f"{b}:{i}:{j}:".encode() + np.ascontiguousarray(a[i*BLOCK:(i+1)*BLOCK, j*BLOCK:(j+1)*BLOCK]).tobytes())[:LEAF_BYTES]
            for i in range(n) for j in range(n)]


def merkle_root(leaves):
    lvl = [h(b"\x00" + l) for l in leaves]
    while len(lvl) > 1:
        if len(lvl) % 2:
            lvl.append(lvl[-1])
        lvl = [h(b"\x01" + lvl[k] + lvl[k + 1]) for k in range(0, len(lvl), 2)]
    return lvl[0]


def fp_now_shape(x):
    return (13, x.shape[1] // BLOCK, x.shape[2] // BLOCK)


def fingerprint(x):
    """Robust per-band fingerprint: 8x8 block means (survives requantization/lossless re-encoding, not edits)."""
    n = x.shape[1] // BLOCK
    return np.round(x.astype(np.float64).reshape(13, n, BLOCK, n, BLOCK).mean((2, 4))).astype(int).tolist()


# ---------------------------------------------------------------- emulated trust anchor (software HSM)
class TrustAnchor:
    """Ed25519 key sealed with a passphrase (PKCS#8 + scrypt/AES). Stands in for an HSM/TPM: no purchase required."""

    def __init__(self, keydir):
        self.keydir = keydir

    def keygen(self, passphrase, key_id="eo-signer-01"):
        os.makedirs(self.keydir, exist_ok=True)
        sk = Ed25519PrivateKey.generate()
        open(os.path.join(self.keydir, f"{key_id}.key"), "wb").write(sk.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase.encode())))
        pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        trust = self.trust_list()
        trust[key_id] = dict(pub=base64.b64encode(pub).decode(), status="active", created=int(time.time()))
        json.dump(trust, open(os.path.join(self.keydir, "trust_list.json"), "w"), indent=1)
        return key_id

    def trust_list(self):
        p = os.path.join(self.keydir, "trust_list.json")
        return json.load(open(p)) if os.path.exists(p) else {}

    def revoke(self, key_id, at=None):
        t = self.trust_list(); t[key_id]["status"] = "revoked"; t[key_id]["revoked_at"] = float(at or time.time())
        json.dump(t, open(os.path.join(self.keydir, "trust_list.json"), "w"), indent=1)

    def _load(self, key_id, passphrase):
        return serialization.load_pem_private_key(open(os.path.join(self.keydir, f"{key_id}.key"), "rb").read(),
                                                  passphrase.encode())

    def sign(self, payload, key_id, passphrase):
        return self._load(key_id, passphrase).sign(payload)


# ---------------------------------------------------------------- sign
def build_manifest(x, claim, key_id, prev_manifest_hash=None, forensic_score=None):
    x = np.asarray(x)
    raw = {BANDS[b]: merkle_leaves(x, b) for b in range(13)}
    leaves = {k: base64.b64encode(b"".join(v)).decode() for k, v in raw.items()}  # packed 64-bit leaves
    return {
        "schema": SCHEMA,
        "manifest_id": str(uuid.uuid4()),
        "claim_generator": "thirteen-witnesses/0.1",
        "signer": key_id,
        "signed_at": int(time.time()),
        "claim": claim,  # source, acquisition time, tile id, geo, processing level
        "asset": {"shape": list(x.shape), "dtype": "uint16", "bands": BANDS,
                  "content_sha256": h(b"".join(band_bytes(x, b) for b in range(13))).hex(),
                  "band_sha256": {BANDS[b]: h(band_bytes(x, b)).hex() for b in range(13)},
                  "merkle_root": {k: merkle_root(v).hex() for k, v in raw.items()},
                  "merkle_leaves": leaves,
                  "fingerprint": base64.b64encode(np.asarray(fingerprint(x), "<u2").tobytes()).decode()},
        "processing_log": {"prev_manifest_sha256": prev_manifest_hash, "steps": claim.get("processing", [])},
        "screening": {"forensic_score_at_signing": forensic_score},
    }


def sign(x, claim, anchor, key_id, passphrase, **kw):
    m = build_manifest(x, claim, key_id, **kw)
    sig = anchor.sign(canon(m), key_id, passphrase)
    return {"manifest": m, "signature": base64.b64encode(sig).decode(), "alg": "Ed25519"}


# ---------------------------------------------------------------- replay ledger (append-only, hash-chained)
class Ledger:
    def __init__(self, path):
        self.path = path

    def entries(self):
        if not os.path.exists(self.path):
            return []
        return [json.loads(l) for l in open(self.path) if l.strip()]

    def check_chain(self):
        prev = "0" * 64
        for e in self.entries():
            keys = ("prev", "manifest_id", "content", "claim_time") + (("fp",) if "fp" in e else ())
            if e["prev"] != prev or e["hash"] != h(canon({k: e[k] for k in keys})).hex():
                return False
            prev = e["hash"]
        return True

    def seen(self, manifest_id, content):
        hits = [e for e in self.entries() if e["manifest_id"] == manifest_id or e["content"] == content]
        return hits

    def near(self, fp, manifest_id):
        """Entries of *other* manifests whose robust fingerprint matches within the benign tolerance:
        the same scene re-signed after a tiny perturbation (e.g. +-1 DN) to dodge the exact-hash lookup."""
        hits = []
        for e in self.entries():
            if e.get("fp") and e["manifest_id"] != manifest_id:
                ref = np.frombuffer(base64.b64decode(e["fp"]), "<u2").astype(float)
                if ref.shape == fp.shape and np.all(np.abs(fp - ref) <= FP_TOL * np.abs(ref) + FP_ABS):
                    hits.append(e)
        return hits

    def append(self, manifest_id, content, claim_time, fp=None):
        es = self.entries()
        prev = es[-1]["hash"] if es else "0" * 64
        e = {"prev": prev, "manifest_id": manifest_id, "content": content, "claim_time": claim_time}
        if fp is not None:
            e["fp"] = base64.b64encode(np.asarray(fp, "<u2").tobytes()).decode()
        e["hash"] = h(canon(e)).hex()
        open(self.path, "a").write(json.dumps(e) + "\n")


# ---------------------------------------------------------------- verify
def validate_tile(x):
    """Input hardening: reject malformed inputs before any parsing of pixels by the models."""
    if not isinstance(x, np.ndarray):
        return "NOT_ARRAY"
    if x.ndim != 3 or x.shape[0] != 13 or x.shape[1] != x.shape[2] or x.shape[1] % BLOCK or x.shape[1] > 1024:
        return "BAD_SHAPE"
    if not np.issubdtype(x.dtype, np.integer):
        if not np.issubdtype(x.dtype, np.floating):
            return "BAD_DTYPE"
        if not np.all(np.isfinite(x)):
            return "NON_FINITE"
        if np.any(x != np.round(x)):
            return "NON_INTEGER"  # fractional DN would be silently truncated before hashing
    if x.min() < 0 or x.max() > MAX_DN:
        return "OUT_OF_RANGE"
    return None


def verify_seal(x, envelope, anchor, ledger=None, register=True, trusted_time=None):
    """Cryptographic + structural verification. Returns dict(status, reasons, tampered_blocks, ...).
    trusted_time: signing time proven by an RFC 3161 timestamp (C2PA packaging, tw.c2pa_seal). A revoked key's
    signature is still accepted when that proven time is before the revocation; the manifest's own signed_at is
    written by the signer and never trusted for this."""
    r = {"status": None, "reasons": [], "tampered_blocks": None, "bands_changed": []}
    bad = validate_tile(x)
    if bad:
        return {**r, "status": "REJECTED", "reasons": [bad]}
    if envelope is None:
        return {**r, "status": "NO_MANIFEST", "reasons": ["MANIFEST_MISSING"]}
    try:
        m, sig = envelope["manifest"], base64.b64decode(envelope["signature"], validate=True)
        assert envelope.get("alg") == "Ed25519" and m.get("schema") == SCHEMA
        key = anchor.trust_list().get(m["signer"])
    except Exception:
        return {**r, "status": "REJECTED", "reasons": ["MANIFEST_MALFORMED"]}
    if key is None:
        return {**r, "status": "REJECTED", "reasons": ["UNKNOWN_SIGNER"]}
    if key["status"] != "active":
        if not (trusted_time and key.get("revoked_at") and trusted_time < key["revoked_at"] - REVOKE_SKEW):
            return {**r, "status": "REJECTED", "reasons": ["SIGNER_REVOKED"]}
        r["reasons"].append("SIGNED_BEFORE_REVOCATION")
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(key["pub"])).verify(sig, canon(m))
    except InvalidSignature:
        return {**r, "status": "REJECTED", "reasons": ["BAD_SIGNATURE"]}
    if list(x.shape) != m["asset"]["shape"]:
        return {**r, "status": "TAMPERED", "reasons": ["SHAPE_MISMATCH"]}
    x16 = x.astype(np.uint16)
    content = h(b"".join(band_bytes(x16, b) for b in range(13))).hex()
    fp_flat = np.asarray(fingerprint(x16), float).ravel()
    if ledger is not None:
        hits = [e for e in ledger.seen(m["manifest_id"], content)]
        if any(e["manifest_id"] == m["manifest_id"] for e in hits):
            r["reasons"].append("REPLAY_MANIFEST")
        if any(e["content"] == content and e["manifest_id"] != m["manifest_id"] for e in hits):
            r["reasons"].append("REPLAY_CONTENT")  # same pixels re-signed/resubmitted with a new claim (date swap)
        if "REPLAY_CONTENT" not in r["reasons"] and ledger.near(fp_flat, m["manifest_id"]):
            r["reasons"].append("REPLAY_NEAR")     # same scene, perturbed by a few DN, re-signed with a new claim
    if content == m["asset"]["content_sha256"]:
        r["status"] = "REPLAY" if any(k.startswith("REPLAY") for k in r["reasons"]) else "INTACT"
    else:
        # localise: which bands, which 8x8 blocks
        n = x.shape[1] // BLOCK
        blocks = np.zeros((13, n, n), bool)
        names = m["asset"].get("bands", BANDS)  # keys as written by the signer (Phase 1 manifests used old labels)
        for b in range(13):
            if h(band_bytes(x16, b)).hex() != m["asset"]["band_sha256"][names[b]]:
                r["bands_changed"].append(BANDS[b])
                got = merkle_leaves(x16, b)
                packed = base64.b64decode(m["asset"]["merkle_leaves"][names[b]])
                exp = [packed[k:k + LEAF_BYTES] for k in range(0, len(packed), LEAF_BYTES)]
                blocks[b] = (np.array([g != e for g, e in zip(got, exp)])).reshape(n, n)
        r["tampered_blocks"] = blocks.any(0).astype(int).tolist()
        fp_now, fp_ref = np.array(fingerprint(x16), float), np.frombuffer(base64.b64decode(m["asset"]["fingerprint"]), "<u2").reshape(fp_now_shape(x16)).astype(float)
        rel = np.abs(fp_now - fp_ref) / (FP_TOL * np.abs(fp_ref) + FP_ABS)
        r["fingerprint_max_dev"] = float(rel.max())
        if rel.max() <= 1:
            r["status"] = "PROCESSED"; r["reasons"].append("BENIGN_REPROCESSING")
        else:
            r["status"] = "TAMPERED"; r["reasons"].append("CONTENT_EDITED")
        if any(k.startswith("REPLAY") for k in r["reasons"]):
            r["status"] = "REPLAY"
    if ledger is not None and register and r["status"] in ("INTACT", "PROCESSED"):
        ledger.append(m["manifest_id"], content, m["claim"].get("acquired"), fp=fp_flat)
    return r


# ---------------------------------------------------------------- verdict policy (seal x forensics)
def verdict(seal, forensic_score, thr):
    """VERIFIED / PROCESSED / SUSPECT / TAMPERED / REJECTED. Forensics always runs; a valid seal never silences it."""
    s, high, mid = seal["status"], forensic_score >= thr["fpr1"], forensic_score >= thr["fpr5"]
    if s in ("REJECTED", "REPLAY"):
        return "REJECTED", "quarantine; payout blocked"
    if s == "TAMPERED":
        return "TAMPERED", "quarantine; payout blocked; analyst gets block map + heatmap"
    if s == "INTACT":
        if high:
            return "SUSPECT", "seal valid but pixels forged before signing (insider) -> escalate"
        return "VERIFIED", "release"
    if s == "PROCESSED":
        return ("SUSPECT", "reprocessed and forensically anomalous -> analyst") if mid else ("PROCESSED", "release with note")
    # NO_MANIFEST: forensics only
    if high:
        return "TAMPERED", "unsigned and forensically forged -> quarantine"
    if mid:
        return "SUSPECT", "unsigned and anomalous -> analyst review"
    return "UNVERIFIED", "no provenance; forensics clean; policy decides (default: hold for manual check)"
