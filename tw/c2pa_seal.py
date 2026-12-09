"""Official C2PA packaging of the seal (plan items C1 + C3): a signed 13-band GeoTIFF that any C2PA tool can check.

    sign_geotiff(x, "tile.tif", claim, anchor, key_id, passphrase)  -> GeoTIFF with an embedded C2PA manifest
    read_c2pa("tile.tif", anchor)                                    -> C2PA validation + our envelope, or None

Two signatures, two jobs:
  - C2PA (c2pa-python, ES256, X.509 chain under the hub's root, RFC 3161 timestamp from a public TSA): the standard
    wrapper. It binds the whole file (data hash), names the signer by certificate, and proves WHEN it was signed.
  - our Ed25519 envelope (tw.provenance), carried inside as the custom assertion "org.thirteenwitnesses.seal":
    per-band hashes, 8x8 Merkle leaves (localises an edit), robust fingerprint (benign reprocessing), replay ledger.

Trusted timestamps fix the revocation gap found in the kill-chain simulation: without them, revoking a stolen key
also voids every honest tile it signed. With them, a tile whose timestamp predates the revocation stays valid
(reason SIGNED_BEFORE_REVOCATION) and only signatures made after the theft are refused.
Offline (no TSA reachable) the tile is still signed, without a timestamp, and the old rule applies.
Test PKI only: the root is generated locally (keys/c2pa_root.*); a real deployment uses the operator's CA.
"""
import datetime as dt
import json, os, tempfile

import numpy as np

from . import provenance as P

TSA_URL = os.environ.get("TW_TSA_URL", "http://timestamp.digicert.com")
ASSERTION = "org.thirteenwitnesses.seal"
ORG = "Thirteen Witnesses (test PKI)"


# ---------------------------------------------------------------- test PKI: one root, one certificate per signer key
def _name(cn):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG)])


def _root(keydir):
    """Load or create the root CA (keys/c2pa_root.key + .pem). Returns (key, cert)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    kp, cp = os.path.join(keydir, "c2pa_root.key"), os.path.join(keydir, "c2pa_root.pem")
    if os.path.exists(kp) and os.path.exists(cp):
        return (serialization.load_pem_private_key(open(kp, "rb").read(), None),
                x509.load_pem_x509_certificate(open(cp, "rb").read()))
    os.makedirs(keydir, exist_ok=True)
    k = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(_name("TW Test Root CA")).issuer_name(_name("TW Test Root CA"))
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
         .sign(k, hashes.SHA256()))
    open(kp, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    open(cp, "wb").write(c.public_bytes(serialization.Encoding.PEM))
    return k, c


def _signer_cert(keydir, key_id, passphrase):
    """ES256 key + certificate for key_id (created once, key sealed with the same passphrase as the Ed25519 key)."""
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    kp, cp = os.path.join(keydir, f"{key_id}.c2pa.key"), os.path.join(keydir, f"{key_id}.c2pa.pem")
    rk, rc = _root(keydir)
    if not (os.path.exists(kp) and os.path.exists(cp)):
        k = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        c = (x509.CertificateBuilder().subject_name(_name(key_id)).issuer_name(rc.subject).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
             .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rk.public_key()), False)
             .sign(rk, hashes.SHA256()))
        open(kp, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.BestAvailableEncryption(passphrase.encode())))
        open(cp, "wb").write(c.public_bytes(serialization.Encoding.PEM))
    k = serialization.load_pem_private_key(open(kp, "rb").read(), passphrase.encode())
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    chain = open(cp, "rb").read() + rc.public_bytes(serialization.Encoding.PEM)
    return pem, chain


# ---------------------------------------------------------------- sign
def write_geotiff(x, path):
    import tifffile
    tifffile.imwrite(path, np.asarray(x, np.uint16), photometric="minisblack", planarconfig="separate",
                     metadata={"bands": P.BANDS})


def sign_geotiff(x, out_path, claim, anchor, key_id, passphrase, tsa=TSA_URL, **kw):
    """-> (envelope, info). Writes out_path: 13-band uint16 TIFF + embedded C2PA manifest carrying the envelope."""
    import c2pa
    x = np.asarray(x, np.uint16)
    env = P.sign(x, claim, anchor, key_id, passphrase, **kw)
    key_pem, chain = _signer_cert(anchor.keydir, key_id, passphrase)
    manifest = {
        "claim_generator_info": [{"name": "thirteen-witnesses", "version": "2.0"}],
        "title": os.path.basename(out_path), "format": "image/tiff",
        "assertions": [
            {"label": "c2pa.actions", "data": {"actions": [{
                "action": "c2pa.created",
                "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
                "softwareAgent": claim.get("source", "Sentinel-2 L1C")}]}},
            {"label": ASSERTION, "data": env},
        ]}
    with tempfile.TemporaryDirectory(dir=os.path.dirname(os.path.abspath(out_path)) or None) as tmp:
        raw = os.path.join(tmp, "raw.tif")
        write_geotiff(x, raw)
        info = {"timestamp_requested": bool(tsa), "tsa": tsa or None}
        for url in ([tsa, None] if tsa else [None]):
            try:
                signer = c2pa.Signer.from_info(c2pa.C2paSignerInfo(b"es256", chain, key_pem, url.encode() if url else None))
                if os.path.exists(out_path):
                    os.remove(out_path)
                c2pa.Builder(manifest).sign_file(raw, out_path, signer)
                info["timestamped"] = bool(url)
                break
            except Exception as e:                      # TSA unreachable: sign without a timestamp, say so
                if url is None:
                    raise
                info["tsa_error"] = f"{type(e).__name__}: {str(e)[:120]}"
    return env, info


# ---------------------------------------------------------------- read / verify
def _context(anchor):
    import c2pa
    root = os.path.join(anchor.keydir, "c2pa_root.pem")
    trust = {"trust": {"user_anchors": open(root).read()}, "verify": {"verify_trust": True}} if os.path.exists(root) else {}
    return c2pa.Context(c2pa.Settings.from_dict(trust)) if trust else None


def read_c2pa(path, anchor):
    """None if the file carries no C2PA manifest. Otherwise dict(state, failures, signer, timestamp, envelope)."""
    import c2pa
    try:
        r = c2pa.Reader(path, context=_context(anchor))
    except Exception as e:
        msg = str(e)
        if "JumbfNotFound" in msg or "ManifestNotFound" in msg or "no JUMBF" in msg.lower() or "not found" in msg.lower():
            return None
        return {"state": "Invalid", "failures": [f"C2PA_UNREADABLE:{type(e).__name__}"], "signer": None,
                "timestamp": None, "envelope": None}
    j = json.loads(r.json())
    am = j["manifests"][j["active_manifest"]]
    v = (r.get_validation_results() or {}).get("activeManifest", {})
    fails = [f["code"] for f in v.get("failure", [])]
    ok = [s["code"] for s in v.get("success", [])]
    env = next((a["data"] for a in am.get("assertions", []) if a.get("label") == ASSERTION), None)
    si = am.get("signature_info", {})
    ts = si.get("time") if "timeStamp.validated" in ok else None
    return {"state": r.get_validation_state(), "failures": fails, "signer": si.get("common_name"),
            "timestamp": ts, "envelope": env}


def verify_file(path, x, anchor, ledger=None, register=True):
    """Seal verdict for a C2PA-signed tile, or None when the file has no C2PA manifest.
    Order: C2PA signature + certificate trust -> our envelope (bands, blocks, replay) with the trusted timestamp."""
    c = read_c2pa(path, anchor)
    if c is None:
        return None
    base = {"status": "REJECTED", "tampered_blocks": None, "bands_changed": [], "c2pa": {k: v for k, v in c.items() if k != "envelope"}}
    f = set(c["failures"])
    if any(k.startswith("C2PA_UNREADABLE") for k in f) or "claimSignature.mismatch" in f:
        return {**base, "reasons": ["C2PA_BAD_SIGNATURE"]}
    if "signingCredential.untrusted" in f or "signingCredential.invalid" in f:
        return {**base, "reasons": ["C2PA_UNTRUSTED_SIGNER"]}
    if c["envelope"] is None:
        return {**base, "reasons": ["C2PA_NO_TW_ASSERTION"]}
    if c["signer"] and c["signer"] != c["envelope"].get("manifest", {}).get("signer"):
        return {**base, "reasons": ["C2PA_SIGNER_MISMATCH"]}
    t = None
    if c["timestamp"]:
        t = dt.datetime.fromisoformat(c["timestamp"].replace("Z", "+00:00")).timestamp()
    seal = P.verify_seal(x, c["envelope"], anchor, ledger, register=register, trusted_time=t)
    if "assertion.dataHash.mismatch" in f:
        seal["reasons"].append("C2PA_DATA_HASH_MISMATCH")
        if seal["status"] == "INTACT":              # pixels identical, file bytes re-written (re-save, metadata)
            seal["status"] = "PROCESSED"
    seal["c2pa"] = base["c2pa"]
    return seal
