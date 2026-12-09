"""Command-line front end: keygen / sign / verify a 13-band tile (python -m tw.cli <cmd>)."""
import argparse, json, os, pickle, sys
import numpy as np

from . import provenance as P


def load_tile(path):
    """Any supported file (tw.io: .npy, GeoTIFF, PNG, JPEG; decided by content) -> (13,H,W) array.
    Exits with the named rejection code when the file cannot be a 13-band tile."""
    from . import io as IO
    try:
        L = IO.read(path)
    except IO.Rejected as e:
        sys.exit(f"error: tile rejected ({e.code}{': ' + e.detail if e.detail else ''})")
    if L.kind != "ms13":
        sys.exit("error: tile rejected (RGB_ONLY: 13 bands needed; use python -m tw.batch for RGB files)")
    return L.x


def passphrase(a):
    p = a.passphrase or os.environ.get("TW_PASSPHRASE")
    if not p:
        sys.exit("error: passphrase required (--passphrase or env TW_PASSPHRASE)")
    return p


def load_detector(path):
    if not path or not os.path.exists(path):
        return None
    from . import fusion, witnesses  # noqa: F401  (classes needed to unpickle)
    with open(path, "rb") as fh:
        return pickle.load(fh)  # trusted local artefact produced by tw.run_eval


def cmd_keygen(a):
    kid = P.TrustAnchor(a.keydir).keygen(passphrase(a), a.key_id)
    print(json.dumps({"key_id": kid, "keydir": a.keydir, "trust_list": os.path.join(a.keydir, "trust_list.json")}))


def cmd_sign(a):
    x = load_tile(a.tile)
    bad = P.validate_tile(x)
    if bad:
        sys.exit(f"error: tile rejected ({bad})")
    claim = {"source": a.source, "acquired": a.acquired, "tile_id": a.tile_id or os.path.basename(a.tile),
             "processing": a.processing.split(",") if a.processing else []}
    if a.c2pa:                                   # official C2PA GeoTIFF with an RFC 3161 timestamp
        from . import c2pa_seal as C
        out = a.out or os.path.splitext(a.tile)[0] + ".c2pa.tif"
        env, info = C.sign_geotiff(x, out, claim, P.TrustAnchor(a.keydir), a.key_id, passphrase(a),
                                   tsa=None if a.no_timestamp else C.TSA_URL)
        print(json.dumps({"signed_tiff": out, "manifest_id": env["manifest"]["manifest_id"], "bytes": os.path.getsize(out), **info}))
        return
    env = P.sign(x.astype(np.uint16), claim, P.TrustAnchor(a.keydir), a.key_id, passphrase(a))
    out = a.out or a.tile + ".manifest.json"
    with open(out, "w") as fh:
        json.dump(env, fh)
    print(json.dumps({"manifest": out, "manifest_id": env["manifest"]["manifest_id"], "bytes": os.path.getsize(out)}))


def cmd_verify(a):
    x = load_tile(a.tile)
    mpath = a.manifest or a.tile + ".manifest.json"
    env = None
    if os.path.exists(mpath):
        try:
            env = json.load(open(mpath))
        except ValueError:
            env = "<malformed>"
    ledger = P.Ledger(a.ledger) if a.ledger else None
    seal = None
    if env is None and a.tile.lower().endswith((".tif", ".tiff")):
        from . import c2pa_seal as C
        seal = C.verify_file(a.tile, x, P.TrustAnchor(a.keydir), ledger)
        mpath = a.tile + " (embedded C2PA)" if seal is not None else mpath
    if seal is None:
        seal = P.verify_seal(x, env, P.TrustAnchor(a.keydir), ledger)
    out = {"tile": a.tile, "manifest": mpath if env is not None or "c2pa" in seal else None, "seal": seal}
    det = load_detector(a.detector)
    if det is not None and P.validate_tile(x) is None and x.shape == (13, 64, 64):
        score, heat, _ = det.analyse(x.astype(np.float32))
        thr = det.thresholds_for(x)[0] if hasattr(det, "thresholds_for") else det.threshold
        out["forensics"] = {"score": score, "thresholds": thr}
        if a.heatmap:
            import cv2
            img = cv2.applyColorMap((np.clip(heat, 0, 1) * 255).astype(np.uint8), cv2.COLORMAP_JET)
            cv2.imwrite(a.heatmap, cv2.resize(img, (256, 256), interpolation=cv2.INTER_NEAREST))
            out["forensics"]["heatmap"] = a.heatmap
    else:
        score, thr = 0.0, {"fpr1": float("inf"), "fpr5": float("inf")}
        out["forensics"] = {"skipped": "no detector available" if det is None else "tile not forensically analysable"}
    v, action = P.verdict(seal, score, thr)
    out["verdict"], out["action"] = v, action
    out["mode"] = "seal+forensics" if "score" in out["forensics"] else "seal-only"
    if ledger is not None:
        out["ledger_chain_ok"] = ledger.check_chain()
    print(json.dumps(out, indent=1))
    return 0 if v in ("VERIFIED", "PROCESSED") else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.cli", description="Signed provenance + forensics for Sentinel-2 13-band tiles")
    sp = ap.add_subparsers(dest="cmd", required=True)
    k = sp.add_parser("keygen", help="create a passphrase-sealed Ed25519 signing key")
    k.add_argument("--keydir", default="keys"); k.add_argument("--key-id", default="eo-signer-01")
    k.add_argument("--passphrase")
    s = sp.add_parser("sign", help="sign a tile -> manifest envelope JSON")
    s.add_argument("tile"); s.add_argument("--keydir", default="keys"); s.add_argument("--key-id", default="eo-signer-01")
    s.add_argument("--passphrase"); s.add_argument("--acquired", required=True); s.add_argument("--tile-id")
    s.add_argument("--source", default="Sentinel-2 L1C"); s.add_argument("--processing", default="")
    s.add_argument("--out")
    s.add_argument("--c2pa", action="store_true", help="write a C2PA-signed GeoTIFF (tile.c2pa.tif) instead of a sidecar JSON")
    s.add_argument("--no-timestamp", action="store_true", help="with --c2pa: do not contact the timestamp authority")
    v = sp.add_parser("verify", help="verify seal (+ forensics if a detector is available)")
    v.add_argument("tile"); v.add_argument("--manifest"); v.add_argument("--keydir", default="keys")
    v.add_argument("--ledger", default="ledger.jsonl"); v.add_argument("--detector", default="outputs_p2e/detector.pkl")
    v.add_argument("--heatmap")
    a = ap.parse_args(argv)
    return {"keygen": cmd_keygen, "sign": cmd_sign, "verify": cmd_verify}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
