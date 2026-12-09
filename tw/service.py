"""Local analyst service (Phase 2, tasks B1 + B2): the model is loaded once, every request answers in well under 1 s.

    python -m tw.service [--detector outputs_p2e/detector.pkl] [--keydir keys] [--ledger ledger.jsonl] [--port 8013]
    then open http://127.0.0.1:8013

Endpoints
  GET  /                 analyst dashboard (static, works offline)
  GET  /health           model + trust-list status
  POST /verify           multipart: tile (required), manifest (optional) -> verdict, kill-chain stage, block map, heatmap
  POST /sign             multipart: tile, acquired, tile_id, passphrase[, c2pa=1] -> manifest JSON, or with c2pa=1 a
                         C2PA-signed GeoTIFF with an RFC 3161 timestamp (tw.c2pa_seal)
  POST /batch            JSON {"folder": "..."} -> runs tw.batch on a local folder, returns the summary
Binds to 127.0.0.1 only; uploads are written to a private temporary folder and deleted after each request.
"""
import argparse, base64, io, json, os, shutil, tempfile, time

import cv2
import numpy as np

from . import batch as B
from . import provenance as P
from .cli import load_detector
from .data import RGB

STATIC = os.path.join(os.path.dirname(__file__), "static")
CFG = {}


def png_b64(img):
    ok, buf = cv2.imencode(".png", img)
    return "data:image/png;base64," + base64.b64encode(buf.tobytes()).decode()


def rgb_preview(x, size=256):
    rgb = x[RGB].astype(np.float32)
    lo, hi = np.percentile(rgb, 1), np.percentile(rgb, 99) + 1
    u8 = np.clip((rgb - lo) / (hi - lo) * 255, 0, 255).astype(np.uint8).transpose(1, 2, 0)[..., ::-1]
    return cv2.resize(u8, (size, size), interpolation=cv2.INTER_NEAREST)


def heat_png(h, size=256):
    return cv2.resize(cv2.applyColorMap((np.clip(h, 0, 1) * 255).astype(np.uint8), cv2.COLORMAP_INFERNO),
                      (size, size), interpolation=cv2.INTER_NEAREST)


def map_png(m, size=128):
    m = np.asarray(m, np.float32)
    lo, hi = np.percentile(m, 2), np.percentile(m, 99.5) + 1e-9
    return heat_png(np.clip((m - lo) / (hi - lo), 0, 1), size)


def render(row, d, t0):
    """analyse_file row + detail -> the JSON the dashboard draws."""
    out = {k: row.get(k, "") for k in B.COLS + ["stage"]}
    out["stage_name"] = B.STAGES.get(row.get("stage", 0), "not stopped")
    seal = d.get("seal", {})
    out["seal_detail"] = {k: v for k, v in seal.items() if k in ("status", "reasons", "bands_changed", "fingerprint_max_dev", "c2pa")}
    if seal.get("tampered_blocks") is not None:
        out["tampered_blocks"] = seal["tampered_blocks"]
    if "rgb_img" in d:                                   # RGB fallback path: picture + U-Net heatmap only
        im = d["rgb_img"].astype(np.float32)
        u8 = np.clip((im - np.percentile(im, 1)) / (np.percentile(im, 99) - np.percentile(im, 1) + 1e-6) * 255, 0, 255)
        out["images"] = {"rgb": png_b64(cv2.resize(u8.astype(np.uint8)[..., ::-1], (256, 256), interpolation=cv2.INTER_NEAREST)),
                         "heat": png_b64(heat_png(d["heat"]))}
    elif "x" in d:
        x = d["x"]
        r, c = d.get("window", (0, 0))
        out["images"] = {"rgb": png_b64(rgb_preview(x[:, r:r + 64, c:c + 64]))}
        if "heat" in d:
            out["images"]["heat"] = png_b64(heat_png(d["heat"]))
            out["images"]["witnesses"] = {k: png_b64(map_png(d["maps"][k]))
                                          for k in ("phys_max", "res20", "res60", "atmo_leak", "noise_dev", "clone", "spec_out")}
    out["ms"] = round((time.perf_counter() - t0) * 1e3) if t0 else row.get("ms", "")
    return out


DEMO_PICK = [("Residential", 0), ("AnnualCrop", 0), ("River", 0), ("Forest", 0)]


def demo_state():
    """Four real EuroSAT tiles from the bench split, signed with a THROWAWAY demo key (own trust list and
    ledger in a temporary folder), so the live panel never touches the real keys."""
    if "demo" in CFG:
        return CFG["demo"]
    from .data import CLASSES
    from .splits import all_tiles, splits
    X, y, _ = all_tiles(); S = splits()
    tiles, cls = [], []
    for name, j in DEMO_PICK:
        idx = [g for g in S["bench"] if y[g] == CLASSES.index(name)]
        tiles.append(np.asarray(X[idx[j]], np.uint16)); cls.append(name)
    wd = tempfile.mkdtemp(prefix="tw_demo_")
    pw = base64.b64encode(os.urandom(18)).decode()
    anchor = P.TrustAnchor(os.path.join(wd, "keys")); anchor.keygen(pw, "demo-signer")
    env = [P.sign(t, {"source": "Sentinel-2 L1C", "acquired": "2026-07-14", "tile_id": f"demo-{i}", "processing": []},
                  anchor, "demo-signer", pw) for i, t in enumerate(tiles)]
    CFG["demo"] = {"tiles": tiles, "cls": cls, "env": env, "anchor": anchor, "ledger": P.Ledger(os.path.join(wd, "ledger.jsonl"))}
    return CFG["demo"]


def live_forge(x, attack, r, c, s, donor):
    """Forgery placed where the jury clicked. x uint16 [13,64,64] -> uint16."""
    from . import attacks as A
    out = x.astype(np.float32)
    if attack == "none":
        return x
    if attack == "splice":
        out[:, r:r + s, c:c + s] = donor[:, r:r + s, c:c + s]
    elif attack == "copy_move":
        sr, sc = (r + s + 4) % (64 - s), (c + 32) % (64 - s)
        out[:, r:r + s, c:c + s] = x[:, sr:sr + s, sc:sc + s]
    elif attack == "rgb_only":
        out[RGB, r:r + s, c:c + s] = donor[RGB][:, r:r + s, c:c + s]
    elif attack in ("inpaint", "lama"):
        m = np.zeros((64, 64), np.uint8)
        cv2.ellipse(m, (c + s // 2, r + s // 2), (max(s // 2, 2), max(s // 2, 2)), 0, 0, 360, 1, -1)
        if attack == "inpaint":
            out = A._inpaint(out, m, cv2.INPAINT_NS)
        else:
            if "lama" not in CFG:
                try:
                    from .genfill import Lama
                    CFG["lama"] = Lama()
                except Exception as e:
                    raise RuntimeError(f"LaMa not available here: {type(e).__name__}")
            from .genfill import stretch
            order = list(range(13)) + [0, 1]
            u, inv = stretch(out)
            g = CFG["lama"].fill(np.stack([u[order[k:k + 3]] for k in range(0, 15, 3)]), m).reshape(15, 64, 64)[:13]
            out = np.where(m[None] > 0, inv(g), out)
    else:
        raise RuntimeError(f"unknown attack {attack}")
    return np.clip(np.round(out), 0, P.MAX_DN).astype(np.uint16)


def build_app():
    from fastapi import FastAPI, File, Form, HTTPException, UploadFile
    from fastapi.responses import FileResponse, JSONResponse

    app = FastAPI(title="Thirteen Witnesses", docs_url="/api")

    @app.get("/")
    def index():
        return FileResponse(os.path.join(STATIC, "index.html"))

    @app.get("/health")
    def health():
        det = CFG["det"]
        return {"detector": CFG["detector"], "loaded": det is not None,
                "per_class_thresholds": bool(getattr(det, "threshold_by_class", None)),
                "signers": {k: v["status"] for k, v in CFG["anchor"].trust_list().items()},
                "ledger": CFG["ledger_path"], "ledger_chain_ok": CFG["ledger"].check_chain() if CFG["ledger"] else None}

    @app.post("/verify")
    async def verify(tile: UploadFile = File(...), manifest: UploadFile | None = File(None)):
        t0 = time.perf_counter()
        tmp = tempfile.mkdtemp(prefix="tw_")
        try:
            name = os.path.basename(tile.filename or "upload.bin") or "upload.bin"
            path = os.path.join(tmp, name)
            data = await tile.read()
            if len(data) > 64 << 20:
                raise HTTPException(413, "file larger than 64 MB")
            with open(path, "wb") as fh:
                fh.write(data)
            mpath = None
            if manifest is not None and manifest.filename:
                mpath = os.path.join(tmp, "manifest.json")
                with open(mpath, "wb") as fh:
                    fh.write(await manifest.read())
            d = {}
            row = B.analyse_file(path, CFG["det"], CFG["anchor"], CFG["ledger"], manifest_path=mpath or os.path.join(tmp, "-"),
                                 detail=d)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return JSONResponse(render(row, d, t0))

    @app.post("/sign")
    async def sign(tile: UploadFile = File(...), acquired: str = Form(...), tile_id: str = Form(""),
                   passphrase: str = Form(...), key_id: str = Form("eo-signer-01"), c2pa: bool = Form(False)):
        from . import io as IO
        tmp = tempfile.mkdtemp(prefix="tw_")
        try:
            path = os.path.join(tmp, os.path.basename(tile.filename or "tile.npy"))
            with open(path, "wb") as fh:
                fh.write(await tile.read())
            try:
                L = IO.read(path)
            except IO.Rejected as e:
                raise HTTPException(400, f"rejected: {e.code}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        if L.kind != "ms13" or P.validate_tile(L.x):
            raise HTTPException(400, f"rejected: {P.validate_tile(L.x) if L.kind == 'ms13' else 'RGB_ONLY'}")
        claim = {"source": "Sentinel-2 L1C", "acquired": acquired, "tile_id": tile_id or tile.filename, "processing": []}
        if c2pa:
            from fastapi.responses import Response
            from . import c2pa_seal as C
            tmp = tempfile.mkdtemp(prefix="tw_")
            try:
                out = os.path.join(tmp, "signed.c2pa.tif")
                env, info = C.sign_geotiff(L.x, out, claim, CFG["anchor"], key_id, passphrase)
                data = open(out, "rb").read()
            except Exception as e:
                raise HTTPException(403, f"signing failed: {type(e).__name__}")
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            stem = os.path.splitext(os.path.basename(tile.filename or "tile"))[0]
            return Response(data, media_type="image/tiff", headers={
                "Content-Disposition": f'attachment; filename="{stem}.c2pa.tif"',
                "X-TW-Timestamped": str(info.get("timestamped", False)).lower()})
        try:
            env = P.sign(L.x.astype(np.uint16), claim, CFG["anchor"], key_id, passphrase)
        except Exception as e:
            raise HTTPException(403, f"signing failed: {type(e).__name__}")
        return JSONResponse(env)

    # ------------------------------------------------------------ live attack panel (task B4)
    @app.get("/demo/tiles")
    def demo_tiles():
        D = demo_state()
        return [{"id": k, "class": D["cls"][k], "rgb": png_b64(rgb_preview(x))} for k, x in enumerate(D["tiles"])]

    @app.post("/demo/reset")
    def demo_reset():
        CFG.pop("demo", None); demo_state()
        return {"ok": True}

    @app.post("/demo/attack")
    def demo_attack(req: dict):
        t0 = time.perf_counter()
        D = demo_state()
        k = int(req.get("tile", 0)) % len(D["tiles"])
        attack, size = req.get("attack", "splice"), int(np.clip(int(req.get("size", 16)), 4, 40))
        r, c = (int(np.clip(int(req.get(v, 32)) - size // 2, 0, 64 - size)) for v in ("r", "c"))
        x = D["tiles"][k].copy()
        try:
            xf = live_forge(x, attack, r, c, size, D["tiles"][(k + 1) % len(D["tiles"])])
        except RuntimeError as e:
            raise HTTPException(501, str(e))
        tmp = tempfile.mkdtemp(prefix="tw_")
        try:
            path = os.path.join(tmp, f"demo_{k}_{attack}.npy")
            np.save(path, xf.astype(np.uint16))
            mpath = os.path.join(tmp, "m.json")
            if not req.get("strip_manifest"):
                with open(mpath, "w") as fh:
                    json.dump(D["env"][k], fh)
            d = {}
            row = B.analyse_file(path, CFG["det"], D["anchor"], D["ledger"] if req.get("ledger") else None,
                                 manifest_path=mpath, detail=d)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return JSONResponse(render(row, d, t0))

    @app.post("/sim/run")
    def sim_run():
        from . import sim
        if CFG["det"] is None:
            raise HTTPException(503, "no detector loaded")
        if CFG.get("sim_busy"):
            raise HTTPException(409, "a simulation is already running")
        CFG["sim_busy"] = True
        try:
            return sim.run(CFG["det"])
        finally:
            CFG["sim_busy"] = False

    @app.post("/batch")
    def batch(req: dict):
        folder = req.get("folder", "")
        if not os.path.isdir(folder):
            raise HTTPException(400, "not a folder")
        out = os.path.join(folder, "_tw_results")
        rows = B.run(folder, out, CFG["detector"], CFG["keydir"], CFG["ledger_path"])
        from collections import Counter
        return {"files": len(rows), "verdicts": dict(Counter(r["verdict"] for r in rows)),
                "csv": os.path.join(out, "results.csv"), "rows": rows}

    return app


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.service")
    ap.add_argument("--detector", default="outputs_p2e/detector.pkl"); ap.add_argument("--keydir", default="keys")
    ap.add_argument("--ledger", default="ledger.jsonl"); ap.add_argument("--port", type=int, default=8013)
    ap.add_argument("--no-warm", action="store_true", help="do not preload LaMa and the demo tiles at start")
    a = ap.parse_args(argv)
    CFG.update(detector=a.detector, det=load_detector(a.detector), keydir=a.keydir, anchor=P.TrustAnchor(a.keydir),
               ledger_path=a.ledger, ledger=P.Ledger(a.ledger) if a.ledger else None)
    if not a.no_warm:
        t = time.time()
        try:
            from .genfill import Lama
            CFG["lama"] = Lama()              # so the first live AI-inpainting attack does not wait for model loading
            demo_state()
            print(f"live-attack models ready in {time.time() - t:.0f} s")
        except Exception as e:
            print(f"LaMa not loaded ({type(e).__name__}); the AI-inpainting attack will be unavailable")
    import uvicorn
    print(f"Thirteen Witnesses on http://127.0.0.1:{a.port}  (detector: {a.detector}, loaded: {CFG['det'] is not None})")
    uvicorn.run(build_app(), host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
