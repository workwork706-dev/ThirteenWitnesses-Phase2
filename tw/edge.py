"""Verification dashboard: one tile in, the image, how we knew, and the verdict.

The source signs every tile, an attacker may alter it in transit (splice, AI repaint, replay, stolen key, unsigned
feed), and the receiver checks the seal and runs the 13-band forensics on every tile.

    python -m tw.edge provision                      keys + demo tiles (real bench tiles with a Stable Diffusion fill)
    python -m tw.edge serve [--detector outputs_p2e/detector.pkl]
    open http://localhost:8090

Source seal:
    leaf[k]  = SHA-256( 13 bands x 8 rows x 8 px of block k, uint16 little-endian, band-major )[:16]   k = 8*i + j
    message  = "TWEDGE1\0" | source id (16 B, NUL padded) | seq u32 | tile u32 | uptime_ms u32 | leaf[0..63]
Checks, in order: known source + valid signature -> key not revoked at receipt time -> sequence never seen (replay)
-> block hashes of the received pixels. Then the forensic detector always runs, and tw.provenance.verdict combines
both, as in the main service. Demo keys only.
"""
import argparse, base64, hashlib, io, json, os, struct, threading, time

import cv2
import numpy as np

from . import provenance as P
from .data import CLASSES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo_edge")
MAGIC_TILE = b"TWEDGE1\x00"
ATTACKS = ["none", "splice", "ai_fill", "replay", "stolen_key", "unsigned"]
LABEL = {"none": "Genuine tile", "splice": "Spliced patch", "ai_fill": "AI-painted edit (Stable Diffusion)",
         "replay": "Replay an old genuine tile", "stolen_key": "Forgery signed with a stolen, revoked key",
         "unsigned": "Unsigned legacy feed + AI edit"}
FLOOD_BOX = (20, 18, 26)        # r, c, size of the spliced patch (water from a lake tile)
STORY = {   # one line: how we knew
    "none": "Signature valid, every block hash matches, and the 13 bands agree with each other.",
    "splice": "A patch from another scene was pasted in. The block hashes break exactly where it was pasted, and the "
              "bands disagree there.",
    "ai_fill": "Part of the tile was repainted by Stable Diffusion in all 13 bands. The seal breaks, and the physical "
               "witnesses flag the painted area on their own.",
    "replay": "A genuine tile sent a second time. The signature is valid, but that sequence number was already used.",
    "stolen_key": "Signed with a key that was revoked 30 days ago: rejected before the pixels are read.",
    "unsigned": "No seal at all. Only the forensics can judge it, and the 13 bands betray the AI edit.",
}
WITNESSES = [("phys_max", "Physics", "each band predicted from the other 12"),
             ("res20", "Resolution 20 m", "20 m bands cannot hold 10 m edges"),
             ("res60", "Resolution 60 m", "60 m bands cannot hold 10 m edges"),
             ("atmo_leak", "Atmosphere", "B1/B9/B10 see air, not ground"),
             ("noise_dev", "Noise", "sensor noise must be stationary"),
             ("clone", "Clone", "no 13-band patch appears twice"),
             ("spec_out", "Spectral", "foreign material is a spectral outlier")]
BANDS = ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12", "B8A"]


# ---------------------------------------------------------------- source seal
def leaves(x):
    b = np.ascontiguousarray(np.asarray(x).astype("<u2").reshape(13, 8, 8, 8, 8).transpose(1, 3, 0, 2, 4))
    return b"".join(hashlib.sha256(b[i, j].tobytes()).digest()[:16] for i in range(8) for j in range(8))


def dev16(name):
    return name.encode()[:16].ljust(16, b"\x00")


def tile_message(dev, seq, tile, uptime, lv):
    return MAGIC_TILE + dev16(dev) + struct.pack("<III", seq, tile, uptime) + lv


def _priv(seed_hex):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))


def _pub_hex(seed_hex):
    from cryptography.hazmat.primitives import serialization as S
    return _priv(seed_hex).public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw).hex()


def _verify(pub_hex, sig, msg):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(sig, msg)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- the signing source (in-process)
class EmuDownlink:
    def __init__(self, keys, tiles):
        self.seed, self.dev, self.tiles = keys["sat-01"]["seed"], keys["sat-01"]["device"], tiles
        self.boot, self.n, self.t0 = int(time.time()) % 60000 + 1, 0, time.time()

    def get(self, i=None):
        self.n += 1
        i = (self.n - 1) % len(self.tiles) if i is None else int(i) % len(self.tiles)
        seq, up = (self.boot << 16) | self.n, int((time.time() - self.t0) * 1000) & 0xFFFFFFFF
        lv = leaves(self.tiles[i])
        sig = _priv(self.seed).sign(tile_message(self.dev, seq, i, up, lv))
        return _hdr(self.dev, seq, i, up, lv, sig), np.asarray(self.tiles[i], "<u2").tobytes()


def _hdr(dev, seq, tile, up, lv, sig):
    return {"X-TW-Device": dev, "X-TW-Seq": str(seq), "X-TW-Tile": str(tile), "X-TW-Uptime": str(up),
            "X-TW-Leaves": lv.hex(), "X-TW-Sig": sig.hex()}


# ---------------------------------------------------------------- ground station
class Ground:
    def __init__(self, det, keys, tiles, meta, downlink):
        self.det, self.keys, self.tiles, self.meta = det, keys, tiles, meta
        self.downlink = downlink
        self.lock, self.events, self.current = threading.Lock(), [], None
        self.n_ev = 0
        self.reset()

    def reset(self):
        self.last_seq, self.seen, self.captured = {}, set(), None
        self.stats = {"honest": 0, "honest_published": 0, "attacks": 0, "attacks_published": 0,
                      "honest_held": 0, "stopped_by": {}}

    # -- verification of an edge-sealed transmission
    def seal(self, h, body):
        if not h.get("X-TW-Sig"):
            return {"status": "NO_MANIFEST", "reasons": ["NO_EDGE_SEAL"]}
        dev, seq, up = h.get("X-TW-Device", ""), int(h.get("X-TW-Seq", 0)), int(h.get("X-TW-Uptime", 0))
        sig = bytes.fromhex(h["X-TW-Sig"])
        lv = bytes.fromhex(h.get("X-TW-Leaves", ""))
        msg = tile_message(dev, seq, int(h.get("X-TW-Tile", 0)), up, lv)
        cands = [k for k in self.keys.values() if k["device"] == dev]
        if not cands:
            return {"status": "REJECTED", "reasons": ["UNKNOWN_DEVICE"]}
        key = next((k for k in cands if _verify(k["pub"], sig, msg)), None)
        if key is None:
            return {"status": "REJECTED", "reasons": ["BAD_SIGNATURE"], "tampered_blocks": None}
        out = {"signer": key["key_id"], "seq": seq}
        if key.get("revoked_at") and time.time() >= key["revoked_at"]:
            return {**out, "status": "REJECTED", "reasons": [f"KEY_REVOKED({time.strftime('%Y-%m-%d', time.localtime(key['revoked_at']))})"]}
        digest = hashlib.sha256(msg + sig).digest()
        if seq <= self.last_seq.get(dev, -1) or digest in self.seen:
            return {**out, "status": "REPLAY", "reasons": [f"REPLAY(seq {seq & 0xFFFF} already used)"]}
        self.last_seq[dev] = seq; self.seen.add(digest)
        x = np.frombuffer(body, "<u2").reshape(13, 64, 64)
        now = leaves(x)
        bad = [k for k in range(64) if now[16 * k:16 * k + 16] != lv[16 * k:16 * k + 16]]
        if bad:
            return {**out, "status": "TAMPERED", "reasons": [f"PIXELS_CHANGED_AFTER_SIGNING({len(bad)} of 64 blocks)"],
                    "tampered_blocks": [[k // 8, k % 8] for k in bad]}
        return {**out, "status": "INTACT", "reasons": []}

    # -- the attacker in the middle (a teammate / a juror presses the button)
    def attack(self, kind, h, body):
        x = np.frombuffer(body, "<u2").reshape(13, 64, 64).copy()
        i = int(h.get("X-TW-Tile", 0))
        if kind == "splice" or kind == "stolen_key":
            r, c, s = FLOOD_BOX
            x[:, r:r + s, c:c + s] = self.meta["flood"][:, r:r + s, c:c + s]
        if kind in ("ai_fill", "unsigned"):
            x = self.meta["sd_fill"][i].copy()
        if kind == "stolen_key":                     # attacker re-signs the forgery with the stolen (revoked) key
            k = self.keys["sat-01-2025"]
            seq, up, lv = (self.last_seq.get(k["device"], 0) + 1000), 123456, leaves(x)
            h = _hdr(k["device"], seq, i, up, lv, _priv(k["seed"]).sign(tile_message(k["device"], seq, i, up, lv)))
        if kind == "unsigned":
            h = {}
        return h, x.astype("<u2").tobytes()

    def downlink_pass(self, kind="none"):
        with self.lock:
            t0 = time.perf_counter()
            if kind == "replay":
                if self.captured is None:                    # record one genuine transmission first
                    self.captured = self.downlink.get()
                    self.seal(*self.captured)
                h, body = self.captured
                sent, i = body, int(h.get("X-TW-Tile", 0))
            else:
                h, body = self.downlink.get()
                sent, i = body, int(h.get("X-TW-Tile", 0))   # what the satellite actually transmitted
                if kind == "none" and h.get("X-TW-Sig"):
                    self.captured = (dict(h), body)
                if kind not in ("none", "replay"):
                    h, body = self.attack(kind, h, body)
            t_rx = time.perf_counter()
            seal = self.seal(h, body)
            t_seal = time.perf_counter()
            x = np.frombuffer(body, "<u2").reshape(13, 64, 64).astype(np.float32)
            x0 = np.frombuffer(sent, "<u2").reshape(13, 64, 64).astype(np.float32)
            score, heat, maps = self.det.analyse(x)
            thr, cov = self.det.thresholds_for(x) if hasattr(self.det, "thresholds_for") else (self.det.threshold, None)
            v, action = P.verdict(seal, score, thr)
            t_end = time.perf_counter()
            changed = (x != x0)
            ev = {"t": time.strftime("%H:%M:%S"), "source": "downlink", "attack": kind, "attack_label": LABEL[kind],
                  "story": STORY[kind], "tile": i, "tile_class": self.meta.get("cls", [""] * 99)[i % len(self.tiles)],
                  "seal": seal, "verdict": v, "action": action,
                  "forensic": {"score": round(float(score), 4), "fpr5": round(float(thr["fpr5"]), 4),
                               "fpr1": round(float(thr["fpr1"]), 4),
                               "global5": round(float(self.det.threshold["fpr5"]), 4),
                               "cover": CLASSES[cov] if cov is not None else None,
                               "top": top_witnesses(maps, heat)},
                  "release": "PUBLISHED" if v == "VERIFIED" else "HELD",
                  "bands_changed": [BANDS[b] for b in range(13) if changed[b].any()],
                  "px_changed": int(changed.any(0).sum()),
                  "ms": {"link": round((t_rx - t0) * 1e3), "seal": round((t_seal - t_rx) * 1e3, 1),
                         "forensics": round((t_end - t_seal) * 1e3), "verify": round((t_end - t_rx) * 1e3)},
                  "images": {"rgb": _png(_overlay(x, seal.get("tampered_blocks"))), "sent": _png(_rgb(x0)),
                             "heat": _png(_heat(heat)),
                             "diff": _png(_diff(changed)),
                             "witnesses": [{"key": k, "name": n, "what": w, "img": _png(_wmap(maps[k]))}
                                           for k, n, w in WITNESSES if k in maps],
                             "bands": [{"name": BANDS[b], "changed": bool(changed[b].any()), "img": _png(_band(x[b]))}
                                       for b in range(13)]}}
            ev["stopped_by"] = stopped_by(ev)
            return self._emit(ev)

    def _emit(self, ev):
        self.n_ev += 1
        ev["id"] = self.n_ev
        st = self.stats
        if ev["attack"] == "none":
            st["honest"] += 1
        else:
            st["attacks"] += 1
            st["stopped_by"][ev["stopped_by"]] = st["stopped_by"].get(ev["stopped_by"], 0) + 1
        if ev["release"] == "PUBLISHED":
            st["honest_published" if ev["attack"] == "none" else "attacks_published"] += 1
        elif ev["attack"] == "none":
            st["honest_held"] += 1
        self.current = ev
        self.events.insert(0, {k: v for k, v in ev.items() if k != "images"})
        del self.events[30:]
        return ev


def top_witnesses(maps, heat, k=3):
    """Which physical witnesses fired hardest where the heatmap points (the 'why' of the score)."""
    m = heat >= max(0.5, float(np.percentile(heat, 98)))
    if not m.any():
        return []
    out = []
    for key, name, what in WITNESSES:
        if key in maps:
            a = np.asarray(maps[key], np.float32)
            out.append((float(a[m].mean() / (np.median(a) + 1e-6)), name, what))
    out.sort(reverse=True)
    return [{"name": n, "what": w, "ratio": round(r, 1)} for r, n, w in out[:k]]


def stopped_by(ev):
    """Which control stopped this transmission (or 'not stopped')."""
    if ev["release"] == "PUBLISHED":
        return "not stopped"
    r = " ".join(ev["seal"].get("reasons") or [])
    if "UNKNOWN_DEVICE" in r or "BAD_SIGNATURE" in r:
        return "signature"
    if "KEY_REVOKED" in r:
        return "revocation list"
    if "REPLAY" in r:
        return "replay ledger"
    if ev["seal"].get("tampered_blocks"):
        return "block hashes"
    return "13-band forensics"


def reason(ev):
    s = ev["seal"]
    if s.get("reasons"):
        return s["reasons"][0]
    if ev["verdict"] == "VERIFIED":
        return "seal intact + forensics clean"
    f = ev.get("forensic") or {}
    return f"forensic score {f.get('score', 0):.2f} > alarm {f.get('fpr5', 0):.2f}"


def _rgb(x, size=320):
    from .data import RGB
    rgb = x[RGB].astype(np.float32)                 # per-channel stretch: L1C blue is lifted by haze
    lo = np.percentile(rgb, 1, axis=(1, 2), keepdims=True); hi = np.percentile(rgb, 99, axis=(1, 2), keepdims=True) + 1
    u8 = np.clip((rgb - lo) / (hi - lo) * 255, 0, 255).astype(np.uint8).transpose(1, 2, 0)[..., ::-1]
    return cv2.resize(u8, (size, size), interpolation=cv2.INTER_NEAREST)


def _overlay(x, blocks, size=320):
    im = _rgb(x, size).copy()
    k = size // 8
    for i, j in blocks or []:
        cv2.rectangle(im, (j * k, i * k), (j * k + k - 1, i * k + k - 1), (40, 40, 255), 2)
    return im


def _heat(h, size=320):
    return cv2.resize(cv2.applyColorMap((np.clip(h, 0, 1) * 255).astype(np.uint8), cv2.COLORMAP_INFERNO), (size, size),
                      interpolation=cv2.INTER_NEAREST)


def _diff(changed, size=320):
    m = changed.any(0).astype(np.uint8) * 255
    im = np.zeros((64, 64, 3), np.uint8); im[m > 0] = (60, 60, 255)
    return cv2.resize(im, (size, size), interpolation=cv2.INTER_NEAREST)


def _wmap(m, size=120):
    m = np.asarray(m, np.float32)
    lo, hi = np.percentile(m, 2), np.percentile(m, 99.5) + 1e-9
    return _heat(np.clip((m - lo) / (hi - lo), 0, 1), size)


def _band(b, size=72):
    lo, hi = np.percentile(b, 1), np.percentile(b, 99) + 1
    u8 = np.clip((b - lo) / (hi - lo) * 255, 0, 255).astype(np.uint8)
    return cv2.resize(u8, (size, size), interpolation=cv2.INTER_NEAREST)


def _png(im):
    return "data:image/png;base64," + base64.b64encode(cv2.imencode(".png", im)[1].tobytes()).decode()


# ---------------------------------------------------------------- provisioning
def demo_keys():
    """Throwaway demo keys (current, and an old one revoked 30 days ago), made on first use and kept out of git."""
    kp = os.path.join(DEMO, "keys.json")
    if os.path.exists(kp):
        return json.load(open(kp))
    mk = lambda kid, dev, rev=None: {"key_id": kid, "device": dev, "seed": os.urandom(32).hex(), "revoked_at": rev}
    keys = {"sat-01": mk("sat-01", "tw-sat-01"),
            "sat-01-2025": mk("sat-01-2025", "tw-sat-01", rev=time.time() - 86400 * 30)}
    for k in keys.values():
        k["pub"] = _pub_hex(k["seed"])
    os.makedirs(DEMO, exist_ok=True)
    json.dump(keys, open(kp, "w"), indent=1)
    return keys


def provision(detector, n_tiles=6):
    """Keys (current, and an old one revoked 30 days ago) and demo tiles (real bench tiles that have a Stable
    Diffusion fill)."""
    from .cli import load_detector
    from .data import CLASSES
    from .splits import all_tiles, splits
    os.makedirs(DEMO, exist_ok=True)
    X, y, _ = all_tiles()
    det = load_detector(detector)
    ratio = lambda x: float(det.analyse(x.astype(np.float32))[0] / det.thresholds_for(x)[0]["fpr5"])
    # splice donor: a calm SeaLake bench tile (its water is pasted into the land tile)
    S = splits()
    lake = [g for g in S["bench"] if y[g] == CLASSES.index("SeaLake")][:40]
    flood = min(lake, key=lambda g: ratio(np.asarray(X[g], np.float32)))
    flood = np.asarray(X[flood], np.uint16)
    # tiles: sources of the frozen SD-fill set (land classes); keep those where the clean tile is far below the
    # alarm and both the AI fill and the splice are far above it
    d = os.path.join(os.environ.get("TW_DATA", "D:/tw_data"), "bench", "bench")
    M = np.load(f"{d}/genfill_sd_all_meta.npz"); GX = np.load(f"{d}/genfill_sd_all_X.npy", mmap_mode="r")
    want = {CLASSES.index(c) for c in ("AnnualCrop", "Pasture", "HerbaceousVegetation", "PermanentCrop", "Residential", "River")}
    rows = [r for r in np.where((M["kind"] == "main") & (M["label"] == 1))[0] if y[int(M["src"][r])] in want][:90]
    cand = []
    for r in rows:
        x0 = np.asarray(X[int(M["src"][r])], np.uint16); xs = x0.copy()
        rr, cc, s = FLOOD_BOX; xs[:, rr:rr + s, cc:cc + s] = flood[:, rr:rr + s, cc:cc + s]
        c0, cf, csp = ratio(x0), ratio(np.asarray(GX[r])), ratio(xs)
        if c0 < 0.6 and cf > 1.5 and csp > 1.5:
            cand.append((min(cf, csp) - c0, int(r), CLASSES[y[int(M["src"][r])]]))
    cand.sort(reverse=True)
    pick, used = [], {}
    for sc, r, cl in cand:                                   # at most 2 per class
        if used.get(cl, 0) < 2:
            pick.append((r, cl)); used[cl] = used.get(cl, 0) + 1
        if len(pick) == n_tiles:
            break
    assert len(pick) >= 3, f"only {len(pick)} usable demo tiles"
    tiles = np.stack([np.asarray(X[int(M["src"][r])], np.uint16) for r, _ in pick])
    fills = np.stack([np.asarray(GX[r], np.uint16) for r, _ in pick])
    np.savez(os.path.join(DEMO, "tiles.npz"), tiles=tiles, sd_fill=fills, flood=flood,
             cls=np.array([c for _, c in pick]), src=np.array([int(M["src"][r]) for r, _ in pick]))
    # keys
    keys = demo_keys()
    print(json.dumps({"tiles": [c for _, c in pick], "keys": {k: v["pub"][:16] + "..." for k, v in keys.items()},
                      "revoked": "sat-01-2025", "out": DEMO}, indent=1))


# ---------------------------------------------------------------- web app
def build_app(g):
    from fastapi import FastAPI
    from fastapi.responses import FileResponse, JSONResponse
    app = FastAPI(title="Thirteen Witnesses edge demo")

    @app.get("/")
    def index():
        return FileResponse(os.path.join(os.path.dirname(__file__), "static", "edge.html"), headers={"Cache-Control": "no-store"})

    @app.get("/state")
    def state():
        cur = {k: v for k, v in g.current.items() if k != "images"} if g.current else None
        return {"current": cur, "events": g.events, "attacks": LABEL, "stats": g.stats, "story": STORY}

    @app.get("/current")
    def current():
        return g.current or {}

    def _run(fn, *a, fmt="json"):
        from fastapi.responses import PlainTextResponse
        try:
            ev = fn(*a)
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            return PlainTextResponse(f"ERR|{msg[:40]}|") if fmt == "txt" else JSONResponse({"error": msg}, status_code=502)
        if fmt == "txt":
            return PlainTextResponse(f"{ev['verdict']}|{reason(ev)[:60]}")
        return JSONResponse({k: v for k, v in ev.items() if k != "images"})

    @app.api_route("/arm", methods=["GET", "POST"])
    def arm(attack: str = "none", fmt: str = "json"):
        if attack not in LABEL:
            return JSONResponse({"error": f"unknown attack {attack}"}, status_code=400)
        return _run(g.downlink_pass, attack, fmt=fmt)

    @app.post("/reset")
    def reset():
        g.reset(); g.events.clear(); g.current = None
        return {"ok": True}

    return app


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.edge")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("provision"); p.add_argument("--detector", default="outputs_p2e/detector.pkl")
    s = sub.add_parser("serve")
    s.add_argument("--detector", default="outputs_p2e/detector.pkl")
    s.add_argument("--emulate", action="store_true", help="kept for compatibility: the source is always in-process")
    s.add_argument("--host", default="0.0.0.0"); s.add_argument("--port", type=int, default=8090)
    a = ap.parse_args(argv)
    if a.cmd == "provision":
        return provision(a.detector)
    from .cli import load_detector
    keys = demo_keys()
    z = np.load(os.path.join(DEMO, "tiles.npz"))
    meta = {"flood": z["flood"], "sd_fill": z["sd_fill"], "cls": [str(c) for c in z["cls"]]}
    g = Ground(load_detector(a.detector), keys, z["tiles"], meta, EmuDownlink(keys, z["tiles"]))
    import uvicorn
    print(f"verification dashboard on http://localhost:{a.port}")
    uvicorn.run(build_app(g), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
