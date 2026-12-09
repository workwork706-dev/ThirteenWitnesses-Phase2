"""Live hardware demo "The Chain on the Table": a downlink node seals tiles AT THE SOURCE, a man-in-the-middle
attacks them in transit, the ground station verifies and drives a physical payout gate.

    python -m tw.edge provision                      keys + firmware headers + demo tiles + self-test vectors
    python -m tw.edge serve [--emulate] [--downlink URL] [--cam URL] [--gate URL] [--detector outputs_p2e/detector.pkl]
    open http://localhost:8090

Devices (firmware/): tw_downlink (ESP32: stores real Sentinel-2 tiles, signs each transmission with Ed25519),
tw_cam (ESP32-CAM: signs each photo at capture), tw_gate (ESP32: attack buttons + servo/LED/buzzer/OLED gate).
--emulate runs all three in-process (same protocol, same signatures), so the demo also works with no hardware.

Edge seal v1 (what the chip signs; byte-exact with firmware/*.ino):
    leaf[k]  = SHA-256( 13 bands x 8 rows x 8 px of block k, uint16 little-endian, band-major )[:16]   k = 8*i + j
    message  = "TWEDGE1\\0" | device id (16 B, NUL padded) | seq u32 | tile u32 | uptime_ms u32 | leaf[0..63]
    camera   = "TWCAM1\\0\\0" | device id | seq | 0 | uptime_ms | SHA-256(jpeg)
    seq      = boot_counter << 16 | n  (boot counter kept in flash, so a reboot never looks like a replay)
Ground station checks, in order: known device + valid signature -> key not revoked at receipt time -> sequence
strictly increasing and message never seen (replay) -> block hashes of the received pixels (localised tampering).
Then the forensic detector always runs, and tw.provenance.verdict combines both, as in the main service.
Demo keys only: the private keys sit in the firmware header. Production: ESP32 flash encryption + secure boot
or a secure element (ATECC608) so the key cannot be read out; NOT enabled here (it burns eFuses irreversibly).
"""
import argparse, base64, hashlib, io, json, os, struct, threading, time

import cv2
import numpy as np

from . import provenance as P

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo_edge")
FW = os.path.join(ROOT, "firmware")
MAGIC_TILE, MAGIC_CAM = b"TWEDGE1\x00", b"TWCAM1\x00\x00"
ATTACKS = ["none", "splice", "ai_fill", "replay", "stolen_key", "unsigned"]
LABEL = {"none": "Honest pass", "splice": "Splice a fake flood", "ai_fill": "AI-painted edit (Stable Diffusion)",
         "replay": "Replay an old genuine tile", "stolen_key": "Forgery signed with a stolen, revoked key",
         "unsigned": "Unsigned legacy feed + AI edit"}
FLOOD_BOX = (20, 18, 26)        # r, c, size of the spliced "flood" patch


# ---------------------------------------------------------------- edge seal (byte-exact with the firmware)
def leaves(x):
    b = np.ascontiguousarray(np.asarray(x).astype("<u2").reshape(13, 8, 8, 8, 8).transpose(1, 3, 0, 2, 4))
    return b"".join(hashlib.sha256(b[i, j].tobytes()).digest()[:16] for i in range(8) for j in range(8))


def dev16(name):
    return name.encode()[:16].ljust(16, b"\x00")


def tile_message(dev, seq, tile, uptime, lv):
    return MAGIC_TILE + dev16(dev) + struct.pack("<III", seq, tile, uptime) + lv


def cam_message(dev, seq, uptime, jpeg):
    return MAGIC_CAM + dev16(dev) + struct.pack("<III", seq, 0, uptime) + hashlib.sha256(jpeg).digest()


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


# ---------------------------------------------------------------- emulated devices (same protocol as the chips)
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


class EmuCam:
    def __init__(self, keys, img):
        self.seed, self.dev, self.img = keys["cam-01"]["seed"], keys["cam-01"]["device"], img
        self.boot, self.n, self.t0 = int(time.time()) % 60000 + 1, 0, time.time()

    def get(self):
        self.n += 1
        seq, up = (self.boot << 16) | self.n, int((time.time() - self.t0) * 1000) & 0xFFFFFFFF
        jpeg = cv2.imencode(".jpg", self.img, [cv2.IMWRITE_JPEG_QUALITY, 85])[1].tobytes()
        sig = _priv(self.seed).sign(cam_message(self.dev, seq, up, jpeg))
        return {"X-TW-Device": self.dev, "X-TW-Seq": str(seq), "X-TW-Uptime": str(up), "X-TW-Sig": sig.hex()}, jpeg


def _hdr(dev, seq, tile, up, lv, sig):
    return {"X-TW-Device": dev, "X-TW-Seq": str(seq), "X-TW-Tile": str(tile), "X-TW-Uptime": str(up),
            "X-TW-Leaves": lv.hex(), "X-TW-Sig": sig.hex()}


class HttpDevice:
    """A real board: GET <url>/tile or /capture -> body + X-TW-* headers."""
    def __init__(self, url, path):
        self.url, self.path = url.rstrip("/"), path

    def get(self, i=None):
        import requests
        r = requests.get(self.url + self.path, params={} if i is None else {"i": i}, timeout=8)
        r.raise_for_status()
        canon = {k.lower(): k for k in ("X-TW-Device", "X-TW-Seq", "X-TW-Tile", "X-TW-Uptime", "X-TW-Leaves", "X-TW-Sig")}
        return {canon[k.lower()]: v for k, v in r.headers.items() if k.lower() in canon}, r.content


# ---------------------------------------------------------------- ground station
class Ground:
    def __init__(self, det, keys, tiles, meta, downlink, cam, gate):
        self.det, self.keys, self.tiles, self.meta = det, keys, tiles, meta
        self.downlink, self.cam, self.gate = downlink, cam, gate
        self.lock, self.events, self.current, self.cam_last = threading.Lock(), [], None, None
        self.reset()

    def reset(self):
        self.last_seq, self.seen, self.captured = {}, set(), None

    # -- verification of an edge-sealed transmission
    def seal(self, h, body, cam=False):
        if not h.get("X-TW-Sig"):
            return {"status": "NO_MANIFEST", "reasons": ["NO_EDGE_SEAL"]}
        dev, seq, up = h.get("X-TW-Device", ""), int(h.get("X-TW-Seq", 0)), int(h.get("X-TW-Uptime", 0))
        sig = bytes.fromhex(h["X-TW-Sig"])
        if cam:
            msg = cam_message(dev, seq, up, body)
        else:
            lv = bytes.fromhex(h.get("X-TW-Leaves", ""))
            msg = tile_message(dev, seq, int(h.get("X-TW-Tile", 0)), up, lv)
        cands = [k for k in self.keys.values() if k["device"] == dev]
        if not cands:
            return {"status": "REJECTED", "reasons": ["UNKNOWN_DEVICE"]}
        key = next((k for k in cands if _verify(k["pub"], sig, msg)), None)
        if key is None:
            return {"status": "TAMPERED" if cam else "REJECTED",
                    "reasons": ["IMAGE_HASH_MISMATCH" if cam else "BAD_SIGNATURE"], "tampered_blocks": None}
        out = {"signer": key["key_id"], "seq": seq}
        if key.get("revoked_at") and time.time() >= key["revoked_at"]:
            return {**out, "status": "REJECTED", "reasons": [f"KEY_REVOKED({time.strftime('%Y-%m-%d', time.localtime(key['revoked_at']))})"]}
        digest = hashlib.sha256(msg + sig).digest()
        if seq <= self.last_seq.get(dev, -1) or digest in self.seen:
            return {**out, "status": "REPLAY", "reasons": [f"REPLAY(seq {seq & 0xFFFF} already used)"]}
        self.last_seq[dev] = seq; self.seen.add(digest)
        if cam:
            return {**out, "status": "INTACT", "reasons": []}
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
            else:
                h, body = self.downlink.get()
                if kind == "none" and h.get("X-TW-Sig"):
                    self.captured = (dict(h), body)
                if kind not in ("none", "replay"):
                    h, body = self.attack(kind, h, body)
            t_rx = time.perf_counter()
            seal = self.seal(h, body)
            x = np.frombuffer(body, "<u2").reshape(13, 64, 64).astype(np.float32)
            score, heat, _ = self.det.analyse(x)
            thr = self.det.thresholds_for(x)[0] if hasattr(self.det, "thresholds_for") else self.det.threshold
            v, action = P.verdict(seal, score, thr)
            ev = {"t": time.strftime("%H:%M:%S"), "source": "downlink", "attack": kind, "attack_label": LABEL[kind],
                  "tile": int(h.get("X-TW-Tile", 0)) if h else None, "seal": seal, "verdict": v, "action": action,
                  "forensic": {"score": round(float(score), 4), "fpr5": round(float(thr["fpr5"]), 4),
                               "fpr1": round(float(thr["fpr1"]), 4)},
                  "gate": "OPEN" if v == "VERIFIED" else "LOCKED",
                  "ms": {"link": round((t_rx - t0) * 1e3), "verify": round((time.perf_counter() - t_rx) * 1e3)},
                  "images": {"rgb": _png(_overlay(x, seal.get("tampered_blocks"))), "heat": _png(_heat(heat))}}
            return self._emit(ev)

    def cam_pass(self, tamper=False):
        with self.lock:
            h, jpeg = self.cam.get()
            if tamper:                                      # attacker pastes a "flood" patch into the photo
                im = cv2.imdecode(np.frombuffer(jpeg, np.uint8), cv2.IMREAD_COLOR)
                H, W = im.shape[:2]
                cv2.ellipse(im, (W // 2, H // 2), (W // 6, H // 8), 15, 0, 360, (140, 90, 40), -1)
                jpeg = cv2.imencode(".jpg", im, [cv2.IMWRITE_JPEG_QUALITY, 85])[1].tobytes()
            seal = self.seal(h, jpeg, cam=True)
            v = "VERIFIED" if seal["status"] == "INTACT" else ("REJECTED" if seal["status"] in ("REJECTED", "REPLAY") else "TAMPERED")
            ev = {"t": time.strftime("%H:%M:%S"), "source": "camera", "attack": "splice" if tamper else "none",
                  "attack_label": "Photo edited in transit" if tamper else "Honest capture", "seal": seal, "verdict": v,
                  "action": "release" if v == "VERIFIED" else "quarantine; payout blocked",
                  "forensic": None, "gate": "OPEN" if v == "VERIFIED" else "LOCKED",
                  "images": {"photo": "data:image/jpeg;base64," + base64.b64encode(jpeg).decode()}}
            return self._emit(ev)

    def _emit(self, ev):
        self.current = ev
        self.events.insert(0, {k: v for k, v in ev.items() if k != "images"})
        del self.events[30:]
        threading.Thread(target=self.push_gate, args=(ev,), daemon=True).start()
        return ev

    def push_gate(self, ev):
        if not self.gate:
            return
        line2 = reason(ev)
        try:
            import requests
            requests.get(self.gate.rstrip("/") + "/gate", timeout=2,
                         params={"s": "open" if ev["gate"] == "OPEN" else "lock", "a": ev["verdict"], "b": line2[:42]})
        except Exception:
            pass

    def hello_loop(self, port):
        import requests
        while self.gate:
            try:
                requests.get(self.gate.rstrip("/") + "/hello", params={"port": port}, timeout=2)
            except Exception:
                pass
            time.sleep(20)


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
    rgb = x[RGB].astype(np.float32)
    lo, hi = np.percentile(rgb, 1), np.percentile(rgb, 99) + 1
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


def _png(im):
    return "data:image/png;base64," + base64.b64encode(cv2.imencode(".png", im)[1].tobytes()).decode()


# ---------------------------------------------------------------- provisioning
def provision(detector, n_tiles=6):
    """Keys (current, old-and-revoked, camera), demo tiles (real bench tiles that have a Stable Diffusion fill),
    firmware headers (device_key.h, tiles.h) and self-test vectors the firmware checks at boot."""
    from .cli import load_detector
    from .data import CLASSES
    from .splits import all_tiles, splits
    os.makedirs(DEMO, exist_ok=True)
    X, y, _ = all_tiles()
    det = load_detector(detector)
    ratio = lambda x: float(det.analyse(x.astype(np.float32))[0] / det.thresholds_for(x)[0]["fpr5"])
    # flood donor: a calm SeaLake bench tile
    S = splits()
    lake = [g for g in S["bench"] if y[g] == CLASSES.index("SeaLake")][:40]
    flood = min(lake, key=lambda g: ratio(np.asarray(X[g], np.float32)))
    flood = np.asarray(X[flood], np.uint16)
    # tiles: sources of the frozen SD-fill set, land classes a flood claim would be about; keep those where the
    # clean tile is far below the alarm and both the AI fill and the spliced flood are far above it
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
    kp = os.path.join(DEMO, "keys.json")
    if os.path.exists(kp):
        keys = json.load(open(kp))
    else:
        mk = lambda kid, dev, rev=None: {"key_id": kid, "device": dev, "seed": os.urandom(32).hex(), "revoked_at": rev}
        keys = {"sat-01": mk("sat-01", "tw-sat-01"),
                "sat-01-2025": mk("sat-01-2025", "tw-sat-01", rev=time.time() - 86400 * 30),
                "cam-01": mk("cam-01", "tw-cam-01")}
        for k in keys.values():
            k["pub"] = _pub_hex(k["seed"])
        json.dump(keys, open(kp, "w"), indent=1)
    # firmware headers + self-test vectors (seq 0, uptime 0)
    carr = lambda b: ", ".join(f"0x{v:02x}" for v in b)
    for sketch, kid in (("tw_downlink", "sat-01"), ("tw_cam", "cam-01")):
        k = keys[kid]
        os.makedirs(os.path.join(FW, sketch), exist_ok=True)
        if kid == "sat-01":
            st = k["seed"]; msg = tile_message(k["device"], 0, 0, 0, leaves(tiles[0]))
        else:
            msg = cam_message(k["device"], 0, 0, b"TW selftest")
        sig = _priv(k["seed"]).sign(msg)
        what = "tile 0" if kid == "sat-01" else 'jpeg = "TW selftest"'
        open(os.path.join(FW, sketch, "device_key.h"), "w").write(
            "// GENERATED by `python -m tw.edge provision` -- DEMO KEY, do not reuse\n#pragma once\n"
            f'#define TW_DEVICE_ID "{k["device"]}"\n'
            f"static const uint8_t TW_PRIV[32] = {{{carr(bytes.fromhex(k['seed']))}}};\n"
            f"static const uint8_t TW_PUB[32] = {{{carr(bytes.fromhex(k['pub']))}}};\n"
            f"// Ed25519 signature the chip must reproduce at boot (seq 0, uptime 0, {what})\n"
            f"static const uint8_t TW_SELFTEST_SIG[64] = {{{carr(sig)}}};\n")
    with open(os.path.join(FW, "tw_downlink", "tiles.h"), "w") as f:
        f.write("// GENERATED by `python -m tw.edge provision`: real Sentinel-2 L1C tiles (EuroSAT-MS bench split),\n"
                "// 13 bands x 64 x 64, uint16, band-major (same layout the ground station expects)\n#pragma once\n"
                f"#define TW_N_TILES {len(tiles)}\n#define TW_TILE_WORDS {13 * 64 * 64}\n"
                f"static const char* TW_TILE_CLASS[TW_N_TILES] = {{{', '.join(chr(34) + c + chr(34) for _, c in pick)}}};\n"
                "static const uint16_t TW_TILES[TW_N_TILES][TW_TILE_WORDS] PROGMEM = {\n")
        for t in tiles:
            v = t.reshape(-1)
            f.write(" {" + ",\n  ".join(",".join(str(int(a)) for a in v[k:k + 64]) for k in range(0, v.size, 64)) + "},\n")
        f.write("};\n")
    print(json.dumps({"tiles": [c for _, c in pick], "keys": {k: v["pub"][:16] + "..." for k, v in keys.items()},
                      "revoked": "sat-01-2025", "out": [DEMO, FW]}, indent=1))


# ---------------------------------------------------------------- web app
def build_app(g):
    from fastapi import FastAPI
    from fastapi.responses import FileResponse, JSONResponse
    app = FastAPI(title="Thirteen Witnesses edge demo")

    @app.get("/")
    def index():
        return FileResponse(os.path.join(os.path.dirname(__file__), "static", "edge.html"))

    @app.get("/state")
    def state():
        return {"current": g.current, "events": g.events, "attacks": LABEL,
                "devices": {"downlink": getattr(g.downlink, "url", "emulated"), "cam": getattr(g.cam, "url", "emulated") if g.cam else None,
                            "gate": g.gate or "(none: shown on screen)"}}

    def _run(fn, *a, fmt="json"):
        from fastapi.responses import PlainTextResponse
        try:
            ev = fn(*a)
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            return PlainTextResponse(f"ERR|{msg[:40]}|") if fmt == "txt" else JSONResponse({"error": msg}, status_code=502)
        if fmt == "txt":                                   # attack box: "OPEN|VERDICT|reason"
            return PlainTextResponse(f"{ev['gate']}|{ev['verdict']}|{reason(ev)[:60]}")
        return JSONResponse({k: v for k, v in ev.items() if k != "images"})

    @app.api_route("/arm", methods=["GET", "POST"])          # attack box buttons + dashboard
    def arm(attack: str = "none", fmt: str = "json"):
        if attack not in LABEL:
            return JSONResponse({"error": f"unknown attack {attack}"}, status_code=400)
        return _run(g.downlink_pass, attack, fmt=fmt)

    @app.api_route("/capture", methods=["GET", "POST"])
    def capture(tamper: int = 0):
        if g.cam is None:
            return JSONResponse({"error": "no camera configured"}, status_code=400)
        return _run(g.cam_pass, bool(tamper))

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
    s.add_argument("--emulate", action="store_true", help="emulate the downlink and camera boards in-process")
    s.add_argument("--downlink", default="http://tw-sat-01.local", help="downlink board URL (or 'emulate')")
    s.add_argument("--cam", default="", help="camera board URL, 'emulate', or empty for none")
    s.add_argument("--gate", default="", help="gate board URL, e.g. http://tw-gate.local (empty: on-screen only)")
    s.add_argument("--host", default="0.0.0.0"); s.add_argument("--port", type=int, default=8090)
    a = ap.parse_args(argv)
    if a.cmd == "provision":
        return provision(a.detector)
    from .cli import load_detector
    keys = json.load(open(os.path.join(DEMO, "keys.json")))
    z = np.load(os.path.join(DEMO, "tiles.npz"))
    meta = {"flood": z["flood"], "sd_fill": z["sd_fill"]}
    dl = EmuDownlink(keys, z["tiles"]) if a.emulate or a.downlink == "emulate" else HttpDevice(a.downlink, "/tile")
    if a.cam == "emulate" or (a.emulate and not a.cam):
        cam = EmuCam(keys, _rgb(z["tiles"][0].astype(np.float32), 480))
    else:
        cam = HttpDevice(a.cam, "/capture") if a.cam else None
    g = Ground(load_detector(a.detector), keys, z["tiles"], meta, dl, cam, a.gate)
    if a.gate:
        threading.Thread(target=g.hello_loop, args=(a.port,), daemon=True).start()
    import uvicorn
    print(f"edge demo on http://localhost:{a.port}  downlink={getattr(dl, 'url', 'emulated')}  gate={a.gate or 'screen'}")
    uvicorn.run(build_app(g), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
