"""Kill-chain simulation: a real attacker against a running evidence pipeline, over real HTTP on this laptop.

    python -m tw.sim                 # starts provider + network + portal, runs the full playbook, prints the timeline
    (the dashboard runs the same thing: tw.service starts it on demand, button "Run the kill chain")

Parties (each its own HTTP server on 127.0.0.1):
  provider   :8101  stands in for the Sentinel-2 ground segment / data hub: holds the signing key, serves signed tiles
  network    :8102  the link between provider and insurer; the attacker can sit in the middle and rewrite tiles in transit
  portal     tw.service (/sim/...) the insurer's claim portal: verifies every tile, keeps the replay ledger and the
             trust list, and pays only on VERIFIED; payouts are recorded by a mock payment service

The attacker playbook (attacker_playbook) walks the seven stages, escalating after every failure, and every step is
logged with the ATT&CK / ATLAS technique it uses and the control that answered. The forgeries are real (splice of
water from a real lake tile, laundered; the same code as the benchmark). The satellite link is simulated: we
cannot touch ESA's downlink, so the provider is ours. Keys live in a temporary folder and are thrown away.
"""
import base64, io, json, os, shutil, tempfile, threading, time

import numpy as np

from . import attacks as A
from . import batch as B
from . import provenance as P

PROVIDER_PORT, NETWORK_PORT = 8101, 8102
PAYOUT = 25000  # TND per accepted flood claim (illustrative policy figure)

# ATT&CK (enterprise) / ATLAS (ML) technique per playbook step
TECH = {
    "recon": ["T1594 Search Victim-Owned Websites"],
    "weaponize": ["T1587 Develop Capabilities", "AML.T0043 Craft Adversarial Data"],
    "mitm": ["T1557 Adversary-in-the-Middle", "T1565.002 Transmitted Data Manipulation"],
    "strip": ["T1565.001 Stored Data Manipulation"],
    "own_key": ["T1553 Subvert Trust Controls"],
    "evade": ["AML.T0015 Evade ML Model"],
    "steal_key": ["T1552.004 Unsecured Credentials: Private Keys", "T1078 Valid Accounts"],
    "reuse_key": ["T1078 Valid Accounts"],
    "replay": ["T1565.001 Stored Data Manipulation", "T1657 Financial Theft"],
    "legit": [],
}


def npy_bytes(x):
    b = io.BytesIO(); np.save(b, np.asarray(x, np.uint16)); return b.getvalue()


def npy_load(b):
    return np.load(io.BytesIO(b), allow_pickle=False)


class World:
    """All state of one simulation run: tiles, keys, ledger, network rule, payouts, timeline."""

    def __init__(self, det):
        from .data import CLASSES
        from .splits import all_tiles, splits
        X, y, _ = all_tiles(); S = splits()
        pick = lambda name, j: np.asarray(X[[g for g in S["bench"] if y[g] == CLASSES.index(name)][j]], np.uint16)
        # farmer Ali's field (AnnualCrop, dry), farmer Salma's field (genuinely flooded: River), a lake (attacker's water)
        self.tiles = {"T-ALI-0714": pick("AnnualCrop", 1), "T-SALMA-0714": pick("River", 1), "T-ALI-0801": pick("AnnualCrop", 2)}
        self.lake = pick("SeaLake", 0)
        self.det = det
        self.wd = tempfile.mkdtemp(prefix="tw_sim_")
        self.pw = base64.b64encode(os.urandom(18)).decode()
        self.anchor = P.TrustAnchor(os.path.join(self.wd, "trust"))
        self.anchor.keygen(self.pw, "esa-hub-01")
        self.ledger = P.Ledger(os.path.join(self.wd, "ledger.jsonl"))
        self.mitm = None            # function(tile_id, bytes) -> bytes, set by the attacker
        self.payouts, self.events, self.lock = [], [], threading.Lock()
        self.signed = {tid: P.sign(x, {"source": "Sentinel-2 L1C", "acquired": tid[-4:], "tile_id": tid, "processing": []},
                                   self.anchor, "esa-hub-01", self.pw) for tid, x in self.tiles.items()}

    def close(self):
        shutil.rmtree(self.wd, ignore_errors=True)

    # ---------------------------------------------------------------- the insurer's portal logic
    def claim(self, claimant, tile_bytes, manifest):
        """Verify and decide. Returns (row, paid_amount)."""
        tmp = tempfile.mkdtemp(prefix="tw_claim_", dir=self.wd)
        path, mpath = os.path.join(tmp, "evidence.npy"), os.path.join(tmp, "m.json")
        with open(path, "wb") as fh:
            fh.write(tile_bytes)
        if manifest is not None:
            with open(mpath, "w") as fh:
                json.dump(manifest, fh)
        with self.lock:
            row = B.analyse_file(path, self.det, self.anchor, self.ledger, manifest_path=mpath)
        shutil.rmtree(tmp, ignore_errors=True)
        paid = PAYOUT if row["verdict"] == "VERIFIED" else 0
        if paid:
            self.payouts.append({"claimant": claimant, "amount": paid})
        return row, paid


# -------------------------------------------------------------------- the two network services
def provider_app(world):
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import Response
    app = FastAPI()

    @app.get("/tiles/{tid}")
    def tile(tid: str):
        if tid not in world.tiles:
            raise HTTPException(404)
        return Response(npy_bytes(world.tiles[tid]), media_type="application/octet-stream")

    @app.get("/tiles/{tid}/manifest")
    def manifest(tid: str):
        if tid not in world.signed:
            raise HTTPException(404)
        return world.signed[tid]
    return app


def network_app(world):
    """Forwards requests to the provider; if the attacker installed a rule, rewrites tile bytes in transit."""
    import httpx
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse, Response
    app = FastAPI()

    @app.get("/tiles/{tid}")
    def tile(tid: str):
        r = httpx.get(f"http://127.0.0.1:{PROVIDER_PORT}/tiles/{tid}", timeout=10)
        body = r.content
        if world.mitm is not None and r.status_code == 200:
            body = world.mitm(tid, body)
        return Response(body, status_code=r.status_code, media_type="application/octet-stream")

    @app.get("/tiles/{tid}/manifest")
    def manifest(tid: str):
        r = httpx.get(f"http://127.0.0.1:{PROVIDER_PORT}/tiles/{tid}/manifest", timeout=10)
        return JSONResponse(r.json(), status_code=r.status_code)
    return app


_SERVERS = {}


def start_servers(world):
    """Start provider and network on their ports (once per process); they read the current world."""
    import uvicorn
    _SERVERS["world"] = world
    if _SERVERS.get("up"):
        return
    proxy = type("W", (), {"__getattr__": lambda self, k: getattr(_SERVERS["world"], k),
                           "__setattr__": lambda self, k, v: setattr(_SERVERS["world"], k, v)})()
    for port, mk in ((PROVIDER_PORT, provider_app), (NETWORK_PORT, network_app)):
        srv = uvicorn.Server(uvicorn.Config(mk(proxy), host="127.0.0.1", port=port, log_level="warning"))
        threading.Thread(target=srv.run, daemon=True).start()
    import httpx
    for _ in range(100):
        try:
            httpx.get(f"http://127.0.0.1:{NETWORK_PORT}/tiles/none", timeout=1); break
        except httpx.HTTPError:
            time.sleep(0.05)
    _SERVERS["up"] = True


# -------------------------------------------------------------------- the attacker
def attacker_playbook(world, portal):
    """portal(claimant, tile_bytes, manifest) -> (row, paid). The insurer fetches evidence from the network itself
    when a claim names a tile id (fetch_claim); claimants may also upload evidence directly."""
    import httpx
    net = f"http://127.0.0.1:{NETWORK_PORT}"
    rng = np.random.default_rng(14)
    ev = world.events

    def log(stage, actor, action, kind, row=None, paid=0, note=""):
        e = {"t": round(time.time() - t0, 2), "stage": stage, "actor": actor, "action": action, "techniques": TECH[kind],
             "note": note, "paid": paid}
        if row is not None:
            e.update(verdict=row["verdict"], reasons=row.get("seal_reasons", "") or row.get("reject_code", ""),
                     stopped_at=row.get("stage", 0), score=row.get("score", ""))
        ev.append(e)
        return e

    def fetch_claim(claimant, tid):
        x = httpx.get(f"{net}/tiles/{tid}", timeout=10).content
        m = httpx.get(f"{net}/tiles/{tid}/manifest", timeout=10).json()
        return portal(claimant, x, m)

    t0 = time.time()
    # -- an honest claim first: the system must pay a genuine flood
    row, paid = fetch_claim("Salma (honest farmer)", "T-SALMA-0714")
    log(0, "Salma", "claims flood payout for her flooded field; insurer fetches the signed tile from the hub", "legit", row, paid)

    # 1 reconnaissance
    log(1, "Attacker", "reads the insurer's public policy page: payout fires when the evidence tile shows water on the field",
        "recon", note="not observable by the defender")

    # 2 weaponization: water from a real lake spliced onto Ali's dry field, then blurred to hide the seams
    dry = world.tiles["T-ALI-0714"].astype(np.float32)
    m = np.zeros((64, 64), np.uint8); m[14:46, 10:50] = 1
    wet = np.where(m[None] > 0, world.lake.astype(np.float32), dry)
    wet = A.launder(wet, "blur", 0.5)
    wet = np.where(m[None] > 0, wet, dry)
    forged = np.clip(np.round(wet), 0, P.MAX_DN).astype(np.uint16)
    log(2, "Attacker", "builds the forgery offline: lake water spliced onto 40 % of Ali's dry field, seams blurred",
        "weaponize", note="offline; covered by our red-team benchmark")

    # 3a delivery in transit: rewrite the tile between hub and insurer, keep the genuine manifest
    world.mitm = lambda tid, body: npy_bytes(forged) if tid == "T-ALI-0714" else body
    row, paid = fetch_claim("Attacker (as Ali)", "T-ALI-0714")
    log(3, "Attacker", "sits in the network and swaps the tile in transit; the genuine signed manifest still travels with it",
        "mitm", row, paid)
    world.mitm = None

    # 3b delivery with the seal stripped
    row, paid = portal("Attacker (as Ali)", npy_bytes(forged), None)
    log(3, "Attacker", "uploads the forged tile directly, without any manifest", "strip", row, paid)

    # 3c delivery signed with the attacker's own key
    rogue = P.TrustAnchor(os.path.join(world.wd, "rogue")); rogue.keygen("x", "esa-hub-01")
    env = P.sign(forged, {"source": "Sentinel-2 L1C", "acquired": "0714", "tile_id": "T-ALI-0714", "processing": []},
                 rogue, "esa-hub-01", "x")
    row, paid = portal("Attacker (as Ali)", npy_bytes(forged), env)
    log(3, "Attacker", "signs the forgery with a home-made key that claims the hub's key id", "own_key", row, paid)

    # 4 exploitation: launder harder so the witnesses might miss it, still unsigned
    hard = np.clip(np.round(A.launder(forged.astype(np.float32), "noise", 0.02)), 0, P.MAX_DN).astype(np.uint16)
    row, paid = portal("Attacker (as Ali)", npy_bytes(hard), None)
    log(4, "Attacker", "adds sensor-like noise to the forgery to evade the forensic model, submits unsigned", "evade", row, paid)

    # 5 installation: an insider at the hub leaks the real signing key; the forgery now carries a VALID seal
    stolen = (world.anchor, "esa-hub-01", world.pw)
    env = P.sign(forged, {"source": "Sentinel-2 L1C", "acquired": "0714", "tile_id": "T-ALI-0714-v2", "processing": []}, *stolen)
    row, paid = portal("Attacker (as Ali)", npy_bytes(forged), env)
    log(5, "Insider", "an insider at the hub signs the forgery with the real hub key: the seal is valid", "steal_key", row, paid)
    alert = row["verdict"] == "SUSPECT"

    # 6 command and control: the attacker keeps the key and tries again on the next date; the defender reacts
    if alert:
        world.anchor.revoke("esa-hub-01")
        world.anchor.keygen(world.pw, "esa-hub-02")
        # the hub re-signs its archive with the new key, so genuine evidence stays verifiable after the revocation
        world.signed = {tid: P.sign(x, {"source": "Sentinel-2 L1C", "acquired": tid[-4:], "tile_id": tid, "processing": []},
                                    world.anchor, "esa-hub-02", world.pw) for tid, x in world.tiles.items()}
        log(6, "Defender", "analyst confirms the SUSPECT alert: revokes key esa-hub-01; the hub re-keys as esa-hub-02 "
            "and re-signs its archive", "legit", note="manual response")
    x2 = world.tiles["T-ALI-0801"].astype(np.float32)
    wet2 = np.where(m[None] > 0, world.lake.astype(np.float32), x2)
    forged2 = np.clip(np.round(np.where(m[None] > 0, A.launder(wet2, "blur", 0.5), x2)), 0, P.MAX_DN).astype(np.uint16)
    env2 = P.sign(forged2, {"source": "Sentinel-2 L1C", "acquired": "0801", "tile_id": "T-ALI-0801", "processing": []}, *stolen)
    row, paid = portal("Attacker (as Ali)", npy_bytes(forged2), env2)
    log(6, "Attacker", "keeps using the stolen key for a second claim on 1 August", "reuse_key", row, paid)

    # 7 actions on objectives: re-use Salma's genuinely paid evidence as Ali's own, re-signed with a new date
    salma = world.tiles["T-SALMA-0714"]
    r = httpx.get(f"{net}/tiles/T-SALMA-0714", timeout=10).content
    mm = httpx.get(f"{net}/tiles/T-SALMA-0714/manifest", timeout=10).json()
    row, paid = portal("Attacker (as Ali)", r, mm)
    log(7, "Attacker", "downloads Salma's genuine, already-paid flood tile and its valid manifest and claims it as his own",
        "replay", row, paid)
    nudged = np.clip(salma.astype(int) + rng.integers(-1, 2, salma.shape), 0, P.MAX_DN).astype(np.uint16)
    env3 = P.sign(nudged, {"source": "Sentinel-2 L1C", "acquired": "0715", "tile_id": "T-ALI-0715", "processing": []},
                  world.anchor, "esa-hub-02", world.pw)
    row, paid = portal("Attacker (as Ali)", npy_bytes(nudged), env3)
    log(7, "Attacker", "changes every pixel by ±1 DN so the exact hash differs, and gets it re-signed under a new date "
        "(social engineering at the hub)", "replay", row, paid)
    return ev


def run(det):
    world = World(det)
    try:
        start_servers(world)
        events = attacker_playbook(world, world.claim)
        attacker_paid = sum(e["paid"] for e in events if e["actor"] != "Salma")
        honest_paid = sum(e["paid"] for e in events if e["actor"] == "Salma")
        stopped = sorted({e["stopped_at"] for e in events if e.get("stopped_at")})
        return {"events": events, "attacker_paid": attacker_paid, "honest_paid": honest_paid,
                "attempts": sum(1 for e in events if e["actor"] == "Attacker" and "verdict" in e), "stopped_at_stages": stopped}
    finally:
        world.close()


def main():
    from .cli import load_detector
    import argparse
    ap = argparse.ArgumentParser(prog="tw.sim")
    ap.add_argument("--detector", default=os.environ.get("TW_DETECTOR", "outputs_p2e/detector.pkl"))
    ap.add_argument("--save", help="write the full run (events, totals) to this JSON file")
    a = ap.parse_args()
    det = load_detector(a.detector)
    r = run(det)
    if a.save:
        json.dump({**r, "detector": a.detector}, open(a.save, "w"), indent=1)
    for e in r["events"]:
        v = f"{e.get('verdict', ''):<10} stopped@{e.get('stopped_at', '-')}" if "verdict" in e else ""
        print(f"[{e['t']:5.1f}s] stage {e['stage']} {e['actor']:<9} {v:<22} paid {e['paid']:>6}  {e['action'][:70]}")
        if e["techniques"]:
            print(f"{'':16}{', '.join(e['techniques'])}  {e.get('reasons', '')}")
    print(json.dumps({k: v for k, v in r.items() if k != "events"}))


if __name__ == "__main__":
    main()
