"""Adversarial security self-test of the provenance layer (python -m tw.selftest [--out outputs/security_selftest.md])."""
import argparse, base64, contextlib, copy, io, json, os, tempfile, time
import numpy as np

from . import provenance as P
from .data import BANDS

PASS = "pw-selftest"
RAW = 13 * 64 * 64 * 2


def tile(seed):
    return np.random.default_rng(seed).integers(500, 4000, (13, 64, 64)).astype(np.uint16)


def claim(date="2026-07-14", tid="T-0001"):
    return {"source": "Sentinel-2 L1C", "acquired": date, "tile_id": tid, "geo": [36.8, 10.2], "processing": []}


def blockmap(r0, r1, c0, c1, n=8):
    m = np.zeros((n, n), int); m[r0 // 8:(r1 - 1) // 8 + 1, c0 // 8:(c1 - 1) // 8 + 1] = 1
    return m.tolist()


def run(workdir):
    kd = os.path.join(workdir, "keys"); A = P.TrustAnchor(kd)
    for k in ("eo-signer-01", "insider-02", "old-03"):
        A.keygen(PASS, k)
    rogue = P.TrustAnchor(os.path.join(workdir, "rogue")); rogue.keygen("x", "rogue-99"); rogue.keygen("x", "eo-signer-01")
    led = lambda name: P.Ledger(os.path.join(workdir, name + ".jsonl"))
    x, other = tile(1), tile(2)
    env = P.sign(x, claim(), A, "eo-signer-01", PASS)
    V = lambda xx, e, ledger=None: P.verify_seal(xx, e, A, ledger)
    rows = []

    def case(name, expected, fn):
        try:
            actual, ok, detail = fn()
        except Exception as e:  # a crash is a failure, never a silent pass
            actual, ok, detail = f"EXCEPTION {type(e).__name__}", False, str(e)[:80]
        rows.append(dict(name=name, expected=expected, actual=actual, ok=bool(ok), detail=detail,
                         stage=stage_of(name, expected)))

    def seal(xx, e, status, reason=None, ledger=None, extra=lambda r: (True, "")):
        r = V(xx, e, ledger)
        good, d = extra(r)
        act = f"{r['status']} {','.join(r['reasons'])}".strip()
        return act, r["status"] == status and (reason is None or reason in r["reasons"]) and good, d

    # ---- integrity & localisation
    case("authentic tile, intact", "INTACT", lambda: seal(x, env, "INTACT"))
    x1 = x.copy(); x1[3, 37, 21] += 1500
    case("single-pixel edit B4(37,21) +1500 DN", "TAMPERED, block (4,2), band B4",
         lambda: seal(x1, env, "TAMPERED", "CONTENT_EDITED", extra=lambda r: (
             r["tampered_blocks"] == blockmap(37, 38, 21, 22) and r["bands_changed"] == ["B4"],
             f"blocks={np.argwhere(np.array(r['tampered_blocks'])).tolist()} bands={r['bands_changed']}")))
    x2 = x.copy(); x2[:, 16:32, 24:40] = other[:, 40:56, 8:24]
    case("16x16 splice (all bands) at rows 16-31, cols 24-39", "TAMPERED, 2x2 blocks localised",
         lambda: seal(x2, env, "TAMPERED", "CONTENT_EDITED", extra=lambda r: (
             r["tampered_blocks"] == blockmap(16, 32, 24, 40) and len(r["bands_changed"]) == 13,
             f"blocks={np.argwhere(np.array(r['tampered_blocks'])).tolist()}")))
    x3 = x.copy(); x3[7, 0:8, 56:64] = x3[7, 0:8, 56:64][:, ::-1]
    case("pixel shuffle inside one block (mean-preserving)", "PROCESSED (known limit: block-mean fingerprint), block (0,7) localised",
         lambda: (lambda r: (r["status"], r["status"] in ("TAMPERED", "PROCESSED") and r["tampered_blocks"] == blockmap(0, 8, 56, 64),
                             f"blocks={np.argwhere(np.array(r['tampered_blocks'])).tolist()}; fp_dev={r['fingerprint_max_dev']:.2f}"))(V(x3, env)))
    perm = list(range(13)); perm[1], perm[2] = 2, 1
    case("band reorder (B2<->B3)", "TAMPERED, bands B2,B3",
         lambda: seal(x[perm], env, "TAMPERED", extra=lambda r: (r["bands_changed"] == ["B2", "B3"], f"bands={r['bands_changed']}")))
    case("manifest of tile A presented with tile B", "TAMPERED", lambda: seal(other, env, "TAMPERED", "CONTENT_EDITED"))

    # ---- legitimate reprocessing
    noise = np.random.default_rng(3).integers(-1, 2, x.shape)
    case("requantization: +-1 DN noise", "PROCESSED",
         lambda: seal((x.astype(int) + noise).astype(np.uint16), env, "PROCESSED", "BENIGN_REPROCESSING",
                      extra=lambda r: (True, f"fp_dev={r['fingerprint_max_dev']:.2f}")))
    case("bit-depth reduction (LSB cleared)", "PROCESSED",
         lambda: seal(x & 0xFFFE, env, "PROCESSED", "BENIGN_REPROCESSING", extra=lambda r: (True, f"fp_dev={r['fingerprint_max_dev']:.2f}")))

    def resave():
        import tifffile
        p = os.path.join(workdir, "resave.tif")
        tifffile.imwrite(p, np.transpose(x, (1, 2, 0)), compression="zlib")
        from .cli import load_tile
        return seal(load_tile(p), env, "INTACT", extra=lambda r: (True, "GeoTIFF (H,W,13) zlib round-trip is bit-exact"))
    case("lossless re-save (zlib TIFF, HWC layout)", "INTACT", resave)
    case("reflectance float round-trip (x/1e4 -> *1e4)", "INTACT",
         lambda: seal(np.round((x / 1e4) * 1e4), env, "INTACT"))

    # ---- envelope / signature attacks
    case("manifest stripped", "NO_MANIFEST", lambda: seal(x, None, "NO_MANIFEST", "MANIFEST_MISSING"))
    e = copy.deepcopy(env); s = bytearray(base64.b64decode(e["signature"])); s[10] ^= 0x01
    e["signature"] = base64.b64encode(bytes(s)).decode()
    case("signature single bit-flip", "REJECTED BAD_SIGNATURE", lambda: seal(x, e, "REJECTED", "BAD_SIGNATURE"))
    e2 = copy.deepcopy(env); e2["manifest"]["claim"]["acquired"] = "2026-08-01"
    case("claim date swapped, not re-signed", "REJECTED BAD_SIGNATURE", lambda: seal(x, e2, "REJECTED", "BAD_SIGNATURE"))
    e3 = copy.deepcopy(env); lv = bytearray(base64.b64decode(e3["manifest"]["asset"]["merkle_leaves"]["B4"]))
    lv[:8] = bytes(8); e3["manifest"]["asset"]["merkle_leaves"]["B4"] = base64.b64encode(bytes(lv)).decode()
    case("Merkle leaf edited to hide a change", "REJECTED BAD_SIGNATURE", lambda: seal(x, e3, "REJECTED", "BAD_SIGNATURE"))
    case("re-signed by unknown key (rogue-99)", "REJECTED UNKNOWN_SIGNER",
         lambda: seal(x1, P.sign(x1, claim(), rogue, "rogue-99", "x"), "REJECTED", "UNKNOWN_SIGNER"))
    case("rogue key claiming trusted key id", "REJECTED BAD_SIGNATURE",
         lambda: seal(x1, P.sign(x1, claim(), rogue, "eo-signer-01", "x"), "REJECTED", "BAD_SIGNATURE"))
    env_old = P.sign(x, claim(), A, "old-03", PASS); A.revoke("old-03")
    case("signed by revoked key", "REJECTED SIGNER_REVOKED", lambda: seal(x, env_old, "REJECTED", "SIGNER_REVOKED"))

    def wrong_pass():
        try:
            P.sign(x, claim(), A, "eo-signer-01", "wrong"); return "signed", False, "key opened with wrong passphrase"
        except (ValueError, TypeError) as ex:
            return "key unseal refused", True, type(ex).__name__
    case("sign with wrong passphrase", "key unseal refused", wrong_pass)
    e4 = copy.deepcopy(env); e4["alg"] = "none"
    case("algorithm downgrade (alg=none)", "REJECTED MANIFEST_MALFORMED", lambda: seal(x, e4, "REJECTED", "MANIFEST_MALFORMED"))

    # ---- replay
    def replay():
        L = led("replay"); r1, r2 = V(x, env, L), V(x, env, L)
        return f"{r1['status']} then {r2['status']} {','.join(r2['reasons'])}", r1["status"] == "INTACT" and r2["status"] == "REPLAY" \
            and "REPLAY_MANIFEST" in r2["reasons"], "second submission of same envelope"
    case("replay same envelope twice", "INTACT then REPLAY", replay)

    def replay_content():
        L = led("replay_content"); V(x, env, L)
        e5 = P.sign(x, claim(date="2026-09-30"), A, "insider-02", PASS)
        return seal(x, e5, "REPLAY", "REPLAY_CONTENT", ledger=L)
    case("same pixels re-signed with new date (valid insider key)", "REPLAY REPLAY_CONTENT", replay_content)

    def replay_near():
        L = led("replay_near"); V(x, env, L)
        xn = np.clip(x.astype(np.int32) + np.random.default_rng(5).integers(-1, 2, x.shape), 0, 65535).astype(np.uint16)
        e6 = P.sign(xn, claim(date="2026-10-15"), A, "insider-02", PASS)
        return seal(xn, e6, "REPLAY", "REPLAY_NEAR", ledger=L)
    case("old tile +-1 DN, re-signed with new date (evades exact hash)", "REPLAY REPLAY_NEAR", replay_near)

    def distinct_ok():
        L = led("distinct"); V(x, env, L)
        x2 = np.random.default_rng(11).integers(500, 4000, x.shape).astype(np.uint16)
        return seal(x2, P.sign(x2, claim(date="2026-10-15"), A, "insider-02", PASS), "INTACT", ledger=L)
    case("different scene signed later (no false replay)", "INTACT", distinct_ok)
    rv = lambda: P.verdict(V(x, env, (lambda L: (V(x, env, L), L)[1])(led("rv"))), 0.0, {"fpr1": 0.9, "fpr5": 0.5})
    case("replay -> verdict policy", "REJECTED", lambda: (lambda v: (v[0], v[0] == "REJECTED", v[1]))(rv()))

    # ---- input hardening
    case("wrong shape (13,64,48)", "REJECTED BAD_SHAPE", lambda: seal(x[:, :, :48], env, "REJECTED", "BAD_SHAPE"))
    case("wrong band count (12 bands)", "REJECTED BAD_SHAPE", lambda: seal(x[:12], env, "REJECTED", "BAD_SHAPE"))
    xn = x.astype(np.float32); xn[5, 10, 10] = np.nan
    case("NaN injection (float32)", "REJECTED NON_FINITE", lambda: seal(xn, env, "REJECTED", "NON_FINITE"))
    xi = x.astype(np.float64); xi[5, 10, 10] = np.inf
    case("Inf injection (float64)", "REJECTED NON_FINITE", lambda: seal(xi, env, "REJECTED", "NON_FINITE"))
    xf = x.astype(np.float64); xf[2, 3, 4] += 0.7
    case("fractional DN injection (truncation collision)", "REJECTED NON_INTEGER", lambda: seal(xf, env, "REJECTED", "NON_INTEGER"))
    xo = x.astype(np.int32); xo[0, 0, 0] = -5
    case("out-of-range value (negative DN)", "REJECTED OUT_OF_RANGE", lambda: seal(xo, env, "REJECTED", "OUT_OF_RANGE"))
    xo2 = x.copy(); xo2[0, 0, 0] = 65535
    case("out-of-range value (65535 DN)", "REJECTED OUT_OF_RANGE", lambda: seal(xo2, env, "REJECTED", "OUT_OF_RANGE"))
    case("object array input", "REJECTED BAD_DTYPE", lambda: seal(x.astype(object), env, "REJECTED", "BAD_DTYPE"))

    def malformed_json():
        try:
            e6 = json.loads(json.dumps(env)[:-25])
        except ValueError:
            e6 = "<malformed>"  # what tw.cli passes for an unparsable manifest file
        return seal(x, e6, "REJECTED", "MANIFEST_MALFORMED")
    case("truncated / malformed manifest JSON", "REJECTED MANIFEST_MALFORMED", malformed_json)
    e7 = copy.deepcopy(env); e7["signature"] = "!!not*base64!!"
    case("malformed base64 signature", "REJECTED MANIFEST_MALFORMED", lambda: seal(x, e7, "REJECTED", "MANIFEST_MALFORMED"))
    e8 = copy.deepcopy(env); e8["signature"] = base64.b64encode(b"short").decode()
    case("truncated signature (5 bytes)", "REJECTED BAD_SIGNATURE", lambda: seal(x, e8, "REJECTED", "BAD_SIGNATURE"))
    e9 = copy.deepcopy(env); del e9["manifest"]["signer"]
    case("manifest missing signer field", "REJECTED MANIFEST_MALFORMED", lambda: seal(x, e9, "REJECTED", "MANIFEST_MALFORMED"))

    # ---- ledger
    def ledger_tamper():
        L = led("chain")
        for i in range(4):
            xx = tile(10 + i); V(xx, P.sign(xx, claim(tid=f"T-{i}"), A, "eo-signer-01", PASS), L)
        ok0 = L.check_chain()
        lines = open(L.path).read().splitlines()
        e = json.loads(lines[1]); e["claim_time"] = "2026-01-01"; edited = lines[:1] + [json.dumps(e)] + lines[2:]
        open(L.path, "w").write("\n".join(edited) + "\n"); ok1 = L.check_chain()
        open(L.path, "w").write("\n".join(lines[:1] + lines[2:]) + "\n"); ok2 = L.check_chain()
        return f"clean={ok0} edited={ok1} deleted={ok2}", ok0 and not ok1 and not ok2, "edit of entry 2 and deletion of entry 2"
    case("ledger tampering (edit / delete entry)", "clean=True edited=False deleted=False", ledger_tamper)

    # ---- verdict policy (seal x forensics)
    xin = x.copy(); xin[:, 20:36, 20:36] = other[:, 0:16, 0:16]
    env_in = P.sign(xin, claim(tid="T-insider"), A, "insider-02", PASS)
    thr = {"fpr1": 0.9, "fpr5": 0.5}
    def pol(xx, e, score, want):
        r = V(xx, e); v = P.verdict(r, score, thr)
        return f"seal={r['status']} verdict={v[0]}", v[0] == want, f"forensic score {score}"
    case("insider signs forged tile, high forensic score", "seal INTACT, verdict SUSPECT", lambda: pol(xin, env_in, 0.95, "SUSPECT"))
    case("authentic tile, low forensic score", "verdict VERIFIED", lambda: pol(x, env, 0.10, "VERIFIED"))
    case("unsigned tile, high forensic score", "verdict TAMPERED", lambda: pol(x1, None, 0.95, "TAMPERED"))
    case("reprocessed tile, mid forensic score", "verdict SUSPECT",
         lambda: pol((x.astype(int) + noise).astype(np.uint16), env, 0.6, "SUSPECT"))

    # ---- CLI end to end
    def cli():
        from . import cli as C
        p = os.path.join(workdir, "cli_tile.npy"); np.save(p, x)
        os.environ["TW_PASSPHRASE"] = PASS
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            C.main(["keygen", "--keydir", os.path.join(workdir, "cli_keys")])
            C.main(["sign", p, "--keydir", os.path.join(workdir, "cli_keys"), "--acquired", "2026-07-14", "--tile-id", "T-cli"])
            buf.truncate(0); buf.seek(0)
            rc = C.main(["verify", p, "--keydir", os.path.join(workdir, "cli_keys"), "--ledger", os.path.join(workdir, "cli.jsonl"),
                         "--detector", os.path.join(workdir, "none.pkl")])
        os.environ.pop("TW_PASSPHRASE", None)
        out = json.loads(buf.getvalue())
        return f"rc={rc} verdict={out['verdict']} mode={out['mode']}", rc == 0 and out["verdict"] == "VERIFIED", "keygen -> sign -> verify"
    case("CLI keygen/sign/verify (.npy, env passphrase)", "rc=0 VERIFIED", cli)

    # ---- official C2PA packaging + RFC 3161 timestamps (tw.c2pa_seal; the timestamp needs the public TSA)
    try:
        from . import c2pa_seal as C
    except ImportError:
        C = None
    if C is not None:
        import tifffile
        A.keygen(PASS, "c2pa-hub")
        cp = lambda n: os.path.join(workdir, n)
        info = {}
        def c2(path, status, reason=None, want_state=None):
            r = C.verify_file(path, tifffile.imread(path), A)
            if r is None:
                return "no C2PA manifest -> NO_MANIFEST", status == "NO_MANIFEST", "embedded manifest absent"
            c = r["c2pa"]
            act = f"{r['status']} {','.join(r['reasons'])}".strip()
            ok = r["status"] == status and (reason is None or reason in r["reasons"]) and (want_state is None or c["state"] == want_state)
            return act, ok, f"C2PA {c['state']}, signer {c['signer']}, timestamp {c['timestamp'] or 'none'}"
        def signed():
            _, i = C.sign_geotiff(x, cp("c2pa.tif"), claim(), A, "c2pa-hub", PASS); info.update(i)
            act, ok, d = c2(cp("c2pa.tif"), "INTACT", want_state="Trusted")
            return act, ok and i.get("timestamped"), d + ("" if i.get("timestamped") else f" | TSA: {i.get('tsa_error')}")
        case("C2PA-signed GeoTIFF, trusted root + RFC 3161 timestamp", "INTACT, C2PA Trusted, timestamped", signed)
        def splice_in_file():
            raw = bytearray(open(cp("c2pa.tif"), "rb").read())
            for b, o in enumerate(tifffile.TiffFile(cp("c2pa.tif")).pages[0].dataoffsets):
                raw[o:o + 8192] = x2[b].astype("<u2").tobytes()
            open(cp("c2pa_splice.tif"), "wb").write(raw)
            return c2(cp("c2pa_splice.tif"), "TAMPERED", "C2PA_DATA_HASH_MISMATCH", "Invalid")
        case("C2PA GeoTIFF: 16x16 splice written into the signed file", "TAMPERED, C2PA data hash mismatch", splice_in_file)
        def rogue_ca():
            R = P.TrustAnchor(os.path.join(workdir, "rogue_c2pa")); R.keygen("x", "c2pa-hub")
            C.sign_geotiff(x2, cp("c2pa_rogue.tif"), claim(), R, "c2pa-hub", "x", tsa=None)
            return c2(cp("c2pa_rogue.tif"), "REJECTED", "C2PA_UNTRUSTED_SIGNER")
        case("C2PA GeoTIFF re-signed by a rogue CA under the hub's key name", "REJECTED C2PA_UNTRUSTED_SIGNER", rogue_ca)
        def stripped():
            C.write_geotiff(x2, cp("c2pa_stripped.tif")); return c2(cp("c2pa_stripped.tif"), "NO_MANIFEST")
        case("C2PA manifest stripped, forged pixels saved as plain GeoTIFF", "NO_MANIFEST", stripped)
        skew = P.REVOKE_SKEW; P.REVOKE_SKEW = 2.0
        try:
            C.sign_geotiff(x, cp("c2pa_nots.tif"), claim(), A, "c2pa-hub", PASS, tsa="http://127.0.0.1:9/")  # TSA unreachable
            time.sleep(3.5); A.revoke("c2pa-hub")
            case("key revoked later: tile timestamped before revocation", "INTACT SIGNED_BEFORE_REVOCATION",
                 lambda: c2(cp("c2pa.tif"), "INTACT", "SIGNED_BEFORE_REVOCATION"))
            def stolen_after():
                C.sign_geotiff(x2, cp("c2pa_after.tif"), claim(), A, "c2pa-hub", PASS)
                return c2(cp("c2pa_after.tif"), "REJECTED", "SIGNER_REVOKED")
            case("stolen key used after revocation (fresh timestamp)", "REJECTED SIGNER_REVOKED", stolen_after)
            case("key revoked, tile signed offline (no timestamp)", "REJECTED SIGNER_REVOKED",
                 lambda: c2(cp("c2pa_nots.tif"), "REJECTED", "SIGNER_REVOKED"))
        finally:
            P.REVOKE_SKEW = skew

    # ---- cost
    ts = []
    for _ in range(20):
        t = time.perf_counter(); en = P.sign(x, claim(), A, "eo-signer-01", PASS); ts.append((time.perf_counter() - t) * 1e3)
    tv = []
    for _ in range(20):
        t = time.perf_counter(); P.verify_seal(x, en, A, None); tv.append((time.perf_counter() - t) * 1e3)
    tt = []
    for _ in range(20):
        t = time.perf_counter(); P.verify_seal(x1, en, A, None); tt.append((time.perf_counter() - t) * 1e3)
    size = len(json.dumps(en).encode())
    cost = dict(sign_ms=float(np.median(ts)), verify_ms=float(np.median(tv)), verify_tampered_ms=float(np.median(tt)),
                manifest_bytes=size, raw_bytes=RAW, overhead_pct=100 * size / RAW)
    return rows, cost


STAGE_NAMES = {0: "control (no attack)", 3: "3 Delivery", 4: "4 Exploitation", 5: "5 Installation",
               6: "6 Command and control", 7: "7 Actions on objectives"}


def stage_of(name, expected):
    """Kill-chain stage a case exercises (workstream F2). Stages 1-2 happen offline and have no test case."""
    t = f"{name} {expected}".lower()
    if "replay" in t:
        return 7
    if "revoked" in t:
        return 6
    if "insider" in t or "ledger tampering" in t:
        return 5
    if any(k in expected for k in ("REJECTED", "NO_MANIFEST", "refused")):
        return 3
    if any(k in expected for k in ("TAMPERED", "SUSPECT")):
        return 4
    return 0


def report(rows, cost):
    n = sum(r["ok"] for r in rows)
    L = ["# Security self-test: provenance layer", "",
         f"**{n}/{len(rows)} adversarial cases passed.** Synthetic 13x64x64 uint16 tiles; temporary key store and ledger.", "",
         "## Coverage per kill-chain stage", "", "| Stage | Cases | Passed |", "|---|---|---|",
         "| 1 Reconnaissance | 0 | not observable by us |", "| 2 Weaponization | 0 | offline; covered by the red-team benchmark |"]
    for s in sorted(STAGE_NAMES):
        sub = [r for r in rows if r["stage"] == s]
        L.append(f"| {STAGE_NAMES[s]} | {len(sub)} | {sum(r['ok'] for r in sub)} |")
    L += ["", "| # | Stage | Case | Expected | Actual | Result | Detail |", "|---|---|---|---|---|---|---|"]
    L += [f"| {i} | {r['stage'] or '-'} | {r['name']} | {r['expected']} | {r['actual']} | {'PASS' if r['ok'] else 'FAIL'} | {r['detail']} |"
          for i, r in enumerate(rows, 1)]
    L += ["", "## Cost (median of 20 runs, single CPU thread)", "",
          "| Sign (ms) | Verify intact (ms) | Verify + localise tampered (ms) | Manifest (bytes) | Raw tile (bytes) | Overhead |",
          "|---|---|---|---|---|---|",
          f"| {cost['sign_ms']:.1f} | {cost['verify_ms']:.1f} | {cost['verify_tampered_ms']:.1f} | {cost['manifest_bytes']} | "
          f"{cost['raw_bytes']} | {cost['overhead_pct']:.1f}% |", ""]
    return "\n".join(L), n


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tw.selftest")
    ap.add_argument("--out", default="outputs/security_selftest.md")
    ap.add_argument("--workroot", default="D:/tw_cache")
    a = ap.parse_args(argv)
    os.makedirs(a.workroot, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="selftest_", dir=a.workroot) as wd:
        rows, cost = run(wd)
    md, n = report(rows, cost)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    open(a.out, "w").write(md)
    for i, r in enumerate(rows, 1):
        print(f"{'PASS' if r['ok'] else 'FAIL'} {i:2d} [stage {r['stage'] or '-'}] {r['name']}: {r['actual']}")
    print("\ncases per kill-chain stage:", {STAGE_NAMES[s]: sum(r['stage'] == s for r in rows) for s in sorted(STAGE_NAMES)})
    print(f"\n{n}/{len(rows)} passed | sign {cost['sign_ms']:.1f} ms | verify {cost['verify_ms']:.1f} ms | "
          f"tampered {cost['verify_tampered_ms']:.1f} ms | manifest {cost['manifest_bytes']} B ({cost['overhead_pct']:.1f}% of raw)")
    print("report:", a.out)
    return 0 if n == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
