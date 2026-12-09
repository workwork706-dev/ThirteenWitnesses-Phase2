"""End-to-end check of the hardware demo with emulated boards: every attack must end where the story says.

    python tools/edge_selftest.py [--detector outputs_p2e/detector.pkl]
"""
import argparse, json, os, sys, time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tw import edge as E                      # noqa: E402
from tw.cli import load_detector               # noqa: E402

EXPECT = {"none": ("INTACT", "VERIFIED", "OPEN"), "splice": ("TAMPERED", "TAMPERED", "LOCKED"),
          "ai_fill": ("TAMPERED", "TAMPERED", "LOCKED"), "replay": ("REPLAY", "REJECTED", "LOCKED"),
          "stolen_key": ("REJECTED", "REJECTED", "LOCKED"), "unsigned": ("NO_MANIFEST", "TAMPERED", "LOCKED")}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--detector", default="outputs_p2e/detector.pkl")
    a = ap.parse_args()
    keys = json.load(open(os.path.join(E.DEMO, "keys.json")))
    z = np.load(os.path.join(E.DEMO, "tiles.npz"))
    g = E.Ground(load_detector(a.detector), keys, z["tiles"], {"flood": z["flood"], "sd_fill": z["sd_fill"]},
                 E.EmuDownlink(keys, z["tiles"]), E.EmuCam(keys, E._rgb(z["tiles"][0].astype(np.float32), 480)), "")
    fails, rows = 0, []
    for rnd in range(len(z["tiles"])):                       # every attack on every demo tile
        for kind in ["none", "splice", "ai_fill", "replay", "stolen_key", "unsigned"]:
            ev = g.downlink_pass(kind)
            got = (ev["seal"]["status"], ev["verdict"], ev["gate"])
            ok = got == EXPECT[kind]
            fails += not ok
            rows.append(f"tile {ev['tile']} {kind:<11} seal {got[0]:<11} verdict {got[1]:<10} gate {got[2]:<6} "
                        f"score {ev['forensic']['score']:.3f}/{ev['forensic']['fpr5']:.3f} {E.reason(ev)[:48]:<48} "
                        f"{'ok' if ok else 'EXPECTED ' + str(EXPECT[kind])}")
    for t, exp in ((False, "VERIFIED"), (True, "TAMPERED")):
        ev = g.cam_pass(t)
        ok = ev["verdict"] == exp
        fails += not ok
        rows.append(f"camera tamper={t!s:<5} seal {ev['seal']['status']:<11} verdict {ev['verdict']:<10} {'ok' if ok else 'EXPECTED ' + exp}")
    t0 = time.perf_counter(); g.downlink_pass("none"); dt = (time.perf_counter() - t0) * 1e3
    print("\n".join(rows))
    print(f"\n{len(rows) - fails}/{len(rows)} passed   one emulated pass end-to-end: {dt:.0f} ms")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
