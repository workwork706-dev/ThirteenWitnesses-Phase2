"""End-to-end check of the verification dashboard: every attack must end with the expected verdict.

    python tools/edge_selftest.py [--detector outputs_p2e/detector.pkl]
"""
import argparse, json, os, sys, time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tw import edge as E                      # noqa: E402
from tw.cli import load_detector               # noqa: E402

EXPECT = {"none": ("INTACT", "VERIFIED", "PUBLISHED"), "splice": ("TAMPERED", "TAMPERED", "HELD"),
          "ai_fill": ("TAMPERED", "TAMPERED", "HELD"), "replay": ("REPLAY", "REJECTED", "HELD"),
          "stolen_key": ("REJECTED", "REJECTED", "HELD"), "unsigned": ("NO_MANIFEST", "TAMPERED", "HELD")}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--detector", default="outputs_p2e/detector.pkl")
    a = ap.parse_args()
    keys = json.load(open(os.path.join(E.DEMO, "keys.json")))
    z = np.load(os.path.join(E.DEMO, "tiles.npz"))
    g = E.Ground(load_detector(a.detector), keys, z["tiles"], {"flood": z["flood"], "sd_fill": z["sd_fill"]},
                 E.EmuDownlink(keys, z["tiles"]))
    fails, rows = 0, []
    for rnd in range(len(z["tiles"])):                       # every attack on every demo tile
        for kind in ["none", "splice", "ai_fill", "replay", "stolen_key", "unsigned"]:
            ev = g.downlink_pass(kind)
            got = (ev["seal"]["status"], ev["verdict"], ev["release"])
            ok = got == EXPECT[kind]
            fails += not ok
            rows.append(f"tile {ev['tile']} {kind:<11} seal {got[0]:<11} verdict {got[1]:<10} release {got[2]:<9} "
                        f"score {ev['forensic']['score']:.3f}/{ev['forensic']['fpr5']:.3f} {E.reason(ev)[:48]:<48} "
                        f"{'ok' if ok else 'EXPECTED ' + str(EXPECT[kind])}")
    t0 = time.perf_counter(); g.downlink_pass("none"); dt = (time.perf_counter() - t0) * 1e3
    print("\n".join(rows))
    print(f"\n{len(rows) - fails}/{len(rows)} passed   one emulated pass end-to-end: {dt:.0f} ms")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
