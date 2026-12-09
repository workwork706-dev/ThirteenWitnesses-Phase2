"""Service end to end through FastAPI's test client (no network, no browser).

    python -m unittest tests.test_service -v
"""
import io, json, os, shutil, tempfile, time, unittest

import numpy as np
from fastapi.testclient import TestClient

from tw import provenance as P
from tw import service as SV
from tests.test_io_batch import DETECTOR, real_tiles

PASS = "pw-test"


def npy_bytes(x):
    b = io.BytesIO(); np.save(b, x); return b.getvalue()


class TestService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="_tmp_", dir=os.path.dirname(os.path.abspath(__file__)))
        keys = os.path.join(cls.dir, "keys")
        P.TrustAnchor(keys).keygen(PASS, "eo-signer-01")
        det = SV.load_detector(DETECTOR)
        SV.CFG.update(detector=DETECTOR, det=det, keydir=keys, anchor=P.TrustAnchor(keys),
                      ledger_path=os.path.join(cls.dir, "ledger.jsonl"), ledger=P.Ledger(os.path.join(cls.dir, "ledger.jsonl")))
        cls.c = TestClient(SV.build_app())
        cls.t, _ = real_tiles(3)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def sign(self, x, tid):
        r = self.c.post("/sign", files={"tile": ("t.npy", npy_bytes(x))},
                        data={"acquired": "2026-07-14", "tile_id": tid, "passphrase": PASS})
        self.assertEqual(r.status_code, 200, r.text)
        return json.dumps(r.json()).encode()

    def verify(self, x, man=None, name="t.npy", raw=None):
        files = {"tile": (name, raw if raw is not None else npy_bytes(x))}
        if man:
            files["manifest"] = ("m.json", man)
        r = self.c.post("/verify", files=files)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_page_and_health(self):
        self.assertIn("Thirteen", self.c.get("/").text)
        h = self.c.get("/health").json()
        self.assertEqual(h["signers"], {"eo-signer-01": "active"})

    def test_signed_clean_then_replay(self):
        x = self.t[0]
        man = self.sign(x, "A")
        j = self.verify(x, man)
        self.assertEqual(j["seal"], "INTACT")
        self.assertIn(j["verdict"], ("VERIFIED", "SUSPECT"))
        self.assertIn("rgb", j["images"])
        j2 = self.verify(x, man)                      # the same evidence claimed a second time
        self.assertEqual(j2["verdict"], "REJECTED")
        self.assertEqual(j2["stage"], 7)

    def test_edited_after_signing(self):
        x = self.t[1].copy()
        man = self.sign(x, "B")
        x[:, 16:40, 16:40] = self.t[2][:, 8:32, 8:32]
        j = self.verify(x, man)
        self.assertEqual(j["verdict"], "TAMPERED")
        self.assertEqual(j["stage"], 4)
        blocks = np.array(j["tampered_blocks"])
        self.assertTrue(blocks[2:5, 2:5].all() and blocks.sum() == 9)

    def test_live_attack_panel(self):
        self.assertEqual(len(self.c.get("/demo/tiles").json()), 4)
        self.c.post("/demo/reset")
        go = lambda **kw: self.c.post("/demo/attack", json={"tile": 1, "r": 30, "c": 30, "size": 16, **kw}).json()
        j = go(attack="none", ledger=True)
        self.assertEqual(j["seal"], "INTACT")
        self.assertIn(j["verdict"], ("VERIFIED", "SUSPECT"))
        self.assertEqual(go(attack="none", ledger=True)["stage"], 7)        # second claim of the same evidence
        j = go(attack="splice")
        self.assertEqual((j["verdict"], j["stage"]), ("TAMPERED", 4))
        self.assertGreater(np.array(j["tampered_blocks"]).sum(), 0)
        j = go(attack="copy_move", strip_manifest=True)
        self.assertEqual(j["seal"], "NO_MANIFEST")

    def test_junk_and_speed(self):
        j = self.verify(None, raw=os.urandom(500), name="x.tif")
        self.assertEqual((j["verdict"], j["reject_code"], j["stage"]), ("REJECTED", "UNKNOWN_FORMAT", 3))
        t = time.perf_counter(); j = self.verify(self.t[2]); ms = (time.perf_counter() - t) * 1e3
        self.assertEqual(j["seal"], "NO_MANIFEST")
        self.assertLess(ms, 1000, "verify must answer in under 1 s once the model is loaded")


if __name__ == "__main__":
    unittest.main()
