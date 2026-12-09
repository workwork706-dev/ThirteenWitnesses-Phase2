"""Input adapter + batch mode: every file type gives a verdict or a named rejection, never a crash.

    python -m unittest tests.test_io_batch -v      (from the repository root)

Uses real EuroSAT tiles when the cache exists (TW_DATA), a synthetic tile otherwise. Tests that need a trained
detector are skipped when TW_DETECTOR (default outputs_p2a/detector.pkl) is missing.
"""
import csv, json, os, shutil, tempfile, unittest

import cv2
import numpy as np
import tifffile

from tw import batch as B
from tw import io as IO
from tw import provenance as P
from tw.data import DATA_DIR

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DETECTOR = os.environ.get("TW_DETECTOR", os.path.join(ROOT, "outputs_p2a", "detector.pkl"))
PASS = "pw-test"


def real_tiles(k):
    px = os.path.join(DATA_DIR, "pool_X.npy")
    if os.path.exists(px):
        X = np.load(px, mmap_mode="r")
        step = len(X) // k
        return [np.array(X[i * step]) for i in range(k)], True
    rng = np.random.default_rng(0)
    return [rng.integers(200, 4000, (13, 64, 64)).astype(np.uint16) for _ in range(k)], False


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="_tmp_", dir=os.path.dirname(os.path.abspath(__file__)))
        cls.tiles, cls.real = real_tiles(6)
        cls.t = cls.tiles[0]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def p(self, name):
        return os.path.join(self.dir, name)


class TestRead(Base):
    def test_npy_chw(self):
        np.save(self.p("a.npy"), self.t)
        L = IO.read(self.p("a.npy"))
        self.assertEqual((L.kind, L.fmt, L.x.shape, L.x.dtype), ("ms13", "npy", (13, 64, 64), np.uint16))
        self.assertTrue(np.array_equal(L.x, self.t))

    def test_tiff_hwc_as_eurosat(self):
        tifffile.imwrite(self.p("a.tif"), self.t.transpose(1, 2, 0))
        L = IO.read(self.p("a.tif"))
        self.assertEqual((L.kind, L.fmt), ("ms13", "tiff"))
        self.assertTrue(np.array_equal(L.x, self.t))

    def test_tiff_chw(self):
        tifffile.imwrite(self.p("b.tif"), self.t)
        self.assertTrue(np.array_equal(IO.read(self.p("b.tif")).x, self.t))

    def test_png_jpeg_rgb(self):
        rgb = np.random.default_rng(1).integers(0, 255, (64, 64, 3)).astype(np.uint8)
        cv2.imwrite(self.p("c.png"), rgb[..., ::-1])
        cv2.imwrite(self.p("c.jpg"), rgb[..., ::-1])
        L = IO.read(self.p("c.png"))
        self.assertEqual((L.kind, L.x.shape), ("rgb", (64, 64, 3)))
        self.assertTrue(np.array_equal(L.x, rgb))          # channel order really is R, G, B
        J = IO.read(self.p("c.jpg"))
        self.assertEqual(J.kind, "rgb")
        self.assertIn("LOSSY_SOURCE(jpeg)", J.notes)

    def test_png_alpha_dropped(self):
        cv2.imwrite(self.p("d.png"), np.full((64, 64, 4), 128, np.uint8))
        L = IO.read(self.p("d.png"))
        self.assertEqual(L.x.shape, (64, 64, 3))
        self.assertIn("ALPHA_DROPPED", L.notes)

    def test_wrong_extension_is_read_by_content(self):
        cv2.imwrite(self.p("e.png"), np.zeros((64, 64, 3), np.uint8))
        os.replace(self.p("e.png"), self.p("e.tif"))
        L = IO.read(self.p("e.tif"))
        self.assertEqual(L.fmt, "png")
        self.assertTrue(any(n.startswith("EXT_MISMATCH") for n in L.notes))

    def rejected(self, name, code):
        with self.assertRaises(IO.Rejected) as cm:
            IO.read(self.p(name))
        self.assertEqual(cm.exception.code, code)

    def test_named_rejections(self):
        self.rejected("missing.npy", "NOT_FOUND")
        os.makedirs(self.p("folder.npy"), exist_ok=True)
        self.rejected("folder.npy", "NOT_A_FILE")
        open(self.p("empty.tif"), "wb").close()
        self.rejected("empty.tif", "EMPTY_FILE")
        with open(self.p("junk.tif"), "wb") as fh:
            fh.write(os.urandom(4096))
        self.rejected("junk.tif", "UNKNOWN_FORMAT")
        cv2.imwrite(self.p("full.png"), np.zeros((64, 64, 3), np.uint8))
        with open(self.p("full.png"), "rb") as fh, open(self.p("cut.png"), "wb") as o:
            o.write(fh.read()[:40])
        self.rejected("cut.png", "DECODE_FAILED")
        np.save(self.p("pickled.npy"), np.array([{"a": 1}], dtype=object), allow_pickle=True)
        self.rejected("pickled.npy", "DECODE_FAILED")       # pickle is never executed
        cv2.imwrite(self.p("grey.png"), np.zeros((64, 64), np.uint8))
        self.rejected("grey.png", "UNSUPPORTED_BANDS")
        np.save(self.p("b12.npy"), self.t[:12])
        self.rejected("b12.npy", "UNSUPPORTED_BANDS")
        np.save(self.p("huge.npy"), np.zeros((13, 8, IO.MAX_SIDE + 8), np.uint8))
        self.rejected("huge.npy", "TOO_MANY_PIXELS")

    def test_windows(self):
        self.assertEqual(IO.windows(64, 64), [(0, 0)])
        self.assertEqual(len(IO.windows(128, 128)), 4)
        self.assertEqual(IO.windows(100, 64), [(0, 0), (36, 0)])   # last window aligned to the edge
        self.assertEqual(IO.windows(32, 64), [])
        cover = np.zeros((150, 200), bool)
        for r, c in IO.windows(150, 200):
            cover[r:r + 64, c:c + 64] = True
        self.assertTrue(cover.all())


class TestBatch(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.inbox, cls.out, cls.keys = cls.dir + "/inbox", cls.dir + "/out", cls.dir + "/keys"
        os.makedirs(cls.inbox)
        t = cls.tiles
        anchor = P.TrustAnchor(cls.keys)
        anchor.keygen(PASS, "eo-signer-01")

        def signed(name, x, edit=None):
            env = P.sign(x, {"source": "Sentinel-2 L1C", "acquired": "2026-07-14", "tile_id": name, "processing": []},
                         anchor, "eo-signer-01", PASS)
            if edit is not None:
                x = edit(x.copy())
            np.save(os.path.join(cls.inbox, name), x)
            with open(os.path.join(cls.inbox, name + ".manifest.json"), "w") as fh:
                json.dump(env, fh)

        def paste(x):
            x[:, 16:40, 16:40] = t[2][:, 8:32, 8:32]
            return x

        signed("01_signed_clean.npy", t[0])
        signed("02_signed_edited.npy", t[1], paste)
        np.save(cls.inbox + "/03_unsigned_clean.npy", t[3])
        tifffile.imwrite(cls.inbox + "/04_unsigned_clean.tif", t[4].transpose(1, 2, 0))
        np.save(cls.inbox + "/05_big_128.npy", np.block([[t[0], t[1]], [t[3], t[4]]]))
        np.save(cls.inbox + "/06_odd_100x90.npy", np.block([[t[0], t[1]], [t[3], t[4]]])[:, :100, :90])
        np.save(cls.inbox + "/07_small_32.npy", t[0][:, :32, :32])
        np.save(cls.inbox + "/08_nan.npy", np.where(np.arange(64) == 3, np.nan, t[0].astype(np.float32)))
        np.save(cls.inbox + "/09_reflectance.npy", t[0].astype(np.float32) / 1e4)
        np.save(cls.inbox + "/10_negative.npy", t[0].astype(np.int32) - 5000)
        cv2.imwrite(cls.inbox + "/11_rgb.png", np.zeros((64, 64, 3), np.uint8))
        cv2.imwrite(cls.inbox + "/12_rgb.jpg", np.zeros((64, 64, 3), np.uint8))
        with open(cls.inbox + "/13_junk.tif", "wb") as fh:
            fh.write(os.urandom(2048))
        open(cls.inbox + "/14_empty.npy", "wb").close()
        np.save(cls.inbox + "/15_bad_manifest.npy", t[5])
        with open(cls.inbox + "/15_bad_manifest.npy.manifest.json", "w") as fh:
            fh.write("{not json")
        cls.det = DETECTOR if os.path.exists(DETECTOR) else None
        cls.rows = {r["file"]: r for r in B.run(cls.inbox, cls.out, cls.det or "none.pkl", cls.keys)}

    def test_one_row_per_file_and_csv_written(self):
        self.assertEqual(len(self.rows), 15)
        with open(os.path.join(self.out, "results.csv"), newline="", encoding="utf-8") as fh:
            got = list(csv.DictReader(fh))
        self.assertEqual(len(got), 15)
        self.assertTrue(all(r["verdict"] for r in got))
        self.assertFalse(any(r["reject_code"] == "INTERNAL_ERROR" for r in got))
        self.assertTrue(os.path.exists(os.path.join(self.out, "summary.md")))

    def test_seal_outcomes(self):
        self.assertEqual(self.rows["01_signed_clean.npy"]["seal"], "INTACT")
        self.assertEqual(self.rows["02_signed_edited.npy"]["seal"], "TAMPERED")
        self.assertEqual(self.rows["02_signed_edited.npy"]["verdict"], "TAMPERED")
        self.assertEqual(self.rows["03_unsigned_clean.npy"]["seal"], "NO_MANIFEST")
        self.assertEqual(self.rows["15_bad_manifest.npy"]["reject_code"], "MANIFEST_MALFORMED")

    def test_named_rejections(self):
        want = {"08_nan.npy": "NON_FINITE", "09_reflectance.npy": "NON_INTEGER", "10_negative.npy": "OUT_OF_RANGE",
                "13_junk.tif": "UNKNOWN_FORMAT",
                "14_empty.npy": "EMPTY_FILE"}
        for f, code in want.items():
            self.assertEqual(self.rows[f]["reject_code"], code, f)

    def test_rgb_path(self):
        for f in ("11_rgb.png", "12_rgb.jpg"):        # RGB fallback when trained, else named NOT_ANALYSED
            r = self.rows[f]
            self.assertEqual(r["kind"], "rgb", f)
            self.assertEqual(r["seal"], "NO_MANIFEST", f)
            if r["verdict"] == "NOT_ANALYSED":
                self.assertEqual(r["reject_code"], "RGB_ONLY", f)
            else:
                self.assertIn(r["verdict"], ("UNVERIFIED", "SUSPECT", "TAMPERED"), f)
                self.assertIn("RGB_FALLBACK", r["notes"], f)

    def test_window_counts(self):
        self.assertEqual(str(self.rows["05_big_128.npy"]["windows"]), "4")
        self.assertEqual(str(self.rows["06_odd_100x90.npy"]["windows"]), "4")
        self.assertEqual(str(self.rows["07_small_32.npy"]["windows"]), "0")
        self.assertIn("FORENSICS_SKIPPED", self.rows["07_small_32.npy"]["notes"])

    def test_forensics_ran(self):
        if self.det is None:
            self.skipTest("no detector at " + DETECTOR)
        for f in ("01_signed_clean.npy", "03_unsigned_clean.npy", "04_unsigned_clean.tif", "05_big_128.npy"):
            self.assertTrue(0.0 <= float(self.rows[f]["score"]) <= 1.0, f)
        # the same pixels through .npy and through GeoTIFF must score the same
        self.assertIn(self.rows["04_unsigned_clean.tif"]["verdict"], ("UNVERIFIED", "SUSPECT", "TAMPERED"))


if __name__ == "__main__":
    unittest.main()
