"""EuroSAT-MS loader: Hugging Face parquet shards -> cached uint16 arrays (N, 13, 64, 64)."""
import os
import numpy as np

# EuroSAT-MS stores B8A LAST (verified on the pixels by tools/check_band_order.py: index 9 is the dark
# cirrus band B10, index 8 is 60 m-blurry B9). Phase 1 assumed B8A at index 8, which mislabelled indices 8-12.
BANDS = ["B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12", "B8A"]
RES_M = [60, 10, 10, 10, 20, 20, 20, 10, 60, 60, 20, 20, 20]
IDX = {b: i for i, b in enumerate(BANDS)}
RGB = [IDX["B4"], IDX["B3"], IDX["B2"]]
CLASSES = ["AnnualCrop", "Forest", "HerbaceousVegetation", "Highway", "Industrial",
           "Pasture", "PermanentCrop", "Residential", "River", "SeaLake"]

DATA_DIR = os.environ.get("TW_DATA", "D:/tw_data")
HF_BASE = "https://huggingface.co/datasets/blanchon/EuroSAT_MSI/resolve/main/data/"
SHARDS = {"train": "train-00000-of-00004.parquet", "test": "test-00000-of-00002.parquet",
          "test1": "test-00001-of-00002.parquet", "train1": "train-00001-of-00004.parquet",
          "train2": "train-00002-of-00004.parquet", "train3": "train-00003-of-00004.parquet"}
# Phase 2 roles: "train" = attacker's data (donors, spectral-lift regression); "train1"+"train2" = defender training;
# "pool" (= test + test1) = Phase 1 development data, kept for comparison; "train3" = final test, opened once.


def tiles(split):
    """Memory-mapped (X uint16 [N,13,64,64], y, filenames) for one shard. Builds <split>_X.npy on first use,
    writing row group by row group so peak RAM stays at one row group."""
    px, meta = os.path.join(DATA_DIR, f"{split}_X.npy"), os.path.join(DATA_DIR, f"{split}_meta.npz")
    if not (os.path.exists(px) and os.path.exists(meta)):
        old = os.path.join(DATA_DIR, f"{split}_cache.npz")
        if os.path.exists(old):                      # Phase 1 cache: convert once
            d = np.load(old)
            np.save(px + ".part.npy", d["X"]); os.replace(px + ".part.npy", px)
            np.savez(meta, y=d["y"], f=d["f"])
        else:
            import pyarrow.parquet as pq
            f = pq.ParquetFile(download(split))
            out = np.lib.format.open_memmap(px + ".part.npy", "w+", np.uint16, (f.metadata.num_rows, 13, 64, 64))
            ys, fs, k = [], [], 0
            for g in range(f.metadata.num_row_groups):
                t = f.read_row_group(g)
                col = t.column("image").combine_chunks()
                flat = col.storage.flatten().flatten().flatten() if hasattr(col, "storage") else col.flatten().flatten().flatten()
                n = len(t)
                out[k:k + n] = np.asarray(flat).astype(np.uint16).reshape(n, 64, 64, 13).transpose(0, 3, 1, 2)
                ys.append(np.asarray(t.column("label"))); fs += t.column("filename").to_pylist(); k += n
            out.flush(); del out
            os.replace(px + ".part.npy", px)
            np.savez(meta, y=np.concatenate(ys), f=np.array(fs))
    m = np.load(meta)
    return np.load(px, mmap_mode="r"), m["y"], m["f"]


def download(split):
    import shutil, urllib.request
    path = os.path.join(DATA_DIR, SHARDS[split])
    if not os.path.exists(path):
        os.makedirs(DATA_DIR, exist_ok=True)
        with urllib.request.urlopen(HF_BASE + SHARDS[split], timeout=60) as r, open(path + ".part", "wb") as o:
            shutil.copyfileobj(r, o, 1 << 22)
        os.replace(path + ".part", path)
    return path


def load(split, limit=None, seed=0):
    """Return (X uint16 [N,13,64,64], y int, filenames). Class-stratified subsample if limit.
    split="pool" = both HF test shards (all 10 classes; the HF shards are sorted by class)."""
    if split == "pool":
        have = [s for s in ("test", "test1")
                if os.path.exists(os.path.join(DATA_DIR, f"{s}_cache.npz")) or os.path.exists(os.path.join(DATA_DIR, SHARDS[s]))]
        if limit:
            parts = [load(s, limit // len(have), seed) for s in have]
            return tuple(np.concatenate(p) for p in zip(*parts))
        # full pool: pixels live in one memory-mapped file on disk, so RAM use stays near zero
        px, meta = os.path.join(DATA_DIR, "pool_X.npy"), os.path.join(DATA_DIR, "pool_meta.npz")
        if not (os.path.exists(px) and os.path.exists(meta)):
            ys, fs, n = [], [], 0
            for s in have:
                _, y_, f_ = load(s)
                ys.append(y_); fs.append(f_); n += len(y_)
            out = np.lib.format.open_memmap(px + ".part", "w+", np.uint16, (n, 13, 64, 64))
            k = 0
            for s in have:
                X_ = load(s)[0]
                out[k:k + len(X_)] = X_; k += len(X_)
                del X_
            out.flush(); del out
            os.replace(px + ".part", px)
            np.savez(meta, y=np.concatenate(ys), f=np.concatenate(fs))
        m = np.load(meta)
        return np.load(px, mmap_mode="r"), m["y"], m["f"]
    cache = os.path.join(DATA_DIR, f"{split}_cache.npz")
    if not os.path.exists(cache):
        import pyarrow.parquet as pq
        f = pq.ParquetFile(download(split))
        xs, ys, fs = [], [], []
        for g in range(f.metadata.num_row_groups):
            t = f.read_row_group(g)
            col = t.column("image").combine_chunks()
            flat = col.storage.flatten().flatten().flatten() if hasattr(col, "storage") else col.flatten().flatten().flatten()
            n = len(t)
            xs.append(np.asarray(flat).astype(np.uint16).reshape(n, 64, 64, 13).transpose(0, 3, 1, 2).copy())
            ys.append(np.asarray(t.column("label")))
            fs += t.column("filename").to_pylist()
        np.savez(cache, X=np.concatenate(xs), y=np.concatenate(ys), f=np.array(fs))
    d = np.load(cache)
    X, y, f = d["X"], d["y"], d["f"]
    if limit and limit < len(y):
        rng = np.random.default_rng(seed)
        per = limit // len(np.unique(y))
        idx = np.concatenate([rng.permutation(np.where(y == c)[0])[:per] for c in np.unique(y)])
        idx = np.sort(idx)
        X, y, f = X[idx], y[idx], f[idx]
    return X, y, f
