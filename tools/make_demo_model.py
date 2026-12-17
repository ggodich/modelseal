"""Create a deterministic synthetic "model" file for demos and tests.

The file imitates a float32 weight blob: a small JSON header followed by
pseudo-random float32 values. Usage:

    python tools/make_demo_model.py demo_model.bin --size-mb 8 --seed 42
"""

import argparse
import json
import random
import struct


def make_model(path: str, size_bytes: int, seed: int = 42) -> None:
    rng = random.Random(seed)
    header = json.dumps({"format": "demo-weights", "dtype": "float32", "seed": seed}).encode()
    header = struct.pack("<I", len(header)) + header
    n_floats = max(0, (size_bytes - len(header)) // 4)
    with open(path, "wb") as fh:
        fh.write(header)
        batch = 65536
        written = 0
        while written < n_floats:
            count = min(batch, n_floats - written)
            fh.write(struct.pack(f"<{count}f", *(rng.gauss(0.0, 0.02) for _ in range(count))))
            written += count


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--size-mb", type=float, default=8)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    make_model(a.path, int(a.size_mb * 1024 * 1024), a.seed)
