"""Simulate an attack on a model file by flipping bits at given offsets.

    python tools/tamper.py demo_model.bin --offset 5000000            # flip 1 byte
    python tools/tamper.py demo_model.bin --offset 100 --offset 900   # several bytes
"""

import argparse


def flip_byte(path: str, offset: int) -> None:
    with open(path, "r+b") as fh:
        fh.seek(offset)
        b = fh.read(1)
        if not b:
            raise ValueError(f"offset {offset} is beyond the end of the file")
        fh.seek(offset)
        fh.write(bytes([b[0] ^ 0xFF]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--offset", type=int, action="append", required=True)
    a = ap.parse_args()
    for off in a.offset:
        flip_byte(a.path, off)
