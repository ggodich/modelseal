import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

KEY = b"test-key-0123456789abcdef"


@pytest.fixture
def key():
    return KEY


@pytest.fixture
def model_file(tmp_path):
    """10 000-byte file with a known pattern; with chunk_size=1024 -> 10 chunks, last one 784 bytes."""
    path = tmp_path / "model.bin"
    path.write_bytes(bytes((i * 31 + 7) % 256 for i in range(10_000)))
    return path


def flip(path, offset):
    data = bytearray(path.read_bytes())
    data[offset] ^= 0xFF
    path.write_bytes(bytes(data))
