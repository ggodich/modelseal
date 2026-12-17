"""Component 1: chunked reading and hashing of a model file.

A model file is treated as an opaque byte string split into chunks of
`chunk_size` bytes. The last chunk may be shorter. Chunk i covers bytes
[i * chunk_size, min((i + 1) * chunk_size, file_size)).
"""

from __future__ import annotations

import hashlib
import os
from typing import Iterator

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB


def _check_chunk_size(chunk_size: int) -> None:
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size < 1:
        raise ValueError(f"chunk_size must be a positive integer, got {chunk_size!r}")


def chunk_count(file_size: int, chunk_size: int) -> int:
    """Number of chunks for a file of `file_size` bytes (ceil division)."""
    _check_chunk_size(chunk_size)
    if file_size < 0:
        raise ValueError("file_size must be >= 0")
    return (file_size + chunk_size - 1) // chunk_size


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def iter_chunks(path: str | os.PathLike, chunk_size: int = DEFAULT_CHUNK_SIZE) -> Iterator[bytes]:
    """Yield the file content chunk by chunk."""
    _check_chunk_size(chunk_size)
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                return
            yield block


def hash_chunks(path: str | os.PathLike, chunk_size: int = DEFAULT_CHUNK_SIZE) -> list[str]:
    """Return the SHA-256 hex digest of every chunk, in file order."""
    return [sha256_hex(block) for block in iter_chunks(path, chunk_size)]


def read_chunk(path: str | os.PathLike, index: int, chunk_size: int) -> bytes:
    """Read a single chunk by index using seek (no full-file read).

    Raises IndexError if the chunk lies outside the file.
    """
    _check_chunk_size(chunk_size)
    if index < 0:
        raise IndexError(f"chunk index must be >= 0, got {index}")
    with open(path, "rb") as fh:
        fh.seek(index * chunk_size)
        block = fh.read(chunk_size)
    if not block:
        raise IndexError(f"chunk {index} is beyond the end of the file")
    return block
