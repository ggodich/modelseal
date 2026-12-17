"""Component 3: full verification of a model file against a signed manifest.

Every chunk is re-hashed and compared with the manifest. This is the
reference ("ground truth") check; it is exact but its cost grows linearly
with the model size, which is the motivation for the Week 2 spot check.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from .chunker import iter_chunks, sha256_hex
from .errors import ManifestSignatureError
from .manifest import Manifest, require_valid_signature

STATUS_OK = "OK"
STATUS_TAMPERED = "TAMPERED"
STATUS_MANIFEST_INVALID = "MANIFEST_INVALID"


@dataclass
class VerificationReport:
    status: str
    chunks_checked: int = 0
    mismatched_chunks: list[int] = field(default_factory=list)
    bytes_read: int = 0
    elapsed_ms: float = 0.0
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK


def verify_full(path: str | os.PathLike, manifest: Manifest, key: bytes) -> VerificationReport:
    """Re-hash the whole file and compare it with the manifest.

    Order of checks: signature -> file size -> every chunk hash.
    """
    started = time.perf_counter()

    def done(report: VerificationReport) -> VerificationReport:
        report.elapsed_ms = (time.perf_counter() - started) * 1000.0
        return report

    try:
        require_valid_signature(manifest, key)
    except ManifestSignatureError as exc:
        return done(VerificationReport(status=STATUS_MANIFEST_INVALID, reason=str(exc)))

    actual_size = os.path.getsize(path)
    if actual_size != manifest.file_size:
        return done(VerificationReport(
            status=STATUS_TAMPERED,
            reason=f"file size {actual_size} differs from manifest {manifest.file_size}",
        ))

    mismatched: list[int] = []
    bytes_read = 0
    checked = 0
    for index, block in enumerate(iter_chunks(path, manifest.chunk_size)):
        bytes_read += len(block)
        checked += 1
        if sha256_hex(block) != manifest.chunk_hashes[index]:
            mismatched.append(index)

    status = STATUS_TAMPERED if mismatched else STATUS_OK
    reason = f"{len(mismatched)} chunk(s) differ" if mismatched else ""
    return done(VerificationReport(status=status, chunks_checked=checked,
                                   mismatched_chunks=mismatched, bytes_read=bytes_read, reason=reason))
