```
"""Budgeted spot-check verification of deployed ML model files."""

from __future__ import annotations

import math
import os
import random
import time
from dataclasses import dataclass

from modelseal.chunker import read_chunk, sha256_hex
from modelseal.errors import ManifestSignatureError
from modelseal.manifest import Manifest, require_valid_signature


@dataclass
class SpotCheckReport:
    status: str
    checked_chunks: list[int]
    mismatched_chunks: list[int]
    bytes_read: int
    detection_probability: float
    elapsed_ms: float
    reason: str


def detection_probability(n: int, m: int, k: int) -> float:
    """Return the probability of detecting at least one tampered chunk."""
    if n < 1:
        raise ValueError("n must be at least 1")
    if m < 0 or m > n:
        raise ValueError("m must be between 0 and n")
    if k < 0 or k > n:
        raise ValueError("k must be between 0 and n")

    if m == 0 or k == 0:
        return 0.0

    if k > n - m:
        return 1.0

    if m == 1:
        return k / n

    if k == 1:
        return m / n

    # The probability of missing every tampered chunk is symmetric:
    # C(n - m, k) / C(n, k) = C(n - k, m) / C(n, m).
    # Use the smaller dimension to reduce computation.
    count = min(m, k)
    excluded = max(m, k)

    # For small dimensions, exact integer arithmetic avoids cancellation
    # and unnecessary floating-point rounding errors.
    if count <= 64:
        denominator = math.comb(n, count)
        numerator = math.comb(n - excluded, count)
        return (denominator - numerator) / denominator

    # The miss probability is bounded above by exp(-count * excluded / n).
    # Beyond this threshold, the result rounds to 1.0 as a Python float.
    if count * excluded >= 38 * n:
        return 1.0

    # For larger dimensions, calculate the miss probability in log space
    # without constructing enormous binomial coefficients.
    log_miss = math.fsum(
        math.log1p(-excluded / (n - i))
        for i in range(count)
    )

    # expm1 avoids cancellation when the detection probability is small.
    return -math.expm1(log_miss)


def required_sample_size(n: int, m: int, target: float) -> int:
    """Return the smallest sample size meeting the target probability."""
    if n < 1:
        raise ValueError("n must be at least 1")
    if m < 1 or m > n:
        raise ValueError("m must be between 1 and n")
    if not (0.0 < target <= 1.0):
        raise ValueError("target must be in the interval (0, 1]")

    # Checking more than n - m chunks guarantees detection.
    if target == 1.0:
        return n - m + 1

    low = 1
    high = n - m + 1

    # Detection probability is monotonically increasing with sample size.
    while low < high:
        mid = (low + high) // 2

        if detection_probability(n, m, mid) >= target:
            high = mid
        else:
            low = mid + 1

    return low


def chunks_for_budget(manifest: Manifest, budget_bytes: int) -> int:
    """Return the number of chunks that fit within the read budget."""
    if budget_bytes < 0:
        raise ValueError("budget_bytes must be non-negative")

    return min(
        manifest.n_chunks,
        budget_bytes // manifest.chunk_size,
    )


def select_chunks(n: int, k: int, seed: int) -> list[int]:
    """Select reproducible, distinct chunk indices in ascending order."""
    if n < 1:
        raise ValueError("n must be at least 1")
    if k < 0 or k > n:
        raise ValueError("k must be between 0 and n")

    return sorted(random.Random(seed).sample(range(n), k))


def spot_check(
    path: str | os.PathLike[str],
    manifest: Manifest,
    key,
    *,
    k: int | None = None,
    budget_bytes: int | None = None,
    seed: int = 0,
) -> SpotCheckReport:
    """Verify a random subset of model chunks against a signed manifest."""
    started_at = time.perf_counter()

    if (k is None) == (budget_bytes is None):
        raise ValueError("Exactly one of k and budget_bytes must be given")

    checked_chunks: list[int] = []
    mismatched_chunks: list[int] = []
    bytes_read = 0
    probability = 0.0

    def make_report(status: str, reason: str = "") -> SpotCheckReport:
        return SpotCheckReport(
            status=status,
            checked_chunks=checked_chunks,
            mismatched_chunks=mismatched_chunks,
            bytes_read=bytes_read,
            detection_probability=probability,
            elapsed_ms=(time.perf_counter() - started_at) * 1000.0,
            reason=reason,
        )

    # Authenticate the manifest before trusting its contents.
    try:
        require_valid_signature(manifest, key)
    except ManifestSignatureError:
        return make_report(
            "MANIFEST_INVALID",
            "Manifest signature verification failed",
        )

    n = manifest.n_chunks

    if budget_bytes is not None:
        k = chunks_for_budget(manifest, budget_bytes)

    if k is None or k < 0 or k > n:
        raise ValueError("k must be between 0 and n_chunks")

    # A size discrepancy establishes tampering without reading any chunks.
    actual_size = os.path.getsize(path)

    if actual_size != manifest.file_size:
        return make_report(
            "TAMPERED",
            f"File size mismatch: expected {manifest.file_size} bytes, "
            f"found {actual_size} bytes",
        )

    # A zero-sized sample cannot establish model integrity.
    if k == 0:
        return make_report(
            "INCONCLUSIVE",
            "No chunks selected for verification",
        )

    selected_chunks = select_chunks(n, k, seed)

    # Verify every selected chunk, even if a mismatch is found.
    for index in selected_chunks:
        data = read_chunk(path, index, manifest.chunk_size)
        bytes_read += len(data)

        actual_hash = sha256_hex(data)
        expected_hash = manifest.chunk_hashes[index]

        checked_chunks.append(index)

        if actual_hash != expected_hash:
            mismatched_chunks.append(index)

    probability = detection_probability(n, 1, len(checked_chunks))

    if mismatched_chunks:
        return make_report(
            "TAMPERED",
            f"Hash mismatch in {len(mismatched_chunks)} checked chunk(s)",
        )

    return make_report("OK")
```

**Implementation decisions:**

- **Numerical stability:** Uses exact integer arithmetic for small sampling dimensions and logarithmic arithmetic for larger ones. The specified large-input example requires only the computation of two binomial coefficients with a sampling dimension of 10.
- **Sample size:** Uses binary search rather than checking every possible sample size.
- **Early returns:** Detection probability is `0.0` when no chunks have actually been verified.
- **Byte accounting:** Counts actual bytes read, including shorter final chunks.
- **Signature security:** Returns a fixed error message without exposing the key or exception contents.
- **Reproducibility:** Uses an isolated seeded random generator, leaving global random state unchanged. Predictable seeds should not be relied upon against an adaptive attacker.
- **Unspecified errors:** Filesystem and unexpected chunk-reading errors propagate to the caller.

The implementation is self-contained and uses only the standard library and permitted project imports. It has not been executed against the existing ModelSeal test suite.