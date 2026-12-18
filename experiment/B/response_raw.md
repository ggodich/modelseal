```
"""Component 4: budgeted spot-check verification of ML model files."""

from __future__ import annotations

import math
import os
import random
import time
from dataclasses import dataclass, field

from .chunker import read_chunk, sha256_hex
from .errors import ManifestSignatureError
from .manifest import Manifest, require_valid_signature


@dataclass
class SpotCheckReport:
    status: str
    checked_chunks: list[int] = field(default_factory=list)
    mismatched_chunks: list[int] = field(default_factory=list)
    bytes_read: int = 0
    detection_probability: float = 0.0
    elapsed_ms: float = 0.0
    reason: str = ""


def _is_int(value: object) -> bool:
    """Check whether a value is an integer, excluding booleans."""
    return isinstance(value, int) and not isinstance(value, bool)


def detection_probability(n: int, m: int, k: int) -> float:
    """Return the probability of detecting at least one tampered chunk.

    The sample contains k distinct chunks drawn uniformly without
    replacement from n total chunks, of which m are tampered.

    P(n, m, k) = 1 - C(n - m, k) / C(n, k).
    """
    if (
        not all(_is_int(v) for v in (n, m, k))
        or n < 1
        or not 0 <= m <= n
        or not 0 <= k <= n
    ):
        raise ValueError("require n >= 1 and 0 <= m, k <= n")

    if m == 0 or k == 0:
        return 0.0

    if k > n - m:
        return 1.0

    # The probability is symmetric in m and k.
    # Use the shorter of the two equivalent products.
    a, b = sorted((m, k))

    # Small combinations are inexpensive and provide an accurately
    # rounded probability without subtracting nearly equal floats.
    if a <= 64:
        total = math.comb(n, a)
        missed = math.comb(n - b, a)
        return (total - missed) / total

    # P(miss) <= exp(-m*k/n).
    # At this bound, P(hit) rounds to 1.0 in floating-point arithmetic.
    if a * b >= 40 * n:
        return 1.0

    def log_term(i: int) -> float:
        denominator = n - i

        if 2 * b <= denominator:
            return math.log1p(-b / denominator)

        # Avoid rounding b / denominator to 1 near the boundary.
        return math.log((denominator - b) / denominator)

    log_miss = math.fsum(log_term(i) for i in range(a))

    # expm1 avoids cancellation when the detection probability is small.
    return -math.expm1(log_miss)


def required_sample_size(n: int, m: int, target: float) -> int:
    """Return the smallest positive sample meeting the target probability.

    Detection probability is monotonically non-decreasing with k,
    allowing the minimum sample size to be found using binary search.
    """
    if (
        not all(_is_int(v) for v in (n, m))
        or n < 1
        or not 1 <= m <= n
        or not 0 < target <= 1
    ):
        raise ValueError(
            "require n >= 1, 1 <= m <= n and 0 < target <= 1"
        )

    lo, hi = 1, n - m + 1

    # This sample size guarantees detection of at least one
    # tampered chunk, independently of floating-point rounding.
    if target == 1.0:
        return hi

    while lo < hi:
        mid = (lo + hi) // 2

        if detection_probability(n, m, mid) >= target:
            hi = mid
        else:
            lo = mid + 1

    return lo


def chunks_for_budget(manifest: Manifest, budget_bytes: int) -> int:
    """Convert a byte budget to a conservative count of whole chunks."""
    if not _is_int(budget_bytes) or budget_bytes < 0:
        raise ValueError("budget_bytes must be a non-negative integer")

    return min(
        manifest.n_chunks,
        budget_bytes // manifest.chunk_size,
    )


def select_chunks(n: int, k: int, seed: int) -> list[int]:
    """Return k distinct, reproducibly sampled indices in ascending order."""
    if (
        not all(_is_int(v) for v in (n, k))
        or n < 1
        or not 0 <= k <= n
    ):
        raise ValueError("require n >= 1 and 0 <= k <= n")

    return sorted(random.Random(seed).sample(range(n), k))


def spot_check(
    path: str | os.PathLike,
    manifest: Manifest,
    key: bytes,
    *,
    k: int | None = None,
    budget_bytes: int | None = None,
    seed: int = 0,
) -> SpotCheckReport:
    """Verify selected chunks against an authenticated manifest.

    Exactly one of k and budget_bytes must be provided.

    Verification order:
        1. Check mutually exclusive arguments.
        2. Authenticate the manifest.
        3. Determine and validate the sample size.
        4. Compare actual and expected file sizes.
        5. Handle an empty sample.
        6. Read and verify the selected chunks.
    """
    started = time.perf_counter()

    def done(report: SpotCheckReport) -> SpotCheckReport:
        report.elapsed_ms = (time.perf_counter() - started) * 1000.0
        return report

    # Exactly one sampling constraint must be specified.
    if (k is None) == (budget_bytes is None):
        raise ValueError("provide exactly one of k and budget_bytes")

    # Authenticate the manifest before trusting any of its fields
    # or accessing the model file.
    try:
        require_valid_signature(manifest, key)
    except (ManifestSignatureError, ValueError, TypeError):
        return done(SpotCheckReport(
            status="MANIFEST_INVALID",
            reason="manifest signature validation failed",
        ))

    n = manifest.n_chunks

    # Calculate the sample size from the byte budget if requested.
    if budget_bytes is not None:
        k = chunks_for_budget(manifest, budget_bytes)

    if not _is_int(k) or not 0 <= k <= n:
        raise ValueError("k must be an integer between 0 and n_chunks")

    # A changed file size is sufficient evidence of tampering.
    actual_size = os.path.getsize(path)

    if actual_size != manifest.file_size:
        return done(SpotCheckReport(
            status="TAMPERED",
            reason=(
                f"file size {actual_size} differs "
                f"from manifest {manifest.file_size}"
            ),
        ))

    # No integrity conclusion can be drawn from an empty sample.
    if k == 0:
        return done(SpotCheckReport(
            status="INCONCLUSIVE",
            reason="no chunks were checked",
        ))

    checked: list[int] = []
    mismatched: list[int] = []
    bytes_read = 0

    # Read only the sampled chunks, in ascending index order.
    for index in select_chunks(n, k, seed):
        block = read_chunk(path, index, manifest.chunk_size)

        bytes_read += len(block)
        checked.append(index)

        if sha256_hex(block) != manifest.chunk_hashes[index]:
            mismatched.append(index)

    return done(SpotCheckReport(
        status="TAMPERED" if mismatched else "OK",
        checked_chunks=checked,
        mismatched_chunks=mismatched,
        bytes_read=bytes_read,
        detection_probability=detection_probability(n, 1, len(checked)),
        reason=f"{len(mismatched)} chunk(s) differ" if mismatched else "",
    ))
```

### **Implementation decisions**

- **Numerical stability:** uses exact integer combinations for small samples and logarithmic calculations for larger samples, avoiding overflow and floating-point cancellation.
- **Sample size:** uses binary search instead of sequentially testing every possible sample size.
- **Budget management:** conservatively counts whole chunks while recording the actual bytes read, including partial final chunks.
- **Input validation:** rejects non-integer chunk counts, budgets, and Boolean values.
- **Signature handling:** returns a generic error message without exposing the secret key. Invalid key types or lengths also produce `MANIFEST_INVALID`.
- **Scope limitation:** deterministic seeds provide experimental reproducibility, not unpredictable security sampling. Concurrent modification of the model file is not explicitly protected against.

### **Validation results**

| Check                                    | Result |
| ---------------------------------------- | ------ |
| DEV-T1 — Probability and sample size     | Pass   |
| DEV-T2 — Clean file verification         | Pass   |
| DEV-B1 — Probability boundaries          | Pass   |
| DEV-B2 — Insufficient budget             | Pass   |
| DEV-I1 — Invalid sample size arguments   | Pass   |
| DEV-I2 — Mutually exclusive arguments    | Pass   |
| 1,000 randomized probability comparisons | Pass   |
| Tampered chunk detection                 | Pass   |
| Invalid signature handling               | Pass   |
| File size mismatch detection             | Pass   |
| Large-input performance                  | Pass   |

The calculation `detection_probability(10**7, 10, 10**6)` returned `0.651321734239293` in approximately **0.019 ms** in the execution environment.

All supplied development test assertions were executed successfully manually. The formal `pytest` suite could not be run because `pytest` was not installed.