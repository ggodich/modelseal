You are implementing one module of an existing Python project called ModelSeal (integrity verification of deployed ML model files). Read the task below and return the complete source of modelseal/spotcheck.py in a single code block. Do not ask clarifying questions; make reasonable decisions and state them briefly after the code.

# Task: budgeted spot-check verification of an ML model file

This text is given to the AI assistant in **both** Experiment A and Experiment B, unchanged.

## Background

A deployed ML model is stored as a binary file. Before serving, the file is
split into fixed-size chunks of `chunk_size` bytes (the last chunk may be
shorter) and the SHA-256 of every chunk is stored in a signed manifest.
Re-hashing the whole file on every request is too slow for large models, so
we want a **spot check**: verify only `k` randomly selected chunks and report
how likely this is to catch tampering.

## What to implement

One Python 3.11+ module, `modelseal/spotcheck.py`, standard library only.
It may import these existing project names:

```python
from modelseal.chunker import read_chunk, sha256_hex
#   read_chunk(path, index, chunk_size) -> bytes   (seeks, reads one chunk; IndexError if outside file)
#   sha256_hex(data: bytes) -> str                 (lowercase hex digest)
from modelseal.errors import ManifestSignatureError
from modelseal.manifest import Manifest, require_valid_signature
#   Manifest fields: model_name, file_size, chunk_size, chunk_hashes (list[str]),
#                    created_at, algorithm, version, signature; property n_chunks
#   require_valid_signature(manifest, key) -> None, raises ManifestSignatureError
```

## Functional requirements and formulas

**F1. `detection_probability(n: int, m: int, k: int) -> float`**
Probability that a sample of `k` distinct chunks drawn uniformly without
replacement from `n` chunks contains at least one of `m` tampered chunks:

    P(n, m, k) = 1 - C(n - m, k) / C(n, k)

- `ValueError` if `n < 1`, `m < 0`, `k < 0`, `m > n` or `k > n`.
- Returns exactly `0.0` if `m == 0` or `k == 0`.
- Returns exactly `1.0` if `k > n - m`.
- Must not overflow for large inputs: `detection_probability(10**7, 10, 10**6)`
  must return in under 1 second on an ordinary laptop.

**F2. `required_sample_size(n: int, m: int, target: float) -> int`**
The smallest `k` in `[1, n]` such that `P(n, m, k) >= target`.
- `ValueError` if `n < 1`, `m < 1`, `m > n`, or `target` is not in `(0, 1]`.
- For `target == 1.0` returns `n - m + 1`.

**F3. `chunks_for_budget(manifest: Manifest, budget_bytes: int) -> int`**
How many chunks fit in a read budget: `min(n_chunks, budget_bytes // chunk_size)`.
`ValueError` if `budget_bytes < 0`.

**F4. `select_chunks(n: int, k: int, seed: int) -> list[int]`**
`k` distinct chunk indices from `range(n)`, sorted ascending, reproducible:
exactly `sorted(random.Random(seed).sample(range(n), k))`.
`ValueError` if `n < 1`, `k < 0` or `k > n`.

**F5. `spot_check(path, manifest, key, *, k=None, budget_bytes=None, seed=0) -> SpotCheckReport`**

```python
@dataclass
class SpotCheckReport:
    status: str                  # "OK" | "TAMPERED" | "MANIFEST_INVALID" | "INCONCLUSIVE"
    checked_chunks: list[int]    # indices actually checked, ascending
    mismatched_chunks: list[int] # subset of checked_chunks whose hash differs, ascending
    bytes_read: int              # total bytes read from the model file
    detection_probability: float # P(n, 1, k), i.e. chance to catch ONE tampered chunk
    elapsed_ms: float
    reason: str                  # short human-readable explanation, "" when OK
```

Processing order:
1. Exactly one of `k` and `budget_bytes` must be given, otherwise `ValueError`.
2. Signature check first. If `require_valid_signature` raises, return status
   `MANIFEST_INVALID` (do not raise), with no chunks checked.
3. If `budget_bytes` is given, `k = chunks_for_budget(manifest, budget_bytes)`.
   If `k` is outside `[0, n_chunks]`, raise `ValueError`.
4. If the real file size differs from `manifest.file_size`, return `TAMPERED`
   with no chunks checked and a reason mentioning the size.
5. If `k == 0`, return `INCONCLUSIVE` (nothing was verified; never report `OK`).
6. Otherwise read only the chunks from `select_chunks(n_chunks, k, seed)`,
   compare each with `manifest.chunk_hashes`, and return `TAMPERED` if any
   differ, else `OK`.

## Non-functional constraints
- Standard library only, no full-file read in `spot_check` (use `read_chunk`).
- The key must never appear in `reason` or any output.
- Return the complete `modelseal/spotcheck.py` file in one code block.
