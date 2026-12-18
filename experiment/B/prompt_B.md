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


## Project context

The current project files are below. Your module must fit this code and make the development tests pass.

### File: `README.md`

````markdown
# ModelSeal

Integrity verification for deployed machine learning model files.

This is the research prototype for Practical Assignment 1 of *AI-Assisted
Software Development* (AITU). It is a small, testable slice of my master's
thesis topic, *Real-Time Integrity Verification Mechanism for Deployed Machine
Learning Models*.

## Problem

Once a model is deployed, its weights sit in a file on a server or in a
container image. Anyone who can write to that file (a compromised CI job, a
malicious insider, a poisoned registry mirror) can change a few weights and the
model keeps running, just with different behaviour. Hashing the whole file
catches this, but for a multi-gigabyte model that is too slow to do on every
load or every request. ModelSeal splits the file into chunks, keeps a signed
list of chunk hashes, and (from Week 2 on) checks only a random sample of
chunks within a time or byte budget, reporting how likely that sample is to
catch tampering.

## Components

| # | Module | Responsibility | Talks to |
|---|---|---|---|
| 1 | `modelseal/chunker.py` | Reads the model as fixed-size chunks, SHA-256 per chunk, reads a single chunk by index | manifest, verifier, spotcheck |
| 2 | `modelseal/manifest.py` | Builds the manifest, signs it with HMAC-SHA256, saves and loads JSON | verifier, spotcheck, cli |
| 3 | `modelseal/verifier.py` | Full verification: signature, file size, every chunk hash; returns a report with the indices of changed chunks | cli |
| 4 | `modelseal/spotcheck.py` | **Week 2, experimental.** Budgeted spot check with detection probability. Only the interface exists in Week 1 | cli (Week 2) |
| 5 | `modelseal/cli.py` | Command line entry point, exit codes | all |

Data flow: `model file -> chunker -> manifest (signed JSON) -> verifier / spotcheck -> report`.

## Data formats

**Input:** any binary model file (`.bin`, `.onnx`, `.safetensors`, `.pt` ...),
treated as raw bytes. A 16+ character secret key in the `MODELSEAL_KEY`
environment variable.

**Manifest (JSON):**

```json
{
  "version": 1,
  "model_name": "demo_model.bin",
  "file_size": 8388608,
  "chunk_size": 65536,
  "algorithm": "sha256",
  "chunk_hashes": ["9f2c...", "..."],
  "created_at": "2026-12-17T13:05:00Z",
  "signature": "HMAC-SHA256 hex over the canonical JSON of all other fields"
}
```

**Output:** a JSON report printed by the CLI and an exit code
(0 OK, 1 TAMPERED, 2 MANIFEST_INVALID, 3 usage or input error).

```json
{"status": "TAMPERED", "chunks_checked": 128, "mismatched_chunks": [76],
 "bytes_read": 8388608, "elapsed_ms": 21.4, "reason": "1 chunk(s) differ"}
```

## Requirements

Python 3.11 or newer. The package itself uses only the standard library.
`pytest` for tests, `matplotlib` only for the experiment chart.

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
```

## Usage

```bash
export MODELSEAL_KEY="change-me-to-a-long-secret"     # Windows: set MODELSEAL_KEY=...
python tools/make_demo_model.py demo_model.bin --size-mb 8
python -m modelseal build demo_model.bin -o demo.manifest.json --chunk-size 65536
python -m modelseal verify demo_model.bin demo.manifest.json        # OK, exit 0
python tools/tamper.py demo_model.bin --offset 5000000                # flip one byte
python -m modelseal verify demo_model.bin demo.manifest.json        # TAMPERED, chunk 76
```

## Tests

```bash
pytest                      # Week 1 prototype tests (tests/prototype)
pytest tests/dev            # development tests for the Week 2 spot check
```

`tests/dev` fails on the Week 1 version on purpose: the spot check is not
implemented yet.

## Repository layout

```
modelseal/            source code (components above)
tests/prototype/      tests for the Week 1 prototype
tests/dev/            development tests for the spot check (may be shown to the AI)
eval_tests/           evaluation tests (never shown to the AI; added after the experiment)
tools/                demo model generator, tamper simulator
experiment/           task spec, prompts A/B, raw AI responses, evaluation scripts, results
devlog/               development log (CSV)
docs/                 requirements, experiment protocol, report draft
```

## Scope limits

- Detects changes to the bytes of the file. It does not detect a model that
  was malicious before the manifest was signed (training-time backdoors).
- HMAC means the verifier shares the key with the signer. Public-key
  signatures (Ed25519) are planned for a later assignment.
- The spot check is probabilistic by design. A full check is still available
  and is the reference.
````

### File: `modelseal/errors.py`

````python
"""Exception types shared by all ModelSeal components."""


class ModelSealError(Exception):
    """Base class for all ModelSeal errors."""


class ManifestFormatError(ModelSealError):
    """The manifest file is not valid JSON or misses required fields."""


class ManifestSignatureError(ModelSealError):
    """The manifest has no signature or the signature does not match."""
````

### File: `modelseal/chunker.py`

````python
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
````

### File: `modelseal/manifest.py`

````python
"""Component 2: integrity manifest (build, sign, save, load).

A manifest records the expected SHA-256 of every chunk of a model file
together with the file size and chunk size. It is protected by an
HMAC-SHA256 signature computed over a canonical JSON encoding of all
fields except `signature` itself.
"""

from __future__ import annotations

import hmac
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone

from .chunker import DEFAULT_CHUNK_SIZE, chunk_count, hash_chunks
from .errors import ManifestFormatError, ManifestSignatureError

MANIFEST_VERSION = 1
REQUIRED_FIELDS = ("version", "model_name", "file_size", "chunk_size", "algorithm", "chunk_hashes", "created_at")


@dataclass(frozen=True)
class Manifest:
    model_name: str
    file_size: int
    chunk_size: int
    chunk_hashes: list[str]
    created_at: str
    algorithm: str = "sha256"
    version: int = MANIFEST_VERSION
    signature: str | None = field(default=None)

    @property
    def n_chunks(self) -> int:
        return len(self.chunk_hashes)

    def canonical_bytes(self) -> bytes:
        """Deterministic encoding of every field except the signature."""
        data = asdict(self)
        data.pop("signature")
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_manifest(path: str | os.PathLike, chunk_size: int = DEFAULT_CHUNK_SIZE,
                   model_name: str | None = None) -> Manifest:
    """Hash a model file and return an unsigned manifest.

    Raises ValueError for an empty file or a bad chunk size,
    FileNotFoundError if the file does not exist.
    """
    file_size = os.path.getsize(path)
    if file_size == 0:
        raise ValueError("model file is empty")
    hashes = hash_chunks(path, chunk_size)
    assert len(hashes) == chunk_count(file_size, chunk_size)
    return Manifest(
        model_name=model_name or os.path.basename(os.fspath(path)),
        file_size=file_size,
        chunk_size=chunk_size,
        chunk_hashes=hashes,
        created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("HMAC key must be at least 16 bytes")


def compute_signature(manifest: Manifest, key: bytes) -> str:
    _check_key(key)
    return hmac.new(bytes(key), manifest.canonical_bytes(), hashlib.sha256).hexdigest()


def sign_manifest(manifest: Manifest, key: bytes) -> Manifest:
    """Return a copy of the manifest with its HMAC-SHA256 signature set."""
    return replace(manifest, signature=compute_signature(manifest, key))


def verify_signature(manifest: Manifest, key: bytes) -> bool:
    if not manifest.signature:
        return False
    expected = compute_signature(manifest, key)
    return hmac.compare_digest(expected, manifest.signature)


def require_valid_signature(manifest: Manifest, key: bytes) -> None:
    """Raise ManifestSignatureError unless the signature is present and valid."""
    if not manifest.signature:
        raise ManifestSignatureError("manifest is not signed")
    if not verify_signature(manifest, key):
        raise ManifestSignatureError("manifest signature does not match")


def save_manifest(manifest: Manifest, path: str | os.PathLike) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(asdict(manifest), fh, indent=2, sort_keys=True)
        fh.write("\n")


def manifest_from_dict(data: dict) -> Manifest:
    if not isinstance(data, dict):
        raise ManifestFormatError("manifest must be a JSON object")
    missing = [name for name in REQUIRED_FIELDS if name not in data]
    if missing:
        raise ManifestFormatError(f"manifest is missing fields: {', '.join(missing)}")
    if data["version"] != MANIFEST_VERSION:
        raise ManifestFormatError(f"unsupported manifest version {data['version']!r}")
    if data["algorithm"] != "sha256":
        raise ManifestFormatError(f"unsupported hash algorithm {data['algorithm']!r}")
    try:
        file_size = int(data["file_size"])
        chunk_size = int(data["chunk_size"])
    except (TypeError, ValueError) as exc:
        raise ManifestFormatError("file_size and chunk_size must be integers") from exc
    hashes = data["chunk_hashes"]
    if not isinstance(hashes, list) or not all(isinstance(h, str) and len(h) == 64 for h in hashes):
        raise ManifestFormatError("chunk_hashes must be a list of 64-character hex strings")
    if file_size < 1 or chunk_size < 1 or len(hashes) != chunk_count(file_size, chunk_size):
        raise ManifestFormatError("chunk_hashes length does not match file_size / chunk_size")
    return Manifest(
        model_name=str(data["model_name"]),
        file_size=file_size,
        chunk_size=chunk_size,
        chunk_hashes=list(hashes),
        created_at=str(data["created_at"]),
        algorithm=data["algorithm"],
        version=data["version"],
        signature=data.get("signature"),
    )


def load_manifest(path: str | os.PathLike) -> Manifest:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ManifestFormatError(f"manifest is not valid JSON: {exc}") from exc
    return manifest_from_dict(data)
````

### File: `modelseal/verifier.py`

````python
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
````

### File: `modelseal/spotcheck.py`

````python
"""Component 4 (Week 2, EXPERIMENTAL): budgeted spot-check verification.

NOT IMPLEMENTED in the Week 1 prototype on purpose. This file only fixes
the public interface. The implementation is produced by the AI assistant
in Experiment A (minimal context) and Experiment B (extended context);
see experiment/task_spec.md for the full specification.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from .manifest import Manifest


@dataclass
class SpotCheckReport:
    status: str                      # "OK" | "TAMPERED" | "MANIFEST_INVALID"
    checked_chunks: list[int] = field(default_factory=list)
    mismatched_chunks: list[int] = field(default_factory=list)
    bytes_read: int = 0
    detection_probability: float = 0.0
    elapsed_ms: float = 0.0
    reason: str = ""


def detection_probability(n: int, m: int, k: int) -> float:
    raise NotImplementedError("Week 2 experimental functionality")


def required_sample_size(n: int, m: int, target: float) -> int:
    raise NotImplementedError("Week 2 experimental functionality")


def chunks_for_budget(manifest: Manifest, budget_bytes: int) -> int:
    raise NotImplementedError("Week 2 experimental functionality")


def select_chunks(n: int, k: int, seed: int) -> list[int]:
    raise NotImplementedError("Week 2 experimental functionality")


def spot_check(path: str | os.PathLike, manifest: Manifest, key: bytes, *,
               k: int | None = None, budget_bytes: int | None = None, seed: int = 0) -> SpotCheckReport:
    raise NotImplementedError("Week 2 experimental functionality")
````

### File: `tests/conftest.py`

````python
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
````

### File: `tests/dev/test_spotcheck_dev.py`

````python
"""Development tests for the Week 2 spot check (shared with the AI in Experiment B).

Expected values were fixed in advance from the formulas in
experiment/task_spec.md:
    P(n, m, k) = 1 - C(n-m, k) / C(n, k)
    1 - C(95, 20) / C(100, 20) = 0.68069...
    smallest k with P(1000, 10, k) >= 0.95 is 258 (P(257) = 0.94952, P(258) = 0.95020)

Categories: DEV-T1/T2 typical, DEV-B1/B2 boundary, DEV-I1/I2 invalid input.
These tests fail on the Week 1 prototype (NotImplementedError) by design.
"""

import random

import pytest

from modelseal.manifest import build_manifest, sign_manifest
from modelseal.spotcheck import (detection_probability, required_sample_size,
                                 select_chunks, spot_check)


@pytest.fixture
def signed(model_file, key):
    return sign_manifest(build_manifest(model_file, 1024), key)


# DEV-T1 (typical): the probability formula and the minimal sample size
def test_dev_t1_probability_and_sample_size():
    assert detection_probability(100, 5, 20) == pytest.approx(0.68069, abs=1e-4)
    assert required_sample_size(1000, 10, 0.95) == 258


# DEV-T2 (typical): spot check of an untouched file with k = 4, seed = 1
def test_dev_t2_clean_file_spot_check(model_file, signed, key):
    report = spot_check(model_file, signed, key, k=4, seed=1)
    assert report.status == "OK"
    assert report.checked_chunks == sorted(random.Random(1).sample(range(10), 4)) == [0, 1, 2, 4]
    assert report.mismatched_chunks == []
    assert report.bytes_read == 4 * 1024
    assert report.detection_probability == pytest.approx(0.4)


# DEV-B1 (boundary): limits of the probability function
def test_dev_b1_probability_limits():
    assert detection_probability(10, 3, 8) == 1.0    # k > n - m: a tampered chunk is always sampled
    assert detection_probability(10, 0, 10) == 0.0   # nothing tampered
    assert detection_probability(10, 3, 0) == 0.0    # nothing sampled
    assert select_chunks(10, 10, 7) == list(range(10))


# DEV-B2 (boundary): budget smaller than one chunk -> nothing checked
def test_dev_b2_budget_below_one_chunk(model_file, signed, key):
    report = spot_check(model_file, signed, key, budget_bytes=1023, seed=0)
    assert report.status == "INCONCLUSIVE"
    assert report.checked_chunks == []
    assert report.bytes_read == 0
    assert report.detection_probability == 0.0


# DEV-I1 (invalid): impossible parameters for the sample size
def test_dev_i1_invalid_sample_size_arguments():
    with pytest.raises(ValueError):
        required_sample_size(10, 0, 0.9)     # m = 0: target can never be reached
    with pytest.raises(ValueError):
        required_sample_size(10, 2, 1.5)     # target outside (0, 1]


# DEV-I2 (invalid): k and budget_bytes are mutually exclusive and one is required
def test_dev_i2_k_and_budget_exclusive(model_file, signed, key):
    with pytest.raises(ValueError):
        spot_check(model_file, signed, key, k=2, budget_bytes=4096)
    with pytest.raises(ValueError):
        spot_check(model_file, signed, key)
````
