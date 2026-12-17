# Task 1. Requirements definition

Project: **ModelSeal**, integrity verification for deployed ML model files.
Related thesis topic: *Real-Time Integrity Verification Mechanism for Deployed Machine Learning Models*.

## 1. Research problem

A deployed model is a file of weights. If an attacker changes some bytes in
that file after deployment, the service keeps answering and nobody notices
until predictions go wrong. A full SHA-256 of the file is a reliable check,
but its cost grows with model size: re-hashing a 7 GB model before each load
or on a schedule adds seconds of latency and constant disk I/O. The practical
question is how much of the file must be checked to catch tampering with a
known probability, and how to do that check within a fixed byte budget.

## 2. Development objective

Build a Python tool that (a) creates a signed manifest of chunk hashes for a
model file and verifies the whole file against it (Week 1), and (b) performs
a budgeted random spot check that reports the probability of detecting a
tampered chunk (Week 2, experimental part produced by the AI assistant under
two context conditions).

## 3. Input and output data

| | Description |
|---|---|
| Input | Model file (any binary format, 1 byte or more); secret key, 16+ bytes, from `MODELSEAL_KEY`; chunk size in bytes (default 1 MiB); for the spot check: `k` chunks or a byte budget, and a seed |
| Intermediate | Manifest JSON (version, model_name, file_size, chunk_size, algorithm, chunk_hashes, created_at, signature) |
| Output | Report: status (`OK`, `TAMPERED`, `MANIFEST_INVALID`, and in Week 2 `INCONCLUSIVE`), checked and mismatched chunk indices, bytes read, elapsed time, detection probability (Week 2), reason; CLI exit code 0/1/2/3 |

## 4. Initial functionality (Week 1)

1. Split a file into fixed-size chunks and compute SHA-256 per chunk.
2. Build a manifest and sign it with HMAC-SHA256 over a canonical JSON form.
3. Save and load manifests, rejecting malformed ones.
4. Full verification: signature, then file size, then every chunk; list changed chunks.
5. CLI `build` / `verify` with exit codes; key only from the environment.

## 5. Experimental functionality (Week 2)

Budgeted spot check (`modelseal/spotcheck.py`), specified in
`experiment/task_spec.md`:
detection probability `P(n, m, k) = 1 - C(n-m, k) / C(n, k)`, minimal sample
size for a target probability, chunks that fit a byte budget, reproducible
chunk selection, and the spot check itself.

## 6. Technologies and constraints

- Python 3.11+, standard library only for the package; pytest; matplotlib for the chart.
- Git for every stage; the Week 1 commit must not contain the spot-check implementation.
- AI assistant: Claude (claude.ai / Claude Code); the same model for Experiments A and B, see `docs/experiment_protocol.md`.
- Runs on Windows, macOS and Linux; no network access needed.
- Security constraints: the key never appears in output or on the command line; signature comparison is constant-time (`hmac.compare_digest`).

## 7. Acceptance criteria

> **To be written by the student, independently, before any AI interaction
> on the experimental part.** At least 8, each one checkable on its own
> (by a test, a command, or a measurement). Record the date you wrote them.
> Cover both the Week 1 prototype and the Week 2 spot check.

Written on: 17.12.2026

| ID | Acceptance criterion | How it is checked |
|---|---|---|
| AC-1 | If the model file is unchanged, verify reports OK | demo, step 3 |
| AC-2 | If bytes inside a chunk are changed, verify reports TAMPERED and the chunk number | tamper.py + verify |
| AC-3 | If the file is truncated, verify reports TAMPERED | cut the file, run verify |
| AC-4 | If extra data is appended, verify reports TAMPERED | append bytes, run verify |
| AC-5 | If two chunks are swapped, verify reports TAMPERED | swap chunks, run verify |
| AC-6 | If the manifest is edited, verify reports the manifest is invalid, never OK | edit JSON, run verify |
| AC-7 | With a wrong key, verify reports the manifest is invalid, never OK | change MODELSEAL_KEY |
| AC-8 | Moving the file to another folder without changing it still gives OK | copy file, run verify |
| AC-9 | If a tampered chunk is in the sample, spot check reports TAMPERED | eval test |
| AC-10 | If all chunks are checked and at least one is tampered, detection probability is 100% | eval test |

## 8. Test cases

### 8.1 Development tests (may be shown to the AI) - `tests/dev/test_spotcheck_dev.py`

Fixture: 10 000-byte file, chunk size 1024 (10 chunks, last 784 bytes), signed manifest.

| ID | Category | Input | Expected result |
|---|---|---|---|
| DEV-T1 | Typical | `detection_probability(100, 5, 20)`; `required_sample_size(1000, 10, 0.95)` | 0.68069 (±1e-4); 258 |
| DEV-T2 | Typical | `spot_check(clean file, k=4, seed=1)` | `OK`, checked `[0, 1, 2, 4]`, no mismatches, 4096 bytes read, P = 0.4 |
| DEV-B1 | Boundary | `P(10,3,8)`, `P(10,0,10)`, `P(10,3,0)`, `select_chunks(10,10,7)` | 1.0, 0.0, 0.0, `[0..9]` |
| DEV-B2 | Boundary | `spot_check(budget_bytes=1023)` (less than one chunk) | `INCONCLUSIVE`, nothing checked, 0 bytes, P = 0.0 |
| DEV-I1 | Invalid | `required_sample_size(10, 0, 0.9)`; `required_sample_size(10, 2, 1.5)` | `ValueError` both |
| DEV-I2 | Invalid | `spot_check` with both `k` and `budget_bytes`; with neither | `ValueError` both |

The Week 1 prototype also has 10 tests in `tests/prototype/` (clean file,
tampered chunk localisation, truncated file, unsigned and edited manifest,
empty file, bad chunk size, malformed JSON, CLI exit codes).

### 8.2 Evaluation tests (never shown to the AI) - `eval_tests/`

> **To be written by the student** before the experiment, with expected
> results fixed in advance. Different from the development tests.
> The table below goes into the report after the experiment.

| ID | Category | Input | Expected result |
|---|---|---|---|
| EVAL-T1 | Typical | | |
| EVAL-T2 | Typical | | |
| EVAL-B1 | Boundary | | |
| EVAL-B2 | Boundary | | |
| EVAL-I1 | Invalid | | |
| EVAL-I2 | Invalid | | |
