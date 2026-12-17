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
