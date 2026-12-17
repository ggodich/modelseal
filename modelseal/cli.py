"""Command line interface.

    python -m modelseal build  MODEL -o MANIFEST [--chunk-size N] [--name NAME]
    python -m modelseal verify MODEL MANIFEST

The HMAC key is read from the environment variable MODELSEAL_KEY
(at least 16 characters). It is never accepted on the command line so it
does not end up in shell history.

Exit codes: 0 = OK, 1 = TAMPERED, 2 = MANIFEST_INVALID, 3 = usage / input error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict

from .chunker import DEFAULT_CHUNK_SIZE
from .errors import ModelSealError
from .manifest import build_manifest, load_manifest, save_manifest, sign_manifest
from .verifier import STATUS_MANIFEST_INVALID, STATUS_OK, STATUS_TAMPERED, verify_full

EXIT_CODES = {STATUS_OK: 0, STATUS_TAMPERED: 1, STATUS_MANIFEST_INVALID: 2}
EXIT_USAGE = 3
KEY_ENV = "MODELSEAL_KEY"


def _key_from_env() -> bytes:
    value = os.environ.get(KEY_ENV, "")
    if len(value) < 16:
        raise ValueError(f"set {KEY_ENV} to a secret of at least 16 characters")
    return value.encode("utf-8")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="modelseal", description="Integrity verification for ML model files")
    sub = p.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="hash a model file and write a signed manifest")
    b.add_argument("model")
    b.add_argument("-o", "--output", required=True)
    b.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    b.add_argument("--name", default=None)

    v = sub.add_parser("verify", help="fully verify a model file against a signed manifest")
    v.add_argument("model")
    v.add_argument("manifest")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        key = _key_from_env()
        if args.command == "build":
            manifest = sign_manifest(build_manifest(args.model, args.chunk_size, args.name), key)
            save_manifest(manifest, args.output)
            print(json.dumps({"manifest": args.output, "chunks": manifest.n_chunks,
                              "file_size": manifest.file_size}))
            return 0
        report = verify_full(args.model, load_manifest(args.manifest), key)
        print(json.dumps(asdict(report)))
        return EXIT_CODES[report.status]
    except (ModelSealError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
