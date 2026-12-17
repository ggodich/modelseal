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
