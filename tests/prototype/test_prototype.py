"""Tests for the Week 1 prototype (chunker, manifest, verifier, CLI)."""

import json

import pytest

from modelseal.chunker import chunk_count, hash_chunks, read_chunk
from modelseal.errors import ManifestFormatError
from modelseal.manifest import (build_manifest, load_manifest, save_manifest,
                                sign_manifest, verify_signature)
from modelseal.verifier import verify_full
from modelseal import cli
from tests.conftest import flip


def test_chunk_count_and_short_last_chunk(model_file):
    assert chunk_count(10_000, 1024) == 10
    hashes = hash_chunks(model_file, 1024)
    assert len(hashes) == 10
    assert len(read_chunk(model_file, 9, 1024)) == 10_000 - 9 * 1024


def test_read_chunk_out_of_range(model_file):
    with pytest.raises(IndexError):
        read_chunk(model_file, 10, 1024)


def test_signed_manifest_roundtrip(model_file, key, tmp_path):
    m = sign_manifest(build_manifest(model_file, 1024), key)
    out = tmp_path / "m.json"
    save_manifest(m, out)
    loaded = load_manifest(out)
    assert loaded == m
    assert verify_signature(loaded, key)
    assert not verify_signature(loaded, b"another-key-0123456789")


def test_full_verify_clean_file(model_file, key):
    m = sign_manifest(build_manifest(model_file, 1024), key)
    r = verify_full(model_file, m, key)
    assert r.status == "OK" and r.chunks_checked == 10 and r.bytes_read == 10_000


def test_full_verify_localises_tampered_chunk(model_file, key):
    m = sign_manifest(build_manifest(model_file, 1024), key)
    flip(model_file, 3 * 1024 + 5)
    flip(model_file, 9_999)
    r = verify_full(model_file, m, key)
    assert r.status == "TAMPERED"
    assert r.mismatched_chunks == [3, 9]


def test_truncated_file_is_tampered(model_file, key):
    m = sign_manifest(build_manifest(model_file, 1024), key)
    model_file.write_bytes(model_file.read_bytes()[:-1])
    assert verify_full(model_file, m, key).status == "TAMPERED"


def test_unsigned_or_edited_manifest_rejected(model_file, key, tmp_path):
    m = build_manifest(model_file, 1024)
    assert verify_full(model_file, m, key).status == "MANIFEST_INVALID"
    signed = sign_manifest(m, key)
    out = tmp_path / "m.json"
    save_manifest(signed, out)
    data = json.loads(out.read_text())
    data["chunk_hashes"][0] = "0" * 64  # attacker rewrites a hash
    out.write_text(json.dumps(data))
    assert verify_full(model_file, load_manifest(out), key).status == "MANIFEST_INVALID"


def test_empty_model_and_bad_chunk_size(tmp_path):
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    with pytest.raises(ValueError):
        build_manifest(empty, 1024)
    other = tmp_path / "x.bin"
    other.write_bytes(b"abc")
    with pytest.raises(ValueError):
        build_manifest(other, 0)


def test_malformed_manifest(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ManifestFormatError):
        load_manifest(bad)
    bad.write_text(json.dumps({"version": 1}))
    with pytest.raises(ManifestFormatError):
        load_manifest(bad)


def test_cli_exit_codes(model_file, tmp_path, monkeypatch, capsys):
    out = tmp_path / "m.json"
    monkeypatch.setenv("MODELSEAL_KEY", "cli-key-0123456789")
    assert cli.main(["build", str(model_file), "-o", str(out), "--chunk-size", "1024"]) == 0
    assert cli.main(["verify", str(model_file), str(out)]) == 0
    flip(model_file, 0)
    assert cli.main(["verify", str(model_file), str(out)]) == 1
    monkeypatch.setenv("MODELSEAL_KEY", "wrong-key-0123456789")
    assert cli.main(["verify", str(model_file), str(out)]) == 2
    monkeypatch.setenv("MODELSEAL_KEY", "short")
    assert cli.main(["verify", str(model_file), str(out)]) == 3
