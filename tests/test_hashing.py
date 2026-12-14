"""Unit tests for the SHA-256 cryptographic hashing engine."""

import hashlib
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.hashing import calculate_sha256, inspect_file


def test_calculate_sha256_known_vector(tmp_path):
    sample = tmp_path / "hello.txt"
    content = b"FIMS Information Security Lab"
    sample.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()
    assert calculate_sha256(str(sample)) == expected


def test_calculate_sha256_empty_file(tmp_path):
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")

    expected = hashlib.sha256(b"").hexdigest()
    assert calculate_sha256(str(empty)) == expected


def test_calculate_sha256_large_chunked_file(tmp_path):
    large = tmp_path / "large.bin"
    payload = os.urandom(200_000)  # > 3x 64KB chunk size
    large.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert calculate_sha256(str(large)) == expected


def test_inspect_file_missing_and_directory(tmp_path):
    missing = tmp_path / "does_not_exist.txt"
    res_missing = inspect_file(str(missing))
    assert not res_missing.ok
    assert res_missing.sha256_hash is None
    assert "not found" in res_missing.error.lower()

    res_dir = inspect_file(str(tmp_path))
    assert not res_dir.ok
    assert res_dir.error is not None
