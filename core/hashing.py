"""SHA-256 cryptographic hashing engine for FIMS."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import os
from typing import Optional

import config


@dataclass(frozen=True)
class FileHashResult:
    """Result of hashing and inspecting a single file."""

    file_path: str
    file_name: str
    sha256_hash: Optional[str]
    file_size: int
    last_modified: Optional[str]
    hash_generated_at: str
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.sha256_hash is not None


def calculate_sha256(file_path: str, chunk_size: int = config.CHUNK_SIZE) -> str:
    """Calculate SHA-256 hex digest using streaming binary reads."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(chunk_size), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def inspect_file(file_path: str, max_size_bytes: int = config.MAX_FILE_SIZE_BYTES) -> FileHashResult:
    """Safely inspect file metadata and compute SHA-256 without loading whole file into memory."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    abs_path = os.path.abspath(file_path)
    file_name = os.path.basename(abs_path)

    try:
        if os.path.islink(abs_path):
            return FileHashResult(
                file_path=abs_path,
                file_name=file_name,
                sha256_hash=None,
                file_size=0,
                last_modified=None,
                hash_generated_at=now_str,
                error="Symbolic link skipped for security",
            )

        stat_info = os.stat(abs_path)
        file_size = stat_info.st_size
        last_modified = datetime.fromtimestamp(stat_info.st_mtime).strftime("%Y-%m-%d %H:%M:%S")

        if file_size > max_size_bytes:
            return FileHashResult(
                file_path=abs_path,
                file_name=file_name,
                sha256_hash=None,
                file_size=file_size,
                last_modified=last_modified,
                hash_generated_at=now_str,
                error=f"File exceeds configured size limit ({max_size_bytes} bytes)",
            )

        digest = calculate_sha256(abs_path)
        return FileHashResult(
            file_path=abs_path,
            file_name=file_name,
            sha256_hash=digest,
            file_size=file_size,
            last_modified=last_modified,
            hash_generated_at=now_str,
            error=None,
        )
    except FileNotFoundError:
        return FileHashResult(
            file_path=abs_path,
            file_name=file_name,
            sha256_hash=None,
            file_size=0,
            last_modified=None,
            hash_generated_at=now_str,
            error="File not found or deleted during scan",
        )
    except PermissionError:
        return FileHashResult(
            file_path=abs_path,
            file_name=file_name,
            sha256_hash=None,
            file_size=0,
            last_modified=None,
            hash_generated_at=now_str,
            error="Permission denied reading file",
        )
    except IsADirectoryError:
        return FileHashResult(
            file_path=abs_path,
            file_name=file_name,
            sha256_hash=None,
            file_size=0,
            last_modified=None,
            hash_generated_at=now_str,
            error="Path is a directory, not a regular file",
        )
    except OSError as exc:
        return FileHashResult(
            file_path=abs_path,
            file_name=file_name,
            sha256_hash=None,
            file_size=0,
            last_modified=None,
            hash_generated_at=now_str,
            error=f"OS/IO error (file may be locked): {exc.strerror or str(exc)}",
        )
