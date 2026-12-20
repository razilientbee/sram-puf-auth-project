
"""Shared JSON persistence utilities for credential storage."""

import json
import os
import tempfile
from pathlib import Path
from typing import Any


class StorageError(Exception):
    """Raised when persistent storage operations fail."""


def load_json(path: str | Path) -> dict[str, Any]:
    """Load a JSON object from disk."""

    file_path = Path(path)

    try:
        with file_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

    except FileNotFoundError:
        raise

    except (OSError, json.JSONDecodeError) as exc:
        raise StorageError(
            f"Unable to load JSON storage file: {file_path}"
        ) from exc

    if not isinstance(data, dict):
        raise StorageError("Storage root must be a JSON object")

    return data


def atomic_write_json(
    path: str | Path,
    data: dict[str, Any],
) -> None:
    """Atomically replace a JSON storage file."""

    if not isinstance(data, dict):
        raise TypeError("data must be a dictionary")

    file_path = Path(path)
    parent = file_path.parent

    if not parent.exists():
        raise StorageError(
            f"Storage directory does not exist: {parent}"
        )

    temporary_path: Path | None = None

    try:
        serialized = json.dumps(
            data,
            indent=2,
            sort_keys=True,
        ) + "\n"

        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{file_path.name}.",
            suffix=".tmp",
            dir=parent,
        )

        temporary_path = Path(temporary_name)

        with os.fdopen(
            file_descriptor,
            "w",
            encoding="utf-8",
        ) as file:
            os.chmod(temporary_path, 0o600)
            file.write(serialized)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary_path, file_path)
        temporary_path = None

        # Persist the directory entry update where supported.
        directory_fd = os.open(parent, os.O_RDONLY)

        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    except (OSError, TypeError, ValueError) as exc:
        raise StorageError(
            f"Unable to write JSON storage file: {file_path}"
        ) from exc

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
