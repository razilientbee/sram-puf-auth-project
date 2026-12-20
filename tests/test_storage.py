
import json
import os
from pathlib import Path

import pytest

from puf_auth.protocol_common.storage import (
    StorageError,
    atomic_write_json,
    load_json,
)


def test_json_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "credentials.json"
    data = {
        "version": 1,
        "active": {
            "eid_d": "00112233445566778899aabbccddeeff",
            "counter": 0,
        },
    }

    atomic_write_json(path, data)

    assert load_json(path) == data


def test_load_missing_file_raises(tmp_path: Path) -> None:
    path = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):
        load_json(path)


def test_load_malformed_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "malformed.json"
    path.write_text("{invalid json", encoding="utf-8")

    with pytest.raises(StorageError):
        load_json(path)


def test_load_non_object_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "list.json"
    path.write_text(json.dumps([1, 2, 3]), encoding="utf-8")

    with pytest.raises(StorageError):
        load_json(path)


def test_atomic_write_replaces_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "credentials.json"

    atomic_write_json(path, {"version": 1})
    atomic_write_json(path, {"version": 2})

    assert load_json(path) == {"version": 2}


def test_atomic_write_sets_restrictive_permissions(
    tmp_path: Path,
) -> None:
    path = tmp_path / "credentials.json"

    atomic_write_json(path, {"version": 1})

    permissions = os.stat(path).st_mode & 0o777

    assert permissions == 0o600


def test_atomic_write_rejects_non_dictionary(tmp_path: Path) -> None:
    path = tmp_path / "credentials.json"

    with pytest.raises(TypeError):
        atomic_write_json(path, [1, 2, 3])  # type: ignore[arg-type]


def test_atomic_write_requires_existing_directory(
    tmp_path: Path,
) -> None:
    path = tmp_path / "missing" / "credentials.json"

    with pytest.raises(StorageError):
        atomic_write_json(path, {"version": 1})
