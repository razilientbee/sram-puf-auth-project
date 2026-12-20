
import json
from pathlib import Path

import pytest

from puf_auth.device.credential_store import DeviceCredentialStore
from puf_auth.device.credentials import CredentialVersion
from puf_auth.protocol_common.storage import StorageError


def make_credentials(counter: int = 0) -> CredentialVersion:
    return CredentialVersion(
        eid_d=bytes([counter + 1]) * 16,
        eid_v=bytes([counter + 11]) * 16,
        counter=counter,
    )


def test_initialization_persists_active_credentials(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()

    store = DeviceCredentialStore(path, initial_credentials=initial)

    assert store.active == initial
    assert store.pending is None
    assert path.exists()


def test_existing_file_rejects_initial_credentials(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()

    DeviceCredentialStore(path, initial_credentials=initial)

    with pytest.raises(ValueError):
        DeviceCredentialStore(path, initial_credentials=initial)


def test_existing_file_loads_active_credentials(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()

    DeviceCredentialStore(path, initial_credentials=initial)
    restored = DeviceCredentialStore(path)

    assert restored.active == initial
    assert restored.pending is None


def test_stage_pending_persists_without_changing_active(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()
    pending = make_credentials(1)

    store = DeviceCredentialStore(path, initial_credentials=initial)
    store.stage_pending(pending)

    assert store.active == initial
    assert store.pending == pending
    assert store.has_pending


def test_pending_credentials_survive_restart(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()
    pending = make_credentials(1)

    store = DeviceCredentialStore(path, initial_credentials=initial)
    store.stage_pending(pending)

    restored = DeviceCredentialStore(path)

    assert restored.active == initial
    assert restored.pending == pending
    assert restored.has_pending


def test_commit_pending_persists_new_active_credentials(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()
    pending = make_credentials(1)

    store = DeviceCredentialStore(path, initial_credentials=initial)
    store.stage_pending(pending)

    committed = store.commit_pending()

    assert committed == pending
    assert store.active == pending
    assert store.pending is None

    restored = DeviceCredentialStore(path)

    assert restored.active == pending
    assert restored.pending is None


def test_discard_pending_preserves_active_credentials(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()
    pending = make_credentials(1)

    store = DeviceCredentialStore(path, initial_credentials=initial)
    store.stage_pending(pending)
    store.discard_pending()

    assert store.active == initial
    assert store.pending is None

    restored = DeviceCredentialStore(path)

    assert restored.active == initial
    assert restored.pending is None


def test_commit_without_pending_raises(
    tmp_path: Path,
) -> None:
    store = DeviceCredentialStore(
        tmp_path / "device.json",
        initial_credentials=make_credentials(),
    )

    with pytest.raises(RuntimeError):
        store.commit_pending()


def test_discard_without_pending_raises(
    tmp_path: Path,
) -> None:
    store = DeviceCredentialStore(
        tmp_path / "device.json",
        initial_credentials=make_credentials(),
    )

    with pytest.raises(RuntimeError):
        store.discard_pending()


def test_invalid_schema_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "device.json"
    path.write_text(
        json.dumps({
            "schema_version": 99,
            "active": None,
            "pending": None,
        }),
        encoding="utf-8",
    )

    with pytest.raises(StorageError):
        DeviceCredentialStore(path)


def test_invalid_credential_fields_are_rejected(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    path.write_text(
        json.dumps({
            "schema_version": 1,
            "active": {
                "eid_d": "invalid",
                "eid_v": "00" * 16,
                "counter": 0,
            },
            "pending": None,
        }),
        encoding="utf-8",
    )

    with pytest.raises(StorageError):
        DeviceCredentialStore(path)


def test_pending_counter_must_follow_active_counter(
    tmp_path: Path,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()

    DeviceCredentialStore(path, initial_credentials=initial)

    data = {
        "schema_version": 1,
        "active": {
            "eid_d": initial.eid_d.hex(),
            "eid_v": initial.eid_v.hex(),
            "counter": 0,
        },
        "pending": {
            "eid_d": make_credentials(2).eid_d.hex(),
            "eid_v": make_credentials(2).eid_v.hex(),
            "counter": 2,
        },
    }

    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(StorageError):
        DeviceCredentialStore(path)


def test_failed_write_does_not_advance_memory_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "device.json"
    initial = make_credentials()
    pending = make_credentials(1)

    store = DeviceCredentialStore(path, initial_credentials=initial)

    def fail_write(*args: object, **kwargs: object) -> None:
        raise StorageError("Simulated write failure")

    monkeypatch.setattr(
        "puf_auth.device.credential_store.atomic_write_json",
        fail_write,
    )

    with pytest.raises(StorageError):
        store.stage_pending(pending)

    assert store.active == initial
    assert store.pending is None

    restored = DeviceCredentialStore(path)
    assert restored.active == initial
    assert restored.pending is None
