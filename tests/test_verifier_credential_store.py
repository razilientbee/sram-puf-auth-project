
import json
from pathlib import Path

import pytest

from puf_auth.protocol_common.config import DEFAULT_PROTOCOL_CONFIG
from puf_auth.protocol_common.storage import StorageError
from puf_auth.verifier.credential_store import VerifierCredentialStore
from puf_auth.verifier.credentials import (
    VerifierCredentialVersion,
    VerifierDeviceRecord,
)


def make_credentials(
    device_number: int = 1,
    counter: int = 0,
) -> VerifierCredentialVersion:
    return VerifierCredentialVersion(
        eid_d=bytes([device_number + counter]) * 16,
        eid_v=bytes([device_number + counter + 20]) * 16,
        counter=counter,
    )


def make_record(
    device_number: int = 1,
) -> VerifierDeviceRecord:
    return VerifierDeviceRecord(
        active=make_credentials(device_number),
        reference_bits=tuple(
            index % 2
            for index in range(DEFAULT_PROTOCOL_CONFIG.n_puf)
        ),
    )


def test_initialization_creates_empty_database(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"

    store = VerifierCredentialStore(path)

    assert len(store) == 0
    assert path.exists()


def test_add_device_persists_record(tmp_path: Path) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()

    store = VerifierCredentialStore(path)
    store.add_device(record)

    assert len(store) == 1
    assert store.get_record(record.h_d) == record


def test_multiple_devices_are_supported(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    first = make_record(1)
    second = make_record(2)

    store = VerifierCredentialStore(path)
    store.add_device(first)
    store.add_device(second)

    assert len(store) == 2
    assert store.get_record(first.h_d) == first
    assert store.get_record(second.h_d) == second


def test_duplicate_device_is_rejected(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()

    store = VerifierCredentialStore(path)
    store.add_device(record)

    with pytest.raises(ValueError):
        store.add_device(record)


def test_records_survive_restart(tmp_path: Path) -> None:
    path = tmp_path / "verifier.json"
    first = make_record(1)
    second = make_record(2)

    store = VerifierCredentialStore(path)
    store.add_device(first)
    store.add_device(second)

    restored = VerifierCredentialStore(path)

    assert len(restored) == 2
    assert restored.get_record(first.h_d) == first
    assert restored.get_record(second.h_d) == second


def test_stage_pending_preserves_active_credentials(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()
    pending = make_credentials(1, 1)

    store = VerifierCredentialStore(path)
    store.add_device(record)
    store.stage_pending(record.h_d, pending)

    assert store.get_record(record.h_d) == record
    assert store.get_pending(record.h_d) == pending
    assert store.has_pending(record.h_d)


def test_pending_credentials_survive_restart(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()
    pending = make_credentials(1, 1)

    store = VerifierCredentialStore(path)
    store.add_device(record)
    store.stage_pending(record.h_d, pending)

    restored = VerifierCredentialStore(path)

    assert restored.get_record(record.h_d) == record
    assert restored.get_pending(record.h_d) == pending
    assert restored.has_pending(record.h_d)


def test_commit_pending_updates_lookup_index(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()
    pending = make_credentials(1, 1)

    store = VerifierCredentialStore(path)
    store.add_device(record)
    store.stage_pending(record.h_d, pending)

    committed = store.commit_pending(record.h_d)

    assert committed.active == pending
    assert committed.reference_bits == record.reference_bits
    assert committed.h_d != record.h_d
    assert len(store) == 1

    with pytest.raises(KeyError):
        store.get_record(record.h_d)

    assert store.get_record(committed.h_d) == committed
    assert not store.has_pending(committed.h_d)


def test_committed_credentials_survive_restart(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()
    pending = make_credentials(1, 1)

    store = VerifierCredentialStore(path)
    store.add_device(record)
    store.stage_pending(record.h_d, pending)

    committed = store.commit_pending(record.h_d)

    restored = VerifierCredentialStore(path)

    assert len(restored) == 1
    assert restored.get_record(committed.h_d) == committed
    assert not restored.has_pending(committed.h_d)


def test_discard_pending_preserves_active_record(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()
    pending = make_credentials(1, 1)

    store = VerifierCredentialStore(path)
    store.add_device(record)
    store.stage_pending(record.h_d, pending)
    store.discard_pending(record.h_d)

    assert store.get_record(record.h_d) == record
    assert store.get_pending(record.h_d) is None
    assert not store.has_pending(record.h_d)

    restored = VerifierCredentialStore(path)
    assert restored.get_record(record.h_d) == record
    assert not restored.has_pending(record.h_d)


def test_missing_device_lookup_raises(
    tmp_path: Path,
) -> None:
    store = VerifierCredentialStore(tmp_path / "verifier.json")

    with pytest.raises(KeyError):
        store.get_record(bytes(32))


def test_invalid_h_d_is_rejected(
    tmp_path: Path,
) -> None:
    store = VerifierCredentialStore(tmp_path / "verifier.json")

    with pytest.raises(ValueError):
        store.get_record(b"short")


def test_database_with_wrong_puf_domain_is_rejected(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    path.write_text(
        json.dumps({
            "schema_version": 1,
            "n_puf": 1500,
            "devices": [],
        }),
        encoding="utf-8",
    )

    with pytest.raises(StorageError):
        VerifierCredentialStore(path)


def test_duplicate_device_identity_in_database_is_rejected(
    tmp_path: Path,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()

    entry = {
        "active": {
            "eid_d": record.active.eid_d.hex(),
            "eid_v": record.active.eid_v.hex(),
            "counter": record.active.counter,
        },
        "pending": None,
        "reference_bits": "".join(
            str(bit) for bit in record.reference_bits
        ),
    }

    path.write_text(
        json.dumps({
            "schema_version": 1,
            "n_puf": DEFAULT_PROTOCOL_CONFIG.n_puf,
            "devices": [entry, entry],
        }),
        encoding="utf-8",
    )

    with pytest.raises(StorageError):
        VerifierCredentialStore(path)


def test_failed_write_does_not_advance_memory_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "verifier.json"
    record = make_record()
    pending = make_credentials(1, 1)

    store = VerifierCredentialStore(path)
    store.add_device(record)

    def fail_write(*args: object, **kwargs: object) -> None:
        raise StorageError("Simulated write failure")

    monkeypatch.setattr(
        "puf_auth.verifier.credential_store.atomic_write_json",
        fail_write,
    )

    with pytest.raises(StorageError):
        store.stage_pending(record.h_d, pending)

    assert store.get_record(record.h_d) == record
    assert store.get_pending(record.h_d) is None

    restored = VerifierCredentialStore(path)
    assert restored.get_record(record.h_d) == record
    assert not restored.has_pending(record.h_d)
