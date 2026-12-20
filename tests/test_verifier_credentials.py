
import pytest
from hashlib import sha256

from puf_auth.verifier.credentials import (
    MAX_COUNTER,
    VerifierCredentialVersion,
    VerifierDeviceRecord,
    VerifierCredentialState,
)


@pytest.fixture
def initial_credentials():
    return VerifierCredentialVersion(
        eid_d=b"\x01" * 16,
        eid_v=b"\x02" * 16,
        counter=0,
    )


@pytest.fixture
def pending_credentials():
    return VerifierCredentialVersion(
        eid_d=b"\x03" * 16,
        eid_v=b"\x04" * 16,
        counter=1,
    )


@pytest.fixture
def reference_bits():
    return tuple(index % 2 for index in range(1511))


@pytest.fixture
def verifier_record(initial_credentials, reference_bits):
    return VerifierDeviceRecord(
        active=initial_credentials,
        reference_bits=reference_bits,
    )


def test_record_stores_active_credentials_and_reference(
    verifier_record,
    initial_credentials,
    reference_bits,
):
    assert verifier_record.active == initial_credentials
    assert verifier_record.reference_bits == reference_bits


def test_h_d_is_hash_of_active_device_pseudonym(verifier_record):
    assert verifier_record.h_d == sha256(b"\x01" * 16).digest()


def test_stage_pending_preserves_active_record(
    verifier_record,
    pending_credentials,
):
    state = VerifierCredentialState(verifier_record)

    state.stage_pending(pending_credentials)

    assert state.active == verifier_record.active
    assert state.record.reference_bits == verifier_record.reference_bits
    assert state.pending == pending_credentials
    assert state.has_pending is True


def test_commit_pending_updates_credentials_and_preserves_reference(
    verifier_record,
    pending_credentials,
):
    state = VerifierCredentialState(verifier_record)
    state.stage_pending(pending_credentials)

    updated_record = state.commit_pending()

    assert updated_record.active == pending_credentials
    assert updated_record.reference_bits == verifier_record.reference_bits
    assert state.pending is None
    assert state.has_pending is False


def test_discard_pending_preserves_active_record(
    verifier_record,
    pending_credentials,
):
    state = VerifierCredentialState(verifier_record)
    state.stage_pending(pending_credentials)

    state.discard_pending()

    assert state.active == verifier_record.active
    assert state.record.reference_bits == verifier_record.reference_bits
    assert state.pending is None


def test_rejects_second_pending_update(
    verifier_record,
    pending_credentials,
):
    state = VerifierCredentialState(verifier_record)
    state.stage_pending(pending_credentials)

    another = VerifierCredentialVersion(
        eid_d=b"\x05" * 16,
        eid_v=b"\x06" * 16,
        counter=2,
    )

    with pytest.raises(RuntimeError, match="already pending"):
        state.stage_pending(another)


def test_rejects_incorrect_pending_counter(verifier_record):
    state = VerifierCredentialState(verifier_record)

    invalid = VerifierCredentialVersion(
        eid_d=b"\x03" * 16,
        eid_v=b"\x04" * 16,
        counter=2,
    )

    with pytest.raises(ValueError, match="active counter plus one"):
        state.stage_pending(invalid)


@pytest.mark.parametrize(
    ("eid_d", "eid_v"),
    [
        (b"\x01" * 16, b"\x04" * 16),
        (b"\x03" * 16, b"\x02" * 16),
    ],
)
def test_rejects_unchanged_eid(
    verifier_record,
    eid_d,
    eid_v,
):
    state = VerifierCredentialState(verifier_record)

    invalid = VerifierCredentialVersion(
        eid_d=eid_d,
        eid_v=eid_v,
        counter=1,
    )

    with pytest.raises(ValueError):
        state.stage_pending(invalid)


def test_rejects_invalid_reference_length(initial_credentials):
    with pytest.raises(ValueError, match="exactly"):
        VerifierDeviceRecord(
            active=initial_credentials,
            reference_bits=(0, 1, 0),
        )


def test_rejects_invalid_reference_bits(initial_credentials):
    invalid_bits = (0,) * 1510 + (2,)

    with pytest.raises(ValueError, match="only integer bits"):
        VerifierDeviceRecord(
            active=initial_credentials,
            reference_bits=invalid_bits,
        )


def test_rejects_boolean_reference_bits(initial_credentials):
    invalid_bits = (0,) * 1510 + (True,)

    with pytest.raises(ValueError, match="only integer bits"):
        VerifierDeviceRecord(
            active=initial_credentials,
            reference_bits=invalid_bits,
        )


def test_rejects_list_instead_of_reference_tuple(initial_credentials):
    with pytest.raises(TypeError, match="must be a tuple"):
        VerifierDeviceRecord(
            active=initial_credentials,
            reference_bits=[0] * 1511,
        )


def test_rejects_counter_out_of_range():
    with pytest.raises(ValueError, match="unsigned 64-bit"):
        VerifierCredentialVersion(
            eid_d=b"\x01" * 16,
            eid_v=b"\x02" * 16,
            counter=MAX_COUNTER + 1,
        )


def test_rejects_commit_without_pending(verifier_record):
    state = VerifierCredentialState(verifier_record)

    with pytest.raises(RuntimeError, match="No pending"):
        state.commit_pending()


def test_rejects_discard_without_pending(verifier_record):
    state = VerifierCredentialState(verifier_record)

    with pytest.raises(RuntimeError, match="No pending"):
        state.discard_pending()


def test_rejects_counter_exhaustion(
    initial_credentials,
    reference_bits,
):
    active = VerifierCredentialVersion(
        eid_d=b"\x01" * 16,
        eid_v=b"\x02" * 16,
        counter=MAX_COUNTER,
    )
    record = VerifierDeviceRecord(
        active=active,
        reference_bits=reference_bits,
    )
    state = VerifierCredentialState(record)

    pending = VerifierCredentialVersion(
        eid_d=b"\x03" * 16,
        eid_v=b"\x04" * 16,
        counter=MAX_COUNTER,
    )

    with pytest.raises(OverflowError, match="exhausted"):
        state.stage_pending(pending)
