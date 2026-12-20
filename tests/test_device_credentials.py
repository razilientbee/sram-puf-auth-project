
import pytest

from puf_auth.device.credentials import (
    MAX_COUNTER,
    CredentialVersion,
    DeviceCredentialState,
)


@pytest.fixture
def initial_credentials():
    return CredentialVersion(
        eid_d=b"\x01" * 16,
        eid_v=b"\x02" * 16,
        counter=0,
    )


@pytest.fixture
def pending_credentials():
    return CredentialVersion(
        eid_d=b"\x03" * 16,
        eid_v=b"\x04" * 16,
        counter=1,
    )


def test_initial_active_credentials(initial_credentials):
    state = DeviceCredentialState(initial_credentials)

    assert state.active == initial_credentials
    assert state.pending is None
    assert state.has_pending is False


def test_stage_pending_preserves_active_credentials(
    initial_credentials,
    pending_credentials,
):
    state = DeviceCredentialState(initial_credentials)

    state.stage_pending(pending_credentials)

    assert state.active == initial_credentials
    assert state.pending == pending_credentials
    assert state.has_pending is True


def test_commit_pending_replaces_active_credentials(
    initial_credentials,
    pending_credentials,
):
    state = DeviceCredentialState(initial_credentials)
    state.stage_pending(pending_credentials)

    committed = state.commit_pending()

    assert committed == pending_credentials
    assert state.active == pending_credentials
    assert state.pending is None
    assert state.has_pending is False


def test_discard_pending_preserves_active_credentials(
    initial_credentials,
    pending_credentials,
):
    state = DeviceCredentialState(initial_credentials)
    state.stage_pending(pending_credentials)

    state.discard_pending()

    assert state.active == initial_credentials
    assert state.pending is None


def test_rejects_second_pending_update(
    initial_credentials,
    pending_credentials,
):
    state = DeviceCredentialState(initial_credentials)
    state.stage_pending(pending_credentials)

    another = CredentialVersion(
        eid_d=b"\x05" * 16,
        eid_v=b"\x06" * 16,
        counter=2,
    )

    with pytest.raises(RuntimeError, match="already pending"):
        state.stage_pending(another)


def test_rejects_incorrect_pending_counter(initial_credentials):
    state = DeviceCredentialState(initial_credentials)

    invalid = CredentialVersion(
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
    initial_credentials,
    eid_d,
    eid_v,
):
    state = DeviceCredentialState(initial_credentials)

    invalid = CredentialVersion(
        eid_d=eid_d,
        eid_v=eid_v,
        counter=1,
    )

    with pytest.raises(ValueError):
        state.stage_pending(invalid)


def test_rejects_invalid_credential_lengths():
    with pytest.raises(ValueError, match="eid_d"):
        CredentialVersion(
            eid_d=b"\x01" * 15,
            eid_v=b"\x02" * 16,
            counter=0,
        )

    with pytest.raises(ValueError, match="eid_v"):
        CredentialVersion(
            eid_d=b"\x01" * 16,
            eid_v=b"\x02" * 15,
            counter=0,
        )


@pytest.mark.parametrize("counter", [-1, MAX_COUNTER + 1])
def test_rejects_counter_out_of_range(counter):
    with pytest.raises(ValueError, match="unsigned 64-bit"):
        CredentialVersion(
            eid_d=b"\x01" * 16,
            eid_v=b"\x02" * 16,
            counter=counter,
        )


def test_rejects_counter_boolean():
    with pytest.raises(TypeError, match="counter"):
        CredentialVersion(
            eid_d=b"\x01" * 16,
            eid_v=b"\x02" * 16,
            counter=True,
        )


def test_rejects_commit_without_pending(initial_credentials):
    state = DeviceCredentialState(initial_credentials)

    with pytest.raises(RuntimeError, match="No pending"):
        state.commit_pending()


def test_rejects_discard_without_pending(initial_credentials):
    state = DeviceCredentialState(initial_credentials)

    with pytest.raises(RuntimeError, match="No pending"):
        state.discard_pending()


def test_rejects_counter_exhaustion():
    active = CredentialVersion(
        eid_d=b"\x01" * 16,
        eid_v=b"\x02" * 16,
        counter=MAX_COUNTER,
    )
    state = DeviceCredentialState(active)

    pending = CredentialVersion(
        eid_d=b"\x03" * 16,
        eid_v=b"\x04" * 16,
        counter=MAX_COUNTER,
    )

    with pytest.raises(OverflowError, match="exhausted"):
        state.stage_pending(pending)
