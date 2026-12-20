
import pytest

from puf_auth.device.credential_store import DeviceCredentialStore
from puf_auth.device.session import DeviceSession
from puf_auth.device.credentials import CredentialVersion
from puf_auth.protocol_common.config import ProtocolConfig
from puf_auth.protocol_common.states import DeviceState, VerifierState
from puf_auth.puf.provider import PufProvider
from puf_auth.verifier.credential_store import VerifierCredentialStore
from puf_auth.verifier.credentials import (
    VerifierCredentialVersion,
    VerifierDeviceRecord,
)
from puf_auth.verifier.session import VerifierSession


class DummyPufProvider(PufProvider):
    def _extract_response(self, challenge_indices):
        return bytes(32)


def test_device_session_initializes_in_auth_ready(tmp_path):
    config = ProtocolConfig()
    credentials = CredentialVersion(
        eid_d=bytes(range(16)),
        eid_v=bytes(range(16, 32)),
        counter=0,
    )
    store = DeviceCredentialStore(
        tmp_path / "device.json",
        initial_credentials=credentials,
        config=config,
    )

    session = DeviceSession(
        credential_store=store,
        puf_provider=DummyPufProvider(config),
        config=config,
    )

    assert session.state is DeviceState.AUTH_READY
    assert session.credential_store is store


def test_device_session_rejects_mismatched_provider_config(tmp_path):
    session_config = ProtocolConfig(n_puf=1511)
    provider_config = ProtocolConfig(n_puf=1600)

    store = DeviceCredentialStore(
        tmp_path / "device.json",
        initial_credentials=CredentialVersion(
            eid_d=bytes(range(16)),
            eid_v=bytes(range(16, 32)),
            counter=0,
        ),
        config=session_config,
    )

    with pytest.raises(ValueError):
        DeviceSession(
            credential_store=store,
            puf_provider=DummyPufProvider(provider_config),
            config=session_config,
        )


def test_device_session_clears_transient_material(tmp_path):
    config = ProtocolConfig()
    store = DeviceCredentialStore(
        tmp_path / "device.json",
        initial_credentials=CredentialVersion(
            eid_d=bytes(range(16)),
            eid_v=bytes(range(16, 32)),
            counter=0,
        ),
        config=config,
    )

    session = DeviceSession(
        credential_store=store,
        puf_provider=DummyPufProvider(config),
        config=config,
    )

    session.n_d = bytes(16)
    session.n_v = bytes(16)
    session.n_d2 = bytes(16)
    session.challenge_indices = tuple(range(256))
    session.a_v = bytes(32)
    session.puf_response = bytes(32)
    session.session_key = bytes(16)
    session.derived_eid_d = bytes(16)
    session.derived_eid_v = bytes(16)
    session.derived_counter = 1

    session.clear_transient_material()

    assert session.n_d is None
    assert session.n_v is None
    assert session.n_d2 is None
    assert session.challenge_indices is None
    assert session.a_v is None
    assert session.puf_response is None
    assert session.session_key is None
    assert session.derived_eid_d is None
    assert session.derived_eid_v is None
    assert session.derived_counter is None


def test_verifier_session_initializes_in_wait_auth_init(tmp_path):
    config = ProtocolConfig()
    active = VerifierCredentialVersion(
        eid_d=bytes(range(16)),
        eid_v=bytes(range(16, 32)),
        counter=0,
    )
    record = VerifierDeviceRecord(
        active=active,
        reference_bits=tuple(i % 2 for i in range(config.n_puf)),
        config=config,
    )
    store = VerifierCredentialStore(
        tmp_path / "verifier.json",
        config=config,
    )
    store.add_device(record)

    session = VerifierSession(
        credential_store=store,
        h_d=record.h_d,
        config=config,
    )

    assert session.state is VerifierState.WAIT_AUTH_INIT
    assert session.h_d == record.h_d
    assert session.credential_store is store


def test_verifier_session_rejects_unknown_device(tmp_path):
    config = ProtocolConfig()
    store = VerifierCredentialStore(
        tmp_path / "verifier.json",
        config=config,
    )

    with pytest.raises(KeyError):
        VerifierSession(
            credential_store=store,
            h_d=bytes(32),
            config=config,
        )


def test_verifier_session_clears_transient_material(tmp_path):
    config = ProtocolConfig()
    active = VerifierCredentialVersion(
        eid_d=bytes(range(16)),
        eid_v=bytes(range(16, 32)),
        counter=0,
    )
    record = VerifierDeviceRecord(
        active=active,
        reference_bits=tuple(i % 2 for i in range(config.n_puf)),
        config=config,
    )
    store = VerifierCredentialStore(
        tmp_path / "verifier.json",
        config=config,
    )
    store.add_device(record)

    session = VerifierSession(
        credential_store=store,
        h_d=record.h_d,
        config=config,
    )

    session.n_d = bytes(16)
    session.n_v = bytes(16)
    session.n_d2 = bytes(16)
    session.challenge_indices = tuple(range(256))
    session.a_v = bytes(32)
    session.puf_syndrome = bytes(9)
    session.reconciled_response = bytes(32)
    session.session_key = bytes(16)
    session.derived_eid_d = bytes(16)
    session.derived_eid_v = bytes(16)
    session.derived_counter = 1

    session.clear_transient_material()

    assert session.n_d is None
    assert session.n_v is None
    assert session.n_d2 is None
    assert session.challenge_indices is None
    assert session.a_v is None
    assert session.puf_syndrome is None
    assert session.reconciled_response is None
    assert session.session_key is None
    assert session.derived_eid_d is None
    assert session.derived_eid_v is None
    assert session.derived_counter is None
