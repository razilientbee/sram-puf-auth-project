
from puf_auth.device.credentials import CredentialVersion
from puf_auth.device.credential_store import DeviceCredentialStore
from puf_auth.device.protocol import DeviceProtocol
from puf_auth.device.session import DeviceSession

from puf_auth.puf.testing import DeterministicPufProvider

from puf_auth.protocol_common.config import DEFAULT_PROTOCOL_CONFIG
from puf_auth.protocol_common.states import DeviceState, VerifierState

from puf_auth.verifier.credentials import (
    VerifierCredentialVersion,
    VerifierDeviceRecord,
)
from puf_auth.verifier.credential_store import VerifierCredentialStore
from puf_auth.verifier.protocol import VerifierProtocol
from puf_auth.verifier.session import VerifierSession


def test_two_consecutive_v16_authentication_sessions(tmp_path):
    """Verify two consecutive M1-M8 authentication sessions."""

    config = DEFAULT_PROTOCOL_CONFIG

    initial_eid_d = bytes.fromhex("00112233445566778899aabbccddeeff")
    initial_eid_v = bytes.fromhex("ffeeddccbbaa99887766554433221100")

    reference_bits = tuple(
        (index * 7 + index // 3) % 2
        for index in range(config.n_puf)
    )

    # Initialize Device.
    device_credentials = CredentialVersion(
        eid_d=initial_eid_d,
        eid_v=initial_eid_v,
        counter=0,
    )

    device_store = DeviceCredentialStore(
        tmp_path / "device_credentials.json",
        device_credentials,
    )

    puf_provider = DeterministicPufProvider(
        reference_bits=reference_bits,
        config=config,
    )

    device_session = DeviceSession(
        credential_store=device_store,
        puf_provider=puf_provider,
        config=config,
    )

    device_protocol = DeviceProtocol(device_session)

    # Initialize Verifier.
    verifier_credentials = VerifierCredentialVersion(
        eid_d=initial_eid_d,
        eid_v=initial_eid_v,
        counter=0,
    )

    verifier_store = VerifierCredentialStore(
        tmp_path / "verifier_credentials.json",
        config,
    )

    verifier_record = VerifierDeviceRecord(
        active=verifier_credentials,
        reference_bits=reference_bits,
        config=config,
    )

    verifier_store.add_device(verifier_record)

    verifier_session = VerifierSession(
        credential_store=verifier_store,
        h_d=verifier_record.h_d,
        config=config,
    )

    verifier_protocol = VerifierProtocol(verifier_session)

    # Execute two consecutive authentication sessions.
    for expected_counter in (1, 2):

        # M1: Device -> Verifier
        m1 = device_protocol.initiate_authentication()

        # M2: Verifier -> Device
        m2 = verifier_protocol.process_authentication_init(m1)
        device_protocol.process_auth_challenge(m2)

        # M3: Device -> Verifier
        m3 = device_protocol.generate_puf_response()

        # M4: Verifier -> Device
        m4 = verifier_protocol.process_puf_response(m3)
        m5 = device_protocol.process_verifier_confirmation(m4)

        # Verify session-key agreement.
        assert device_session.session_key is not None
        assert verifier_session.session_key is not None
        assert device_session.session_key == verifier_session.session_key

        # M5: Device -> Verifier
        m6 = verifier_protocol.process_device_confirmation(m5)

        # M6: Verifier -> Device
        m7 = device_protocol.process_credential_update_authorization(m6)

        # M7: Device -> Verifier
        m8 = verifier_protocol.process_credential_update_confirmation(m7)

        # M8: Verifier -> Device
        device_protocol.process_verifier_update_confirmation(m8)

        # Verify committed credentials.
        device_active = device_store.active

        verifier_h_d = verifier_record.h_d
        from hashlib import sha256
        verifier_h_d = sha256(device_active.eid_d).digest()

        verifier_active = verifier_store.get_record(verifier_h_d).active

        assert device_active.eid_d == verifier_active.eid_d
        assert device_active.eid_v == verifier_active.eid_v
        assert device_active.counter == verifier_active.counter
        assert device_active.counter == expected_counter

        # Verify no pending credentials remain.
        assert not device_store.has_pending
        assert not verifier_store.has_pending(verifier_h_d)

        # Verify endpoint states.
        assert device_session.state is DeviceState.AUTH_READY
        assert verifier_session.state is VerifierState.AUTH_READY

        # Verify transient session material is cleared.
        assert device_session.session_key is None
        assert verifier_session.session_key is None

        assert device_session.n_d is None
        assert verifier_session.n_d is None