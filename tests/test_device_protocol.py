
import pytest

from puf_auth.crypto.primitives import (
    InvalidTagError,
    ascon_encrypt,
    hmac_sha256,
    sha256,
)
from puf_auth.device.credential_store import DeviceCredentialStore
from puf_auth.device.credentials import CredentialVersion
from puf_auth.device.protocol import DeviceProtocol, DeviceProtocolError
from puf_auth.device.session import DeviceSession
from puf_auth.protocol_common.challenge import pack_challenge
from puf_auth.protocol_common.config import ProtocolConfig
from puf_auth.protocol_common.derivation import (
    compute_m6_tag,
    compute_m7_tag,
    compute_m8_tag,
    derive_session_key,
)
from puf_auth.protocol_common.messages import MessageType, ProtocolMessage
from puf_auth.protocol_common.payloads import (
    M1Payload,
    M2Payload,
    M4Payload,
    M5Payload,
    M6Payload,
    M7Payload,
    M8Payload,
)
from puf_auth.protocol_common.states import DeviceState
from puf_auth.puf.provider import PufProvider
from puf_auth.reconciliation.bch import compute_syndrome


class TrackingPufProvider(PufProvider):
    """Test provider that records whether PUF access occurred."""

    def __init__(self, config):
        super().__init__(config)
        self.call_count = 0

    def _extract_response(self, challenge_indices):
        self.call_count += 1
        return bytes(32)


@pytest.fixture
def device_setup(tmp_path):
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

    provider = TrackingPufProvider(config)

    session = DeviceSession(
        credential_store=store,
        puf_provider=provider,
        config=config,
    )

    protocol = DeviceProtocol(session)

    return config, credentials, provider, session, protocol


def create_valid_m2(config, credentials, n_d):
    """Construct a valid M2 message for Device-side tests."""

    n_v = bytes(range(16, 32))
    challenge_indices = list(range(256))
    packed_challenge = pack_challenge(challenge_indices, config)

    a_v = hmac_sha256(
        credentials.eid_d,
        b"\x02" + n_d + n_v + packed_challenge,
    )

    payload = M2Payload(
        n_v=n_v,
        c_v_j=packed_challenge,
        a_v=a_v,
        config=config,
    )

    return ProtocolMessage(
        MessageType.M2_AUTH_CHALLENGE,
        payload,
    )


def prepare_device_for_m4(config, credentials, protocol):
    """Run M1-M3 and prepare the Device for M4 processing."""

    m1 = protocol.initiate_authentication()
    m2 = create_valid_m2(config, credentials, m1.payload.n_d)

    protocol.process_auth_challenge(m2)
    m3 = protocol.generate_puf_response()

    return m3


def create_valid_m4(session, plaintext=None, valid_tag=True):
    """Construct an M4 using the Device's expected session key."""

    session_key = derive_session_key(
        session_response=session.puf_response,
        n_d=session.n_d,
        n_v=session.n_v,
        n_d2=session.n_d2,
        a_v=session.a_v,
    )

    if plaintext is None:
        plaintext = bytes(
            left ^ right
            for left, right in zip(
                session.n_v,
                session.n_d2,
            )
        )

    n_a = bytes(range(32, 48))

    ciphertext, authentication_tag = ascon_encrypt(
        key=session_key,
        nonce=n_a,
        plaintext=plaintext,
        associated_data=b"\x04",
    )

    if not valid_tag:
        authentication_tag = bytes(16)

    return ProtocolMessage(
        MessageType.M4_VERIFIER_CONFIRMATION,
        M4Payload(
            n_a=n_a,
            c_a=ciphertext,
            t_a=authentication_tag,
            config=session.config,
        ),
    )


def prepare_device_for_m6(config, credentials, protocol):
    """Run M1-M5 and prepare the Device for M6 processing."""

    prepare_device_for_m4(config, credentials, protocol)

    m4 = create_valid_m4(protocol.session)
    m5 = protocol.process_verifier_confirmation(m4)

    return m5


def create_valid_m6(session, valid_tag=True):
    """Construct an M6 using the established session material."""

    tag = compute_m6_tag(
        session_key=session.session_key,
        n_d=session.n_d,
        n_v=session.n_v,
        n_d2=session.n_d2,
    )

    if not valid_tag:
        tag = bytes([tag[0] ^ 0x01]) + tag[1:]

    return ProtocolMessage(
        MessageType.M6_CREDENTIAL_UPDATE_AUTH,
        M6Payload(
            t_c=tag,
            config=session.config,
        ),
    )


def prepare_device_for_m8(config, credentials, protocol):
    """Run M1-M6 and prepare the Device for M8 processing."""

    prepare_device_for_m6(config, credentials, protocol)

    m6 = create_valid_m6(protocol.session)
    m7 = protocol.process_credential_update_authorization(m6)

    return m7, protocol.session.credential_store.pending


# ---------------------------------------------------------------------
# M1 tests
# ---------------------------------------------------------------------

def test_m1_contains_correct_device_hash_and_nonce(device_setup):
    config, credentials, _, session, protocol = device_setup

    message = protocol.initiate_authentication()

    assert message.message_type is MessageType.M1_AUTH_INIT
    assert isinstance(message.payload, M1Payload)
    assert message.payload.h_d == sha256(credentials.eid_d)
    assert len(message.payload.n_d) == config.nonce_size
    assert session.n_d == message.payload.n_d
    assert session.state is DeviceState.WAIT_AUTH_CHALLENGE


def test_m1_cannot_be_initiated_twice(device_setup):
    _, _, _, _, protocol = device_setup

    protocol.initiate_authentication()

    with pytest.raises(DeviceProtocolError):
        protocol.initiate_authentication()


# ---------------------------------------------------------------------
# M2 tests
# ---------------------------------------------------------------------

def test_valid_m2_is_accepted(device_setup):
    config, credentials, provider, session, protocol = device_setup

    m1 = protocol.initiate_authentication()
    m2 = create_valid_m2(config, credentials, m1.payload.n_d)

    protocol.process_auth_challenge(m2)

    assert session.state is DeviceState.WAIT_KEY_CONFIRMATION
    assert session.n_v == m2.payload.n_v
    assert session.a_v == m2.payload.a_v
    assert session.challenge_indices == tuple(range(256))
    assert provider.call_count == 0


def test_invalid_m2_hmac_is_rejected(device_setup):
    config, credentials, provider, session, protocol = device_setup

    m1 = protocol.initiate_authentication()
    valid_m2 = create_valid_m2(config, credentials, m1.payload.n_d)

    invalid_payload = M2Payload(
        n_v=valid_m2.payload.n_v,
        c_v_j=valid_m2.payload.c_v_j,
        a_v=bytes(32),
        config=config,
    )

    invalid_m2 = ProtocolMessage(
        MessageType.M2_AUTH_CHALLENGE,
        invalid_payload,
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_auth_challenge(invalid_m2)

    assert session.state is DeviceState.FAILED
    assert provider.call_count == 0
    assert session.session_key is None
    assert session.challenge_indices is None


def test_malformed_challenge_is_rejected(device_setup):
    config, credentials, provider, session, protocol = device_setup

    m1 = protocol.initiate_authentication()

    malformed_challenge = bytes(config.packed_challenge_size)
    n_v = bytes(range(16, 32))

    a_v = hmac_sha256(
        credentials.eid_d,
        b"\x02" + m1.payload.n_d + n_v + malformed_challenge,
    )

    payload = M2Payload(
        n_v=n_v,
        c_v_j=malformed_challenge,
        a_v=a_v,
        config=config,
    )

    message = ProtocolMessage(
        MessageType.M2_AUTH_CHALLENGE,
        payload,
    )

    with pytest.raises(ValueError):
        protocol.process_auth_challenge(message)

    assert session.state is DeviceState.FAILED
    assert provider.call_count == 0


def test_wrong_message_type_is_rejected(device_setup):
    _, _, provider, session, protocol = device_setup

    protocol.initiate_authentication()

    wrong_message = ProtocolMessage(
        MessageType.M1_AUTH_INIT,
        M1Payload(
            h_d=bytes(32),
            n_d=bytes(16),
        ),
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_auth_challenge(wrong_message)

    assert session.state is DeviceState.FAILED
    assert provider.call_count == 0


def test_non_protocol_message_is_rejected(device_setup):
    _, _, provider, session, protocol = device_setup

    protocol.initiate_authentication()

    with pytest.raises(DeviceProtocolError):
        protocol.process_auth_challenge(b"not a protocol message")

    assert session.state is DeviceState.FAILED
    assert provider.call_count == 0


def test_m2_cannot_be_processed_before_m1(device_setup):
    config, credentials, provider, session, protocol = device_setup

    n_d = bytes(16)
    message = create_valid_m2(config, credentials, n_d)

    with pytest.raises(DeviceProtocolError):
        protocol.process_auth_challenge(message)

    assert session.state is DeviceState.AUTH_READY
    assert provider.call_count == 0


# ---------------------------------------------------------------------
# M3 tests
# ---------------------------------------------------------------------

def test_m3_contains_correct_syndrome_and_nonce(device_setup):
    config, credentials, provider, session, protocol = device_setup

    m1 = protocol.initiate_authentication()
    m2 = create_valid_m2(config, credentials, m1.payload.n_d)

    protocol.process_auth_challenge(m2)

    message = protocol.generate_puf_response()

    assert message.message_type is MessageType.M3_PUF_RESPONSE
    assert len(message.payload.n_d2) == config.nonce_size
    assert len(message.payload.s_d) == config.bch_syndrome_size

    expected_response = bytes(32)

    assert message.payload.s_d == compute_syndrome(expected_response)
    assert session.n_d2 == message.payload.n_d2
    assert session.puf_response == expected_response
    assert provider.call_count == 1


def test_m3_requires_successful_m2_processing(device_setup):
    _, _, provider, session, protocol = device_setup

    with pytest.raises(DeviceProtocolError):
        protocol.generate_puf_response()

    assert session.state is DeviceState.AUTH_READY
    assert provider.call_count == 0


def test_m3_cannot_be_generated_twice(device_setup):
    config, credentials, provider, session, protocol = device_setup

    m1 = protocol.initiate_authentication()
    m2 = create_valid_m2(config, credentials, m1.payload.n_d)

    protocol.process_auth_challenge(m2)
    protocol.generate_puf_response()

    with pytest.raises(DeviceProtocolError):
        protocol.generate_puf_response()

    assert provider.call_count == 1


def test_m3_puf_failure_moves_device_to_failed(device_setup):
    config, credentials, provider, session, protocol = device_setup

    m1 = protocol.initiate_authentication()
    m2 = create_valid_m2(config, credentials, m1.payload.n_d)

    protocol.process_auth_challenge(m2)

    def failing_extract(challenge_indices):
        provider.call_count += 1
        raise RuntimeError("Simulated PUF acquisition failure")

    provider._extract_response = failing_extract

    with pytest.raises(RuntimeError):
        protocol.generate_puf_response()

    assert session.state is DeviceState.FAILED
    assert provider.call_count == 1
    assert session.puf_response is None
    assert session.n_d2 is None
    assert session.session_key is None


def test_m3_uses_authenticated_challenge_indices(device_setup):
    config, credentials, provider, session, protocol = device_setup

    m1 = protocol.initiate_authentication()
    m2 = create_valid_m2(config, credentials, m1.payload.n_d)

    protocol.process_auth_challenge(m2)

    expected_indices = tuple(range(256))
    assert session.challenge_indices == expected_indices

    protocol.generate_puf_response()

    assert provider.call_count == 1


# ---------------------------------------------------------------------
# M4 and M5 tests
# ---------------------------------------------------------------------

def test_valid_m4_produces_m5_and_establishes_session(device_setup):
    config, credentials, _, session, protocol = device_setup

    prepare_device_for_m4(config, credentials, protocol)

    expected_session_key = derive_session_key(
        session_response=session.puf_response,
        n_d=session.n_d,
        n_v=session.n_v,
        n_d2=session.n_d2,
        a_v=session.a_v,
    )

    m4 = create_valid_m4(session)
    m5 = protocol.process_verifier_confirmation(m4)

    assert m5.message_type is MessageType.M5_DEVICE_CONFIRMATION
    assert isinstance(m5.payload, M5Payload)

    assert len(m5.payload.n_b) == config.nonce_size
    assert len(m5.payload.c_b) == config.nonce_size
    assert len(m5.payload.t_b) == config.authentication_tag_size

    assert session.session_key == expected_session_key
    assert session.state is DeviceState.ESTABLISHED


def test_invalid_m4_authentication_tag_fails_session(device_setup):
    config, credentials, _, session, protocol = device_setup

    prepare_device_for_m4(config, credentials, protocol)

    m4 = create_valid_m4(session, valid_tag=False)

    with pytest.raises(InvalidTagError):
        protocol.process_verifier_confirmation(m4)

    assert session.state is DeviceState.FAILED
    assert session.session_key is None
    assert session.puf_response is None


def test_m4_with_incorrect_confirmation_plaintext_is_rejected(device_setup):
    config, credentials, _, session, protocol = device_setup

    prepare_device_for_m4(config, credentials, protocol)

    incorrect_plaintext = bytes(16)
    m4 = create_valid_m4(
        session,
        plaintext=incorrect_plaintext,
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_verifier_confirmation(m4)

    assert session.state is DeviceState.FAILED
    assert session.session_key is None


def test_m4_cannot_be_processed_before_m3(device_setup):
    config, credentials, _, session, protocol = device_setup

    m1 = protocol.initiate_authentication()
    m2 = create_valid_m2(config, credentials, m1.payload.n_d)
    protocol.process_auth_challenge(m2)

    m4 = ProtocolMessage(
        MessageType.M4_VERIFIER_CONFIRMATION,
        M4Payload(
            n_a=bytes(16),
            c_a=bytes(16),
            t_a=bytes(16),
            config=config,
        ),
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_verifier_confirmation(m4)

    assert session.state is DeviceState.WAIT_KEY_CONFIRMATION
    assert session.session_key is None


# ---------------------------------------------------------------------
# M6 and M7 tests
# ---------------------------------------------------------------------

def test_valid_m6_produces_m7_and_stages_credentials(device_setup):
    _, credentials, _, session, protocol = device_setup

    prepare_device_for_m6(
        session.config,
        credentials,
        protocol,
    )

    m6 = create_valid_m6(session)
    m7 = protocol.process_credential_update_authorization(m6)

    pending = session.credential_store.pending

    assert m7.message_type is MessageType.M7_DEVICE_UPDATE_CONFIRMATION
    assert isinstance(m7.payload, M7Payload)

    assert session.state is DeviceState.SYNC_READY
    assert pending is not None

    assert session.credential_store.active == credentials
    assert pending.counter == credentials.counter + 1

    assert pending.eid_d == session.derived_eid_d
    assert pending.eid_v == session.derived_eid_v
    assert pending.counter == session.derived_counter

    assert m7.payload.t_d == compute_m7_tag(
        eid_d_new=pending.eid_d,
        eid_v_new=pending.eid_v,
        counter_new=pending.counter,
    )

    assert len(m7.payload.t_d) == session.config.authentication_tag_size


def test_m6_invalid_tag_is_rejected(device_setup):
    _, credentials, _, session, protocol = device_setup

    prepare_device_for_m6(
        session.config,
        credentials,
        protocol,
    )

    m6 = create_valid_m6(session, valid_tag=False)

    with pytest.raises(DeviceProtocolError):
        protocol.process_credential_update_authorization(m6)

    assert session.state is DeviceState.SYNC_FAILED
    assert session.credential_store.active == credentials
    assert session.credential_store.pending is None


def test_m6_cannot_be_processed_before_m5(device_setup):
    config, credentials, _, session, protocol = device_setup

    prepare_device_for_m4(
        config,
        credentials,
        protocol,
    )

    # Construct a structurally valid M6 without requiring a session key.
    m6 = ProtocolMessage(
        MessageType.M6_CREDENTIAL_UPDATE_AUTH,
        M6Payload(
            t_c=bytes(config.authentication_tag_size),
            config=config,
        ),
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_credential_update_authorization(m6)

    assert session.state is DeviceState.WAIT_KEY_CONFIRMATION
    assert session.credential_store.pending is None


def test_m6_cannot_be_processed_twice(device_setup):
    _, credentials, _, session, protocol = device_setup

    prepare_device_for_m6(
        session.config,
        credentials,
        protocol,
    )

    m6 = create_valid_m6(session)
    protocol.process_credential_update_authorization(m6)

    with pytest.raises(DeviceProtocolError):
        protocol.process_credential_update_authorization(m6)

    assert session.state is DeviceState.SYNC_READY
    assert session.credential_store.has_pending


# ---------------------------------------------------------------------
# M8 tests
# ---------------------------------------------------------------------

def test_valid_m8_commits_credentials_and_returns_to_auth_ready(device_setup):
    _, credentials, _, session, protocol = device_setup

    _, pending = prepare_device_for_m8(
        session.config,
        credentials,
        protocol,
    )

    assert pending is not None

    expected_m8_tag = compute_m8_tag(
        eid_v_new=pending.eid_v,
        eid_d_new=pending.eid_d,
        counter_new=pending.counter,
    )

    m8 = ProtocolMessage(
        MessageType.M8_VERIFIER_UPDATE_CONFIRMATION,
        M8Payload(
            t_v=expected_m8_tag,
            config=session.config,
        ),
    )

    protocol.process_verifier_update_confirmation(m8)

    assert session.state is DeviceState.AUTH_READY
    assert session.credential_store.active == pending
    assert session.credential_store.pending is None

    assert session.session_key is None
    assert session.n_d is None
    assert session.n_v is None
    assert session.n_d2 is None


def test_invalid_m8_tag_does_not_commit_credentials(device_setup):
    _, credentials, _, session, protocol = device_setup

    _, pending = prepare_device_for_m8(
        session.config,
        credentials,
        protocol,
    )

    assert pending is not None

    valid_tag = compute_m8_tag(
        eid_v_new=pending.eid_v,
        eid_d_new=pending.eid_d,
        counter_new=pending.counter,
    )

    invalid_tag = bytes([valid_tag[0] ^ 0x01]) + valid_tag[1:]

    m8 = ProtocolMessage(
        MessageType.M8_VERIFIER_UPDATE_CONFIRMATION,
        M8Payload(
            t_v=invalid_tag,
            config=session.config,
        ),
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_verifier_update_confirmation(m8)

    assert session.state is DeviceState.SYNC_FAILED
    assert session.credential_store.active == credentials
    assert session.credential_store.pending == pending


def test_m8_wrong_message_type_is_rejected(device_setup):
    _, credentials, _, session, protocol = device_setup

    prepare_device_for_m8(
        session.config,
        credentials,
        protocol,
    )

    wrong_message = ProtocolMessage(
        MessageType.M7_DEVICE_UPDATE_CONFIRMATION,
        M7Payload(
            t_d=bytes(16),
            config=session.config,
        ),
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_verifier_update_confirmation(wrong_message)

    assert session.state is DeviceState.SYNC_FAILED
    assert session.credential_store.active == credentials


def test_m8_cannot_be_processed_before_m6(device_setup):
    _, credentials, _, session, protocol = device_setup

    prepare_device_for_m6(
        session.config,
        credentials,
        protocol,
    )

    # Device is ESTABLISHED; M6 has not been accepted.
    m8 = ProtocolMessage(
        MessageType.M8_VERIFIER_UPDATE_CONFIRMATION,
        M8Payload(
            t_v=bytes(16),
            config=session.config,
        ),
    )

    with pytest.raises(DeviceProtocolError):
        protocol.process_verifier_update_confirmation(m8)

    assert session.state is DeviceState.ESTABLISHED
    assert session.credential_store.active == credentials
    assert session.credential_store.pending is None


def test_m8_cannot_be_processed_twice(device_setup):
    _, credentials, _, session, protocol = device_setup

    _, pending = prepare_device_for_m8(
        session.config,
        credentials,
        protocol,
    )

    assert pending is not None

    m8 = ProtocolMessage(
        MessageType.M8_VERIFIER_UPDATE_CONFIRMATION,
        M8Payload(
            t_v=compute_m8_tag(
                eid_v_new=pending.eid_v,
                eid_d_new=pending.eid_d,
                counter_new=pending.counter,
            ),
            config=session.config,
        ),
    )

    protocol.process_verifier_update_confirmation(m8)

    with pytest.raises(DeviceProtocolError):
        protocol.process_verifier_update_confirmation(m8)

    assert session.state is DeviceState.AUTH_READY
    assert session.credential_store.active == pending


def test_committed_device_credentials_survive_store_reload(
    device_setup,
    tmp_path,
):
    _, credentials, _, session, protocol = device_setup

    _, pending = prepare_device_for_m8(
        session.config,
        credentials,
        protocol,
    )

    assert pending is not None

    m8 = ProtocolMessage(
        MessageType.M8_VERIFIER_UPDATE_CONFIRMATION,
        M8Payload(
            t_v=compute_m8_tag(
                eid_v_new=pending.eid_v,
                eid_d_new=pending.eid_d,
                counter_new=pending.counter,
            ),
            config=session.config,
        ),
    )

    protocol.process_verifier_update_confirmation(m8)

    reloaded_store = DeviceCredentialStore(
        tmp_path / "device.json",
        config=session.config,
    )

    assert reloaded_store.active == pending
    assert reloaded_store.pending is None
