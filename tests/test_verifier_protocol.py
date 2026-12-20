
import pytest

from puf_auth.crypto.primitives import (
    ascon_decrypt,
    ascon_encrypt,
    hmac_sha256,
    sha256,
)
from puf_auth.protocol_common.challenge import unpack_challenge
from puf_auth.protocol_common.config import ProtocolConfig
from puf_auth.protocol_common.derivation import (
    compute_m6_tag,
    compute_m7_tag,
    compute_m8_tag,
    derive_next_credentials,
    derive_session_key,
)
from puf_auth.protocol_common.messages import MessageType, ProtocolMessage
from puf_auth.protocol_common.payloads import (
    M1Payload,
    M2Payload,
    M3Payload,
    M4Payload,
    M5Payload,
    M6Payload,
    M7Payload,
    M8Payload,
)
from puf_auth.protocol_common.states import VerifierState
from puf_auth.reconciliation.bch import compute_syndrome
from puf_auth.verifier.credential_store import VerifierCredentialStore
from puf_auth.verifier.credentials import (
    VerifierCredentialVersion,
    VerifierDeviceRecord,
)
from puf_auth.verifier.protocol import (
    VerifierProtocol,
    VerifierProtocolError,
)
from puf_auth.verifier.session import VerifierSession


@pytest.fixture
def verifier_setup(tmp_path):
    config = ProtocolConfig()

    credentials = VerifierCredentialVersion(
        eid_d=bytes(range(16)),
        eid_v=bytes(range(16, 32)),
        counter=0,
    )

    reference_bits = tuple(
        index % 2 for index in range(config.n_puf)
    )

    record = VerifierDeviceRecord(
        active=credentials,
        reference_bits=reference_bits,
        config=config,
    )

    store = VerifierCredentialStore(
        tmp_path / "verifier.json",
        config=config,
    )
    store.add_device(record)

    h_d = sha256(credentials.eid_d)

    session = VerifierSession(
        credential_store=store,
        h_d=h_d,
        config=config,
    )

    protocol = VerifierProtocol(session)

    return config, credentials, record, store, session, protocol


def create_valid_m1(config, credentials):
    """Construct a valid M1 for an enrolled Device."""

    n_d = bytes(range(config.nonce_size))

    payload = M1Payload(
        h_d=sha256(credentials.eid_d),
        n_d=n_d,
        config=config,
    )

    return ProtocolMessage(
        MessageType.M1_AUTH_INIT,
        payload,
    )


def prepare_verifier_for_m3(config, credentials, protocol):
    """Process M1 and return the generated M2."""

    m1 = create_valid_m1(config, credentials)
    m2 = protocol.process_authentication_init(m1)

    return m1, m2


def create_valid_m3(config, session, record, error_positions=()):
    """
    Construct M3 from the challenged reference response.

    Optional error positions introduce controlled bit differences
    into the 256-bit response for reconciliation testing.
    """

    if session.challenge_indices is None:
        raise ValueError("Challenge indices are unavailable")

    selected_bits = [
        record.reference_bits[index]
        for index in session.challenge_indices
    ]

    response = bytearray(
        sum(
            selected_bits[start + offset] << (7 - offset)
            for offset in range(8)
        )
        for start in range(0, 256, 8)
    )

    for position in error_positions:
        if not 0 <= position < 256:
            raise ValueError("Error position must be in range 0–255")

        response[position // 8] ^= 1 << (7 - position % 8)

    device_response = bytes(response)

    n_d2 = bytes(range(16, 32))

    payload = M3Payload(
        n_d2=n_d2,
        s_d=compute_syndrome(device_response),
        config=config,
    )

    return ProtocolMessage(
        MessageType.M3_PUF_RESPONSE,
        payload,
    ), device_response


def prepare_verifier_for_m5(
    config,
    credentials,
    record,
    session,
    protocol,
):
    """Process M1 and M3, returning the session material after M4."""

    m1, m2 = prepare_verifier_for_m3(
        config,
        credentials,
        protocol,
    )

    m3, device_response = create_valid_m3(
        config,
        session,
        record,
    )

    m4 = protocol.process_puf_response(m3)

    return m1, m2, m3, device_response, m4


def create_valid_m5(session, plaintext_override=None, tamper_tag=False):
    """Construct an M5 encrypted under the established session key."""

    if session.session_key is None:
        raise ValueError("Session key is unavailable")

    if session.n_d is None or session.n_d2 is None:
        raise ValueError("Session nonces are unavailable")

    n_b = bytes(range(32, 32 + session.config.nonce_size))

    if plaintext_override is None:
        plaintext = bytes(
            left ^ right
            for left, right in zip(session.n_d, session.n_d2)
        )
    else:
        plaintext = plaintext_override

    ciphertext, tag = ascon_encrypt(
        key=session.session_key,
        nonce=n_b,
        plaintext=plaintext,
        associated_data=b"\x05",
    )

    if tamper_tag:
        tag = bytes([tag[0] ^ 0x01]) + tag[1:]

    return ProtocolMessage(
        MessageType.M5_DEVICE_CONFIRMATION,
        M5Payload(
            n_b=n_b,
            c_b=ciphertext,
            t_b=tag,
            config=session.config,
        ),
    )


def prepare_verifier_for_m7(
    config,
    credentials,
    record,
    store,
    session,
    protocol,
):
    """Process M1–M6 and construct a valid M7."""

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    m5 = create_valid_m5(session)
    m6 = protocol.process_device_confirmation(m5)

    pending = store.get_pending(session.h_d)

    if pending is None:
        raise RuntimeError("Expected pending credentials")

    m7_tag = compute_m7_tag(
        eid_d_new=pending.eid_d,
        eid_v_new=pending.eid_v,
        counter_new=pending.counter,
    )

    m7 = ProtocolMessage(
        MessageType.M7_DEVICE_UPDATE_CONFIRMATION,
        M7Payload(
            t_d=m7_tag,
            config=config,
        ),
    )

    return m6, m7, pending


# ---------------------------------------------------------------------
# M1 and M2 tests
# ---------------------------------------------------------------------

def test_valid_m1_produces_m2(verifier_setup):
    config, credentials, _, _, session, protocol = verifier_setup

    m1 = create_valid_m1(config, credentials)
    m2 = protocol.process_authentication_init(m1)

    assert m2.message_type is MessageType.M2_AUTH_CHALLENGE
    assert isinstance(m2.payload, M2Payload)

    assert len(m2.payload.n_v) == config.nonce_size
    assert len(m2.payload.c_v_j) == config.packed_challenge_size
    assert len(m2.payload.a_v) == config.sha256_size

    indices = unpack_challenge(
        m2.payload.c_v_j,
        config,
    )

    assert len(indices) == config.challenge_size
    assert len(set(indices)) == config.challenge_size

    assert session.n_d == m1.payload.n_d
    assert session.n_v == m2.payload.n_v
    assert session.challenge_indices == tuple(indices)
    assert session.a_v == m2.payload.a_v
    assert session.state is VerifierState.WAIT_PUF_RESPONSE


def test_m2_authentication_tag_is_correct(verifier_setup):
    config, credentials, _, _, _, protocol = verifier_setup

    m1 = create_valid_m1(config, credentials)
    m2 = protocol.process_authentication_init(m1)

    expected_a_v = hmac_sha256(
        credentials.eid_d,
        (
            b"\x02"
            + m1.payload.n_d
            + m2.payload.n_v
            + m2.payload.c_v_j
        ),
    )

    assert m2.payload.a_v == expected_a_v


def test_m1_cannot_be_processed_twice(verifier_setup):
    config, credentials, _, _, session, protocol = verifier_setup

    m1 = create_valid_m1(config, credentials)
    protocol.process_authentication_init(m1)

    with pytest.raises(VerifierProtocolError):
        protocol.process_authentication_init(m1)

    assert session.state is VerifierState.WAIT_PUF_RESPONSE


def test_wrong_device_identity_is_rejected(verifier_setup):
    config, credentials, _, _, session, protocol = verifier_setup

    m1 = create_valid_m1(config, credentials)

    wrong_payload = M1Payload(
        h_d=bytes(32),
        n_d=m1.payload.n_d,
        config=config,
    )

    wrong_m1 = ProtocolMessage(
        MessageType.M1_AUTH_INIT,
        wrong_payload,
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_authentication_init(wrong_m1)

    assert session.state is VerifierState.FAILED
    assert session.n_d is None
    assert session.n_v is None


def test_wrong_message_type_is_rejected(verifier_setup):
    config, credentials, _, _, session, protocol = verifier_setup

    wrong_message = ProtocolMessage(
        MessageType.M2_AUTH_CHALLENGE,
        M2Payload(
            n_v=bytes(16),
            c_v_j=bytes(config.packed_challenge_size),
            a_v=bytes(32),
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_authentication_init(wrong_message)

    assert session.state is VerifierState.FAILED


def test_non_protocol_message_is_rejected(verifier_setup):
    _, _, _, _, session, protocol = verifier_setup

    with pytest.raises(VerifierProtocolError):
        protocol.process_authentication_init(b"invalid message")

    assert session.state is VerifierState.FAILED


def test_unknown_device_record_cannot_start_session(tmp_path):
    config = ProtocolConfig()

    store = VerifierCredentialStore(
        tmp_path / "verifier.json",
        config=config,
    )

    unknown_h_d = bytes(32)

    with pytest.raises(KeyError):
        VerifierSession(
            credential_store=store,
            h_d=unknown_h_d,
            config=config,
        )


# ---------------------------------------------------------------------
# M3 and M4 tests
# ---------------------------------------------------------------------

def test_valid_m3_produces_m4(verifier_setup):
    config, credentials, record, _, session, protocol = verifier_setup

    prepare_verifier_for_m3(config, credentials, protocol)

    m3, device_response = create_valid_m3(
        config,
        session,
        record,
    )

    m4 = protocol.process_puf_response(m3)

    assert m4.message_type is MessageType.M4_VERIFIER_CONFIRMATION
    assert isinstance(m4.payload, M4Payload)

    assert len(m4.payload.n_a) == config.nonce_size
    assert len(m4.payload.c_a) == config.nonce_size
    assert len(m4.payload.t_a) == config.authentication_tag_size

    assert session.n_d2 == m3.payload.n_d2
    assert session.puf_syndrome == m3.payload.s_d
    assert session.reconciled_response == device_response
    assert session.session_key is not None
    assert session.state is VerifierState.WAIT_KEY_CONFIRMATION


def test_m3_reconciliation_corrects_eight_errors(verifier_setup):
    config, credentials, record, _, session, protocol = verifier_setup

    prepare_verifier_for_m3(config, credentials, protocol)

    error_positions = (0, 17, 39, 64, 101, 137, 201, 255)

    m3, device_response = create_valid_m3(
        config,
        session,
        record,
        error_positions=error_positions,
    )

    m4 = protocol.process_puf_response(m3)

    assert m4.message_type is MessageType.M4_VERIFIER_CONFIRMATION
    assert session.reconciled_response == device_response
    assert session.state is VerifierState.WAIT_KEY_CONFIRMATION


def test_m4_contains_correct_verifier_confirmation(verifier_setup):
    config, credentials, record, _, session, protocol = verifier_setup

    m1, m2 = prepare_verifier_for_m3(
        config,
        credentials,
        protocol,
    )

    m3, device_response = create_valid_m3(
        config,
        session,
        record,
    )

    m4 = protocol.process_puf_response(m3)

    expected_key = derive_session_key(
        session_response=device_response,
        n_d=m1.payload.n_d,
        n_v=m2.payload.n_v,
        n_d2=m3.payload.n_d2,
        a_v=m2.payload.a_v,
    )

    assert session.session_key == expected_key

    plaintext = ascon_decrypt(
        key=expected_key,
        nonce=m4.payload.n_a,
        ciphertext=m4.payload.c_a,
        authentication_tag=m4.payload.t_a,
        associated_data=b"\x04",
    )

    expected_plaintext = bytes(
        left ^ right
        for left, right in zip(
            m2.payload.n_v,
            m3.payload.n_d2,
        )
    )

    assert plaintext == expected_plaintext


def test_invalid_m3_syndrome_fails_session(verifier_setup):
    config, credentials, _, _, session, protocol = verifier_setup

    prepare_verifier_for_m3(config, credentials, protocol)

    malformed_m3 = ProtocolMessage(
        MessageType.M3_PUF_RESPONSE,
        M3Payload(
            n_d2=bytes(16),
            s_d=bytes(8) + b"\x01",
            config=config,
        ),
    )

    with pytest.raises(ValueError):
        protocol.process_puf_response(malformed_m3)

    assert session.state is VerifierState.FAILED
    assert session.session_key is None
    assert session.reconciled_response is None


def test_wrong_message_type_is_rejected_during_m3_processing(verifier_setup):
    config, credentials, _, _, session, protocol = verifier_setup

    prepare_verifier_for_m3(config, credentials, protocol)

    wrong_message = ProtocolMessage(
        MessageType.M1_AUTH_INIT,
        M1Payload(
            h_d=bytes(32),
            n_d=bytes(16),
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_puf_response(wrong_message)

    assert session.state is VerifierState.FAILED


def test_m3_cannot_be_processed_before_m1(verifier_setup):
    config, _, _, _, session, protocol = verifier_setup

    message = ProtocolMessage(
        MessageType.M3_PUF_RESPONSE,
        M3Payload(
            n_d2=bytes(16),
            s_d=bytes(9),
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_puf_response(message)

    assert session.state is VerifierState.WAIT_AUTH_INIT


# ---------------------------------------------------------------------
# M5 and M6 tests
# ---------------------------------------------------------------------

def test_valid_m5_produces_m6_and_stages_credentials(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    m5 = create_valid_m5(session)
    m6 = protocol.process_device_confirmation(m5)

    assert m6.message_type is MessageType.M6_CREDENTIAL_UPDATE_AUTH
    assert isinstance(m6.payload, M6Payload)
    assert len(m6.payload.t_c) == config.authentication_tag_size

    assert session.state is VerifierState.WAIT_SYNC_MESSAGE

    pending = store.get_pending(session.h_d)

    assert pending is not None
    assert pending.counter == credentials.counter + 1
    assert pending.eid_d != credentials.eid_d
    assert pending.eid_v != credentials.eid_v

    # Active credentials must remain unchanged until M7 validation.
    active = store.get_record(session.h_d).active
    assert active == credentials


def test_m6_tag_is_correct(verifier_setup):
    config, credentials, record, _, session, protocol = verifier_setup

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    m5 = create_valid_m5(session)
    m6 = protocol.process_device_confirmation(m5)

    expected_tag = compute_m6_tag(
        session_key=session.session_key,
        n_d=session.n_d,
        n_v=session.n_v,
        n_d2=session.n_d2,
    )

    assert m6.payload.t_c == expected_tag


def test_m5_invalid_aead_tag_is_rejected(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    m5 = create_valid_m5(session, tamper_tag=True)

    with pytest.raises(Exception):
        protocol.process_device_confirmation(m5)

    assert session.state is VerifierState.FAILED
    assert store.get_pending(session.h_d) is None
    assert store.get_record(session.h_d).active == credentials


def test_m5_wrong_confirmation_plaintext_is_rejected(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    m5 = create_valid_m5(
        session,
        plaintext_override=bytes(config.nonce_size),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_device_confirmation(m5)

    assert session.state is VerifierState.FAILED
    assert store.get_pending(session.h_d) is None
    assert store.get_record(session.h_d).active == credentials


def test_m5_wrong_message_type_is_rejected(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    wrong_message = ProtocolMessage(
        MessageType.M4_VERIFIER_CONFIRMATION,
        M4Payload(
            n_a=bytes(16),
            c_a=bytes(16),
            t_a=bytes(16),
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_device_confirmation(wrong_message)

    assert session.state is VerifierState.FAILED
    assert store.get_pending(session.h_d) is None


def test_m5_cannot_be_processed_before_m4(verifier_setup):
    config, credentials, _, store, session, protocol = verifier_setup

    m5 = ProtocolMessage(
        MessageType.M5_DEVICE_CONFIRMATION,
        M5Payload(
            n_b=bytes(16),
            c_b=bytes(16),
            t_b=bytes(16),
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_device_confirmation(m5)

    assert session.state is VerifierState.WAIT_AUTH_INIT
    assert store.get_pending(session.h_d) is None


def test_m5_cannot_be_processed_twice(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    m5 = create_valid_m5(session)

    protocol.process_device_confirmation(m5)

    with pytest.raises(VerifierProtocolError):
        protocol.process_device_confirmation(m5)

    assert session.state is VerifierState.WAIT_SYNC_MESSAGE
    assert store.get_record(session.h_d).active == credentials
    assert store.get_pending(session.h_d) is not None


def test_pending_credentials_match_shared_derivation(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    prepare_verifier_for_m5(
        config,
        credentials,
        record,
        session,
        protocol,
    )

    m5 = create_valid_m5(session)
    protocol.process_device_confirmation(m5)

    expected = derive_next_credentials(
        session_key=session.session_key,
        eid_d_old=credentials.eid_d,
        eid_v_old=credentials.eid_v,
        counter_old=credentials.counter,
    )

    pending = store.get_pending(session.h_d)

    assert pending == VerifierCredentialVersion(
        eid_d=expected.eid_d,
        eid_v=expected.eid_v,
        counter=expected.counter,
    )


# ---------------------------------------------------------------------
# M7 and M8 tests
# ---------------------------------------------------------------------

def test_valid_m7_produces_m8_and_commits_credentials(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    _, m7, pending = prepare_verifier_for_m7(
        config,
        credentials,
        record,
        store,
        session,
        protocol,
    )

    old_h_d = session.h_d
    new_h_d = sha256(pending.eid_d)

    m8 = protocol.process_credential_update_confirmation(m7)

    assert m8.message_type is MessageType.M8_VERIFIER_UPDATE_CONFIRMATION
    assert isinstance(m8.payload, M8Payload)
    assert len(m8.payload.t_v) == config.authentication_tag_size

    assert session.state is VerifierState.AUTH_READY

    # Old identity index is no longer present.
    with pytest.raises(KeyError):
        store.get_record(old_h_d)

    # New identity index contains the committed credentials.
    updated_record = store.get_record(new_h_d)

    assert updated_record.active == pending
    assert updated_record.reference_bits == record.reference_bits
    assert store.get_pending(new_h_d) is None


def test_m8_tag_is_correct(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    _, m7, pending = prepare_verifier_for_m7(
        config,
        credentials,
        record,
        store,
        session,
        protocol,
    )

    m8 = protocol.process_credential_update_confirmation(m7)

    expected_tag = compute_m8_tag(
        eid_v_new=pending.eid_v,
        eid_d_new=pending.eid_d,
        counter_new=pending.counter,
    )

    assert m8.payload.t_v == expected_tag


def test_invalid_m7_tag_is_rejected_without_commit(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    _, valid_m7, pending = prepare_verifier_for_m7(
        config,
        credentials,
        record,
        store,
        session,
        protocol,
    )

    old_h_d = session.h_d

    invalid_tag = bytes([valid_m7.payload.t_d[0] ^ 0x01]) + (
        valid_m7.payload.t_d[1:]
    )

    invalid_m7 = ProtocolMessage(
        MessageType.M7_DEVICE_UPDATE_CONFIRMATION,
        M7Payload(
            t_d=invalid_tag,
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_credential_update_confirmation(invalid_m7)

    assert session.state is VerifierState.SYNC_FAILED

    # Active credentials remain under the old H_D.
    assert store.get_record(old_h_d).active == credentials

    # Pending credentials remain available for explicit handling.
    assert store.get_pending(old_h_d) == pending


def test_wrong_message_type_is_rejected_during_m7_processing(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    prepare_verifier_for_m7(
        config,
        credentials,
        record,
        store,
        session,
        protocol,
    )

    wrong_message = ProtocolMessage(
        MessageType.M6_CREDENTIAL_UPDATE_AUTH,
        M6Payload(
            t_c=bytes(config.authentication_tag_size),
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_credential_update_confirmation(wrong_message)

    assert session.state is VerifierState.SYNC_FAILED
    assert store.get_record(session.h_d).active == credentials


def test_m7_cannot_be_processed_before_m6(verifier_setup):
    config, credentials, _, store, session, protocol = verifier_setup

    m7 = ProtocolMessage(
        MessageType.M7_DEVICE_UPDATE_CONFIRMATION,
        M7Payload(
            t_d=bytes(16),
            config=config,
        ),
    )

    with pytest.raises(VerifierProtocolError):
        protocol.process_credential_update_confirmation(m7)

    assert session.state is VerifierState.WAIT_AUTH_INIT
    assert store.get_record(session.h_d).active == credentials


def test_m7_cannot_be_processed_twice(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    _, m7, pending = prepare_verifier_for_m7(
        config,
        credentials,
        record,
        store,
        session,
        protocol,
    )

    protocol.process_credential_update_confirmation(m7)

    with pytest.raises(VerifierProtocolError):
        protocol.process_credential_update_confirmation(m7)

    assert session.state is VerifierState.AUTH_READY
    assert store.get_record(sha256(pending.eid_d)).active == pending


def test_committed_credentials_survive_store_reload(verifier_setup):
    config, credentials, record, store, session, protocol = verifier_setup

    _, m7, pending = prepare_verifier_for_m7(
        config,
        credentials,
        record,
        store,
        session,
        protocol,
    )

    protocol.process_credential_update_confirmation(m7)

    reloaded_store = VerifierCredentialStore(
        store._path,
        config=config,
    )

    updated_record = reloaded_store.get_record(
        sha256(pending.eid_d)
    )

    assert updated_record.active == pending
    assert updated_record.reference_bits == record.reference_bits
    assert reloaded_store.get_pending(
        sha256(pending.eid_d)
    ) is None
