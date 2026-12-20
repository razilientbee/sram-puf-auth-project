import pytest

from puf_auth.protocol_common.messages import (
    MESSAGE_IDS,
    MESSAGE_PAYLOAD_TYPES,
    MessageType,
    ProtocolMessage,
)
from puf_auth.protocol_common.payloads import (
    M1Payload,
    M2Payload,
)


def test_message_identifiers_match_v1_6():
    expected = {
        "M1_AUTH_INIT": 0x01,
        "M2_AUTH_CHALLENGE": 0x02,
        "M3_PUF_RESPONSE": 0x03,
        "M4_VERIFIER_CONFIRMATION": 0x04,
        "M5_DEVICE_CONFIRMATION": 0x05,
        "M6_CREDENTIAL_UPDATE_AUTH": 0x06,
        "M7_DEVICE_UPDATE_CONFIRMATION": 0x07,
        "M8_VERIFIER_UPDATE_CONFIRMATION": 0x08,
    }

    assert MESSAGE_IDS == expected


def test_all_eight_message_types_have_payload_mappings():
    assert len(MESSAGE_PAYLOAD_TYPES) == 8

    for message_type in MessageType:
        assert message_type in MESSAGE_PAYLOAD_TYPES


def test_protocol_message_accepts_matching_payload():
    payload = M1Payload(h_d=bytes(32), n_d=bytes(16))

    message = ProtocolMessage(
        message_type=MessageType.M1_AUTH_INIT,
        payload=payload,
    )

    assert message.message_type == MessageType.M1_AUTH_INIT
    assert message.payload is payload


def test_protocol_message_normalizes_integer_identifier():
    payload = M1Payload(h_d=bytes(32), n_d=bytes(16))

    message = ProtocolMessage(message_type=0x01, payload=payload)

    assert message.message_type is MessageType.M1_AUTH_INIT


def test_protocol_message_rejects_mismatched_payload():
    payload = M2Payload(
        n_v=bytes(16),
        c_v_j=bytes(352),
        a_v=bytes(32),
    )

    with pytest.raises(TypeError, match="requires M1Payload"):
        ProtocolMessage(
            message_type=MessageType.M1_AUTH_INIT,
            payload=payload,
        )


def test_protocol_message_rejects_unknown_identifier():
    payload = M1Payload(h_d=bytes(32), n_d=bytes(16))

    with pytest.raises(ValueError, match="Unknown protocol message"):
        ProtocolMessage(message_type=0x09, payload=payload)


@pytest.mark.parametrize("invalid_type", ["M1", 1.5, True])
def test_protocol_message_rejects_invalid_identifier_type(invalid_type):
    payload = M1Payload(h_d=bytes(32), n_d=bytes(16))

    with pytest.raises(TypeError):
        ProtocolMessage(message_type=invalid_type, payload=payload)