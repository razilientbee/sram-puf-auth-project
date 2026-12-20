
import pytest

from puf_auth.protocol_common.config import ProtocolConfig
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
from puf_auth.protocol_common.serialization import (
    deserialize_message,
    serialize_message,
)


@pytest.fixture
def sample_messages():
    return [
        ProtocolMessage(
            MessageType.M1_AUTH_INIT,
            M1Payload(h_d=b"\x11" * 32, n_d=b"\x12" * 16),
        ),
        ProtocolMessage(
            MessageType.M2_AUTH_CHALLENGE,
            M2Payload(
                n_v=b"\x21" * 16,
                c_v_j=b"\x22" * 352,
                a_v=b"\x23" * 32,
            ),
        ),
        ProtocolMessage(
            MessageType.M3_PUF_RESPONSE,
            M3Payload(n_d2=b"\x31" * 16, s_d=b"\x32" * 9),
        ),
        ProtocolMessage(
            MessageType.M4_VERIFIER_CONFIRMATION,
            M4Payload(
                n_a=b"\x41" * 16,
                c_a=b"\x42" * 16,
                t_a=b"\x43" * 16,
            ),
        ),
        ProtocolMessage(
            MessageType.M5_DEVICE_CONFIRMATION,
            M5Payload(
                n_b=b"\x51" * 16,
                c_b=b"\x52" * 16,
                t_b=b"\x53" * 16,
            ),
        ),
        ProtocolMessage(
            MessageType.M6_CREDENTIAL_UPDATE_AUTH,
            M6Payload(t_c=b"\x61" * 16),
        ),
        ProtocolMessage(
            MessageType.M7_DEVICE_UPDATE_CONFIRMATION,
            M7Payload(t_d=b"\x71" * 16),
        ),
        ProtocolMessage(
            MessageType.M8_VERIFIER_UPDATE_CONFIRMATION,
            M8Payload(t_v=b"\x81" * 16),
        ),
    ]


def test_all_v1_6_messages_round_trip(sample_messages):
    for original in sample_messages:
        encoded = serialize_message(original)
        decoded = deserialize_message(encoded)

        assert decoded == original


@pytest.mark.parametrize(
    ("message_index", "expected_length"),
    [
        (0, 49),
        (1, 401),
        (2, 26),
        (3, 49),
        (4, 49),
        (5, 17),
        (6, 17),
        (7, 17),
    ],
)
def test_serialized_message_lengths(
    sample_messages,
    message_index,
    expected_length,
):
    encoded = serialize_message(sample_messages[message_index])

    assert len(encoded) == expected_length


def test_m1_wire_field_order(sample_messages):
    encoded = serialize_message(sample_messages[0])

    assert encoded[0] == 0x01
    assert encoded[1:33] == b"\x11" * 32
    assert encoded[33:49] == b"\x12" * 16


def test_m2_wire_field_order(sample_messages):
    encoded = serialize_message(sample_messages[1])

    assert encoded[0] == 0x02
    assert encoded[1:17] == b"\x21" * 16
    assert encoded[17:369] == b"\x22" * 352
    assert encoded[369:401] == b"\x23" * 32


def test_credential_update_wire_format(sample_messages):
    for index, message_id, tag in [
        (5, 0x06, b"\x61" * 16),
        (6, 0x07, b"\x71" * 16),
        (7, 0x08, b"\x81" * 16),
    ]:
        encoded = serialize_message(sample_messages[index])

        assert encoded == bytes([message_id]) + tag


def test_deserialize_custom_puf_domain():
    config = ProtocolConfig(n_puf=300)

    original = ProtocolMessage(
        MessageType.M2_AUTH_CHALLENGE,
        M2Payload(
            n_v=b"\x01" * 16,
            c_v_j=b"\x02" * 288,
            a_v=b"\x03" * 32,
            config=config,
        ),
    )

    encoded = serialize_message(original)
    decoded = deserialize_message(encoded, config)

    assert len(encoded) == 337
    assert decoded == original


def test_deserialize_rejects_non_bytes_input():
    with pytest.raises(TypeError, match="must be bytes"):
        deserialize_message(bytearray(49))


def test_deserialize_rejects_empty_message():
    with pytest.raises(ValueError, match="cannot be empty"):
        deserialize_message(b"")


def test_deserialize_rejects_unknown_message_identifier():
    with pytest.raises(ValueError, match="Unknown protocol message"):
        deserialize_message(b"\x09")


def test_deserialize_rejects_invalid_message_length():
    with pytest.raises(ValueError, match="exactly 49 bytes"):
        deserialize_message(b"\x01" + bytes(47))


def test_serialize_rejects_non_protocol_message():
    with pytest.raises(TypeError, match="ProtocolMessage"):
        serialize_message(b"\x01")
