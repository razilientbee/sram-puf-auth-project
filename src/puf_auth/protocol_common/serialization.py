
"""Binary serialization and deserialization for V1.6 protocol messages."""

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.protocol_common.messages import (
    MessageType,
    ProtocolMessage,
)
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


def _validate_config(config: ProtocolConfig) -> None:
    if not isinstance(config, ProtocolConfig):
        raise TypeError("config must be a ProtocolConfig instance")


def _expected_message_length(
    message_type: MessageType,
    config: ProtocolConfig,
) -> int:
    """Return the exact V1.6 wire length for a message."""

    lengths = {
        MessageType.M1_AUTH_INIT: (
            1 + config.sha256_size + config.nonce_size
        ),
        MessageType.M2_AUTH_CHALLENGE: (
            1
            + config.nonce_size
            + config.packed_challenge_size
            + config.sha256_size
        ),
        MessageType.M3_PUF_RESPONSE: (
            1 + config.nonce_size + config.bch_syndrome_size
        ),
        MessageType.M4_VERIFIER_CONFIRMATION: (
            1
            + config.nonce_size
            + config.nonce_size
            + config.authentication_tag_size
        ),
        MessageType.M5_DEVICE_CONFIRMATION: (
            1
            + config.nonce_size
            + config.nonce_size
            + config.authentication_tag_size
        ),
        MessageType.M6_CREDENTIAL_UPDATE_AUTH: (
            1 + config.authentication_tag_size
        ),
        MessageType.M7_DEVICE_UPDATE_CONFIRMATION: (
            1 + config.authentication_tag_size
        ),
        MessageType.M8_VERIFIER_UPDATE_CONFIRMATION: (
            1 + config.authentication_tag_size
        ),
    }

    return lengths[message_type]


def serialize_message(message: ProtocolMessage) -> bytes:
    """Serialize a validated protocol message into its V1.6 wire format."""

    if not isinstance(message, ProtocolMessage):
        raise TypeError("message must be a ProtocolMessage instance")

    payload = message.payload

    if isinstance(payload, M1Payload):
        fields = (payload.h_d, payload.n_d)

    elif isinstance(payload, M2Payload):
        fields = (payload.n_v, payload.c_v_j, payload.a_v)

    elif isinstance(payload, M3Payload):
        fields = (payload.n_d2, payload.s_d)

    elif isinstance(payload, M4Payload):
        fields = (payload.n_a, payload.c_a, payload.t_a)

    elif isinstance(payload, M5Payload):
        fields = (payload.n_b, payload.c_b, payload.t_b)

    elif isinstance(payload, M6Payload):
        fields = (payload.t_c,)

    elif isinstance(payload, M7Payload):
        fields = (payload.t_d,)

    elif isinstance(payload, M8Payload):
        fields = (payload.t_v,)

    else:
        raise TypeError("Unsupported protocol payload type")

    encoded = bytes([int(message.message_type)]) + b"".join(fields)

    expected_length = _expected_message_length(
        message.message_type,
        payload.config,
    )

    if len(encoded) != expected_length:
        raise ValueError(
            f"Serialized message has {len(encoded)} bytes; "
            f"expected {expected_length}"
        )

    return encoded


def deserialize_message(
    data: bytes,
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
) -> ProtocolMessage:
    """Parse and validate a binary V1.6 protocol message."""

    _validate_config(config)

    if not isinstance(data, bytes):
        raise TypeError("Serialized message must be bytes")

    if not data:
        raise ValueError("Serialized message cannot be empty")

    try:
        message_type = MessageType(data[0])
    except ValueError as exc:
        raise ValueError(
            f"Unknown protocol message identifier: 0x{data[0]:02X}"
        ) from exc

    expected_length = _expected_message_length(message_type, config)

    if len(data) != expected_length:
        raise ValueError(
            f"{message_type.name} must be exactly "
            f"{expected_length} bytes; received {len(data)}"
        )

    offset = 1

    def read_field(length: int) -> bytes:
        nonlocal offset
        field_value = data[offset:offset + length]
        offset += length
        return field_value

    if message_type == MessageType.M1_AUTH_INIT:
        payload = M1Payload(
            h_d=read_field(config.sha256_size),
            n_d=read_field(config.nonce_size),
            config=config,
        )

    elif message_type == MessageType.M2_AUTH_CHALLENGE:
        payload = M2Payload(
            n_v=read_field(config.nonce_size),
            c_v_j=read_field(config.packed_challenge_size),
            a_v=read_field(config.sha256_size),
            config=config,
        )

    elif message_type == MessageType.M3_PUF_RESPONSE:
        payload = M3Payload(
            n_d2=read_field(config.nonce_size),
            s_d=read_field(config.bch_syndrome_size),
            config=config,
        )

    elif message_type == MessageType.M4_VERIFIER_CONFIRMATION:
        payload = M4Payload(
            n_a=read_field(config.nonce_size),
            c_a=read_field(config.nonce_size),
            t_a=read_field(config.authentication_tag_size),
            config=config,
        )

    elif message_type == MessageType.M5_DEVICE_CONFIRMATION:
        payload = M5Payload(
            n_b=read_field(config.nonce_size),
            c_b=read_field(config.nonce_size),
            t_b=read_field(config.authentication_tag_size),
            config=config,
        )

    elif message_type == MessageType.M6_CREDENTIAL_UPDATE_AUTH:
        payload = M6Payload(
            t_c=read_field(config.authentication_tag_size),
            config=config,
        )

    elif message_type == MessageType.M7_DEVICE_UPDATE_CONFIRMATION:
        payload = M7Payload(
            t_d=read_field(config.authentication_tag_size),
            config=config,
        )

    elif message_type == MessageType.M8_VERIFIER_UPDATE_CONFIRMATION:
        payload = M8Payload(
            t_v=read_field(config.authentication_tag_size),
            config=config,
        )

    else:
        raise ValueError(f"Unsupported message type: {message_type}")

    if offset != len(data):
        raise ValueError("Unexpected trailing bytes in serialized message")

    return ProtocolMessage(
        message_type=message_type,
        payload=payload,
    )
