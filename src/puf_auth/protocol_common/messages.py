
"""Message identifiers and validated message container for V1.6."""

from dataclasses import dataclass
from enum import IntEnum
from typing import TypeAlias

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


class MessageType(IntEnum):
    """Wire-level message identifiers defined by V1.6."""

    M1_AUTH_INIT = 0x01
    M2_AUTH_CHALLENGE = 0x02
    M3_PUF_RESPONSE = 0x03
    M4_VERIFIER_CONFIRMATION = 0x04
    M5_DEVICE_CONFIRMATION = 0x05
    M6_CREDENTIAL_UPDATE_AUTH = 0x06
    M7_DEVICE_UPDATE_CONFIRMATION = 0x07
    M8_VERIFIER_UPDATE_CONFIRMATION = 0x08


PayloadType: TypeAlias = (
    M1Payload
    | M2Payload
    | M3Payload
    | M4Payload
    | M5Payload
    | M6Payload
    | M7Payload
    | M8Payload
)


MESSAGE_PAYLOAD_TYPES: dict[MessageType, type] = {
    MessageType.M1_AUTH_INIT: M1Payload,
    MessageType.M2_AUTH_CHALLENGE: M2Payload,
    MessageType.M3_PUF_RESPONSE: M3Payload,
    MessageType.M4_VERIFIER_CONFIRMATION: M4Payload,
    MessageType.M5_DEVICE_CONFIRMATION: M5Payload,
    MessageType.M6_CREDENTIAL_UPDATE_AUTH: M6Payload,
    MessageType.M7_DEVICE_UPDATE_CONFIRMATION: M7Payload,
    MessageType.M8_VERIFIER_UPDATE_CONFIRMATION: M8Payload,
}

MESSAGE_IDS: dict[str, int] = {
    message_type.name: int(message_type)
    for message_type in MessageType
}


@dataclass(frozen=True, slots=True)
class ProtocolMessage:
    """A message identifier paired with its corresponding payload."""

    message_type: MessageType
    payload: PayloadType

    def __post_init__(self) -> None:
        """Validate message identifier and payload correspondence."""

        if isinstance(self.message_type, bool):
            raise TypeError("message_type must be a MessageType or integer ID")

        if not isinstance(self.message_type, (MessageType, int)):
            raise TypeError("message_type must be a MessageType or integer ID")

        try:
            normalized_type = MessageType(self.message_type)
        except ValueError as exc:
            raise ValueError(
                f"Unknown protocol message identifier: {self.message_type}"
            ) from exc

        object.__setattr__(self, "message_type", normalized_type)

        expected_payload_type = MESSAGE_PAYLOAD_TYPES[normalized_type]

        if not isinstance(self.payload, expected_payload_type):
            raise TypeError(
                f"{normalized_type.name} requires "
                f"{expected_payload_type.__name__}; "
                f"received {type(self.payload).__name__}"
            )
