
"""Protocol lifecycle state identifiers for V1.6."""

from enum import Enum


class DeviceState(str, Enum):
    """Security-relevant lifecycle states of the Device."""

    AUTH_READY = "AUTH_READY"
    WAIT_AUTH_CHALLENGE = "WAIT_AUTH_CHALLENGE"
    WAIT_KEY_CONFIRMATION = "WAIT_KEY_CONFIRMATION"
    ESTABLISHED = "ESTABLISHED"
    SYNC_READY = "SYNC_READY"
    FAILED = "FAILED"
    SYNC_FAILED = "SYNC_FAILED"


class VerifierState(str, Enum):
    """Security-relevant lifecycle states of the Verifier."""

    WAIT_AUTH_INIT = "WAIT_AUTH_INIT"
    WAIT_PUF_RESPONSE = "WAIT_PUF_RESPONSE"
    WAIT_KEY_CONFIRMATION = "WAIT_KEY_CONFIRMATION"
    ESTABLISHED = "ESTABLISHED"
    WAIT_SYNC_MESSAGE = "WAIT_SYNC_MESSAGE"
    AUTH_READY = "AUTH_READY"
    FAILED = "FAILED"
    SYNC_FAILED = "SYNC_FAILED"
