
"""Transient Device authentication session context for V1.6."""

from dataclasses import dataclass, field

from puf_auth.device.credential_store import DeviceCredentialStore
from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.protocol_common.states import DeviceState
from puf_auth.puf.provider import PufProvider


@dataclass(slots=True)
class DeviceSession:
    """Hold transient state and material for one Device session."""

    credential_store: DeviceCredentialStore
    puf_provider: PufProvider
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG

    state: DeviceState = field(default=DeviceState.AUTH_READY)

    n_d: bytes | None = None
    n_v: bytes | None = None
    n_d2: bytes | None = None
    challenge_indices: tuple[int, ...] | None = None

    a_v: bytes | None = None
    puf_response: bytes | None = None
    session_key: bytes | None = None

    derived_eid_d: bytes | None = None
    derived_eid_v: bytes | None = None
    derived_counter: int | None = None

    # Prevent duplicate M3 generation within the same session.
    m3_generated: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.credential_store, DeviceCredentialStore):
            raise TypeError(
                "credential_store must be a DeviceCredentialStore instance"
            )

        if not isinstance(self.puf_provider, PufProvider):
            raise TypeError(
                "puf_provider must be a PufProvider instance"
            )

        if not isinstance(self.config, ProtocolConfig):
            raise TypeError("config must be a ProtocolConfig instance")

        if self.puf_provider.config != self.config:
            raise ValueError(
                "PUF provider configuration must match session configuration"
            )

        if not isinstance(self.state, DeviceState):
            raise TypeError("state must be a DeviceState instance")

        if self.state is not DeviceState.AUTH_READY:
            raise ValueError(
                "A new Device session must begin in AUTH_READY"
            )

    def clear_transient_material(self) -> None:
        """Clear transient authentication material after session termination."""

        self.n_d = None
        self.n_v = None
        self.n_d2 = None
        self.challenge_indices = None

        self.a_v = None
        self.puf_response = None
        self.session_key = None

        self.derived_eid_d = None
        self.derived_eid_v = None
        self.derived_counter = None

        self.m3_generated = False
