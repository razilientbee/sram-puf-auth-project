
"""Transient Verifier authentication session context for V1.6."""

from dataclasses import dataclass, field

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.protocol_common.states import VerifierState
from puf_auth.verifier.credential_store import VerifierCredentialStore


@dataclass(slots=True)
class VerifierSession:
    """Hold transient state and material for one Verifier session."""

    credential_store: VerifierCredentialStore
    h_d: bytes
    config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG

    state: VerifierState = field(default=VerifierState.WAIT_AUTH_INIT)

    n_d: bytes | None = None
    n_v: bytes | None = None
    n_d2: bytes | None = None
    challenge_indices: tuple[int, ...] | None = None

    a_v: bytes | None = None
    puf_syndrome: bytes | None = None
    reconciled_response: bytes | None = None
    session_key: bytes | None = None

    derived_eid_d: bytes | None = None
    derived_eid_v: bytes | None = None
    derived_counter: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(
            self.credential_store,
            VerifierCredentialStore,
        ):
            raise TypeError(
                "credential_store must be a VerifierCredentialStore instance"
            )

        if not isinstance(self.config, ProtocolConfig):
            raise TypeError("config must be a ProtocolConfig instance")

        if not isinstance(self.h_d, bytes):
            raise TypeError("h_d must be bytes")

        if len(self.h_d) != self.config.sha256_size:
            raise ValueError(
                f"h_d must be exactly {self.config.sha256_size} bytes"
            )

        if not isinstance(self.state, VerifierState):
            raise TypeError("state must be a VerifierState instance")

        if self.state is not VerifierState.WAIT_AUTH_INIT:
            raise ValueError(
                "A new Verifier session must begin in WAIT_AUTH_INIT"
            )

        # Confirm that the supplied H_D identifies an enrolled Device.
        self.credential_store.get_record(self.h_d)

    def clear_transient_material(self) -> None:
        """Clear transient authentication material after session termination."""

        self.n_d = None
        self.n_v = None
        self.n_d2 = None
        self.challenge_indices = None

        self.a_v = None
        self.puf_syndrome = None
        self.reconciled_response = None
        self.session_key = None

        self.derived_eid_d = None
        self.derived_eid_v = None
        self.derived_counter = None
