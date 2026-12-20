
"""Verifier-side credential and PUF reference management for V1.6."""

from dataclasses import dataclass, field
from hashlib import sha256

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)

MAX_COUNTER = (1 << 64) - 1


@dataclass(frozen=True, slots=True)
class VerifierCredentialVersion:
    """One committed or pending version of a Device's credentials."""

    eid_d: bytes
    eid_v: bytes
    counter: int

    def __post_init__(self) -> None:
        if not isinstance(self.eid_d, bytes):
            raise TypeError("eid_d must be bytes")

        if not isinstance(self.eid_v, bytes):
            raise TypeError("eid_v must be bytes")

        if len(self.eid_d) != 16:
            raise ValueError("eid_d must be exactly 16 bytes")

        if len(self.eid_v) != 16:
            raise ValueError("eid_v must be exactly 16 bytes")

        if type(self.counter) is not int:
            raise TypeError("counter must be an integer")

        if not 0 <= self.counter <= MAX_COUNTER:
            raise ValueError("counter must be an unsigned 64-bit integer")


@dataclass(frozen=True, slots=True)
class VerifierDeviceRecord:
    """Verifier's record for one enrolled Device."""

    active: VerifierCredentialVersion
    reference_bits: tuple[int, ...]
    config: ProtocolConfig = field(
        default=DEFAULT_PROTOCOL_CONFIG,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        if not isinstance(self.config, ProtocolConfig):
            raise TypeError("config must be a ProtocolConfig instance")

        if not isinstance(self.active, VerifierCredentialVersion):
            raise TypeError(
                "active must be a VerifierCredentialVersion instance"
            )

        if not isinstance(self.reference_bits, tuple):
            raise TypeError("reference_bits must be a tuple")

        if len(self.reference_bits) != self.config.n_puf:
            raise ValueError(
                f"reference_bits must contain exactly "
                f"{self.config.n_puf} bits"
            )

        if any(type(bit) is not int or bit not in (0, 1)
               for bit in self.reference_bits):
            raise ValueError("reference_bits must contain only integer bits 0 or 1")

    @property
    def h_d(self) -> bytes:
        """Return SHA-256 of the active Device pseudonym for lookup."""

        return sha256(self.active.eid_d).digest()


class VerifierCredentialState:
    """Manage one Device's active and pending Verifier credentials."""

    def __init__(self, record: VerifierDeviceRecord) -> None:
        if not isinstance(record, VerifierDeviceRecord):
            raise TypeError("record must be a VerifierDeviceRecord instance")

        self._record = record
        self._pending: VerifierCredentialVersion | None = None

    @property
    def record(self) -> VerifierDeviceRecord:
        """Return the enrolled Device record and active credentials."""

        return self._record

    @property
    def active(self) -> VerifierCredentialVersion:
        return self._record.active

    @property
    def pending(self) -> VerifierCredentialVersion | None:
        return self._pending

    @property
    def has_pending(self) -> bool:
        return self._pending is not None

    def stage_pending(
        self,
        credentials: VerifierCredentialVersion,
    ) -> None:
        """Stage next credentials without changing the active record."""

        if not isinstance(credentials, VerifierCredentialVersion):
            raise TypeError(
                "credentials must be a VerifierCredentialVersion instance"
            )

        if self._pending is not None:
            raise RuntimeError("A credential update is already pending")

        if self.active.counter == MAX_COUNTER:
            raise OverflowError("Credential generation counter exhausted")

        if credentials.counter != self.active.counter + 1:
            raise ValueError(
                "Pending counter must equal active counter plus one"
            )

        if credentials.eid_d == self.active.eid_d:
            raise ValueError("Pending eid_d must differ from active eid_d")

        if credentials.eid_v == self.active.eid_v:
            raise ValueError("Pending eid_v must differ from active eid_v")

        self._pending = credentials

    def commit_pending(self) -> VerifierDeviceRecord:
        """Commit pending credentials after successful M7 validation."""

        if self._pending is None:
            raise RuntimeError("No pending credentials to commit")

        self._record = VerifierDeviceRecord(
            active=self._pending,
            reference_bits=self._record.reference_bits,
            config=self._record.config,
        )
        self._pending = None

        return self._record

    def discard_pending(self) -> None:
        """Discard pending credentials without changing the active record."""

        if self._pending is None:
            raise RuntimeError("No pending credentials to discard")

        self._pending = None
