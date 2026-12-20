
"""Device-side credential lifecycle management for V1.6."""

from dataclasses import dataclass

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)


MAX_COUNTER = (1 << 64) - 1


@dataclass(frozen=True, slots=True)
class CredentialVersion:
    """One complete version of the Device's evolving credentials."""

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


class DeviceCredentialState:
    """Manage active and pending Device credentials."""

    def __init__(
        self,
        active: CredentialVersion,
        config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
    ) -> None:
        if not isinstance(config, ProtocolConfig):
            raise TypeError("config must be a ProtocolConfig instance")

        if not isinstance(active, CredentialVersion):
            raise TypeError("active must be a CredentialVersion instance")

        self._active = active
        self._pending: CredentialVersion | None = None
        self._config = config

    @property
    def active(self) -> CredentialVersion:
        """Return the currently committed credentials."""

        return self._active

    @property
    def pending(self) -> CredentialVersion | None:
        """Return pending credentials, if an update is staged."""

        return self._pending

    @property
    def has_pending(self) -> bool:
        return self._pending is not None

    def stage_pending(self, credentials: CredentialVersion) -> None:
        """Stage the next credentials without changing active credentials."""

        if not isinstance(credentials, CredentialVersion):
            raise TypeError(
                "credentials must be a CredentialVersion instance"
            )

        if self._pending is not None:
            raise RuntimeError("A credential update is already pending")

        if self._active.counter == MAX_COUNTER:
            raise OverflowError("Credential generation counter exhausted")

        if credentials.counter != self._active.counter + 1:
            raise ValueError(
                "Pending counter must equal active counter plus one"
            )

        if credentials.eid_d == self._active.eid_d:
            raise ValueError("Pending eid_d must differ from active eid_d")

        if credentials.eid_v == self._active.eid_v:
            raise ValueError("Pending eid_v must differ from active eid_v")

        self._pending = credentials

    def commit_pending(self) -> CredentialVersion:
        """Commit pending credentials after successful M8 validation."""

        if self._pending is None:
            raise RuntimeError("No pending credentials to commit")

        self._active = self._pending
        self._pending = None

        return self._active

    def discard_pending(self) -> None:
        """Discard pending credentials without changing active credentials."""

        if self._pending is None:
            raise RuntimeError("No pending credentials to discard")

        self._pending = None
