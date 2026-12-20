
"""Persistent Device credential storage for protocol V1.6."""

from pathlib import Path
from typing import Any

from puf_auth.device.credentials import (
    CredentialVersion,
    DeviceCredentialState,
)
from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.protocol_common.storage import (
    StorageError,
    atomic_write_json,
    load_json,
)


SCHEMA_VERSION = 1


class DeviceCredentialStore:
    """Persist active and pending Device credentials."""

    def __init__(
        self,
        path: str | Path,
        initial_credentials: CredentialVersion | None = None,
        config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
    ) -> None:
        if not isinstance(config, ProtocolConfig):
            raise TypeError("config must be a ProtocolConfig instance")

        self._path = Path(path)
        self._config = config

        try:
            data = load_json(self._path)
        except FileNotFoundError:
            if initial_credentials is None:
                raise

            if not isinstance(initial_credentials, CredentialVersion):
                raise TypeError(
                    "initial_credentials must be a CredentialVersion instance"
                )

            state = DeviceCredentialState(
                active=initial_credentials,
                config=self._config,
            )
            self._persist(state)
            self._state = state
        else:
            if initial_credentials is not None:
                raise ValueError(
                    "initial_credentials must not be supplied "
                    "when a storage file already exists"
                )

            self._state = self._deserialize(data)

    @property
    def active(self) -> CredentialVersion:
        """Return the currently committed credentials."""

        return self._state.active

    @property
    def pending(self) -> CredentialVersion | None:
        """Return pending credentials, if present."""

        return self._state.pending

    @property
    def has_pending(self) -> bool:
        return self._state.has_pending

    def stage_pending(self, credentials: CredentialVersion) -> None:
        """Persist a pending update without changing active credentials."""

        candidate = DeviceCredentialState(
            active=self._state.active,
            config=self._config,
        )
        candidate.stage_pending(credentials)

        self._persist(candidate)
        self._state = candidate

    def commit_pending(self) -> CredentialVersion:
        """Persist commitment after successful M8 validation."""

        if not self._state.has_pending:
            raise RuntimeError("No pending credentials to commit")

        candidate = DeviceCredentialState(
            active=self._state.pending,
            config=self._config,
        )

        self._persist(candidate)
        self._state = candidate

        return self._state.active

    def discard_pending(self) -> None:
        """Persist removal of pending credentials."""

        if not self._state.has_pending:
            raise RuntimeError("No pending credentials to discard")

        candidate = DeviceCredentialState(
            active=self._state.active,
            config=self._config,
        )

        self._persist(candidate)
        self._state = candidate

    def _serialize(
        self,
        state: DeviceCredentialState,
    ) -> dict[str, Any]:
        """Convert credential state into a JSON-compatible object."""

        def encode_version(
            version: CredentialVersion | None,
        ) -> dict[str, Any] | None:
            if version is None:
                return None

            return {
                "eid_d": version.eid_d.hex(),
                "eid_v": version.eid_v.hex(),
                "counter": version.counter,
            }

        return {
            "schema_version": SCHEMA_VERSION,
            "active": encode_version(state.active),
            "pending": encode_version(state.pending),
        }

    def _deserialize(
        self,
        data: dict[str, Any],
    ) -> DeviceCredentialState:
        """Validate and restore credential state from JSON."""

        if set(data) != {"schema_version", "active", "pending"}:
            raise StorageError("Invalid Device credential storage fields")

        if type(data["schema_version"]) is not int:
            raise StorageError("Invalid storage schema version")

        if data["schema_version"] != SCHEMA_VERSION:
            raise StorageError("Unsupported Device credential schema version")

        def decode_version(
            value: Any,
            field_name: str,
        ) -> CredentialVersion | None:
            if value is None:
                return None

            if not isinstance(value, dict):
                raise StorageError(
                    f"{field_name} must be a JSON object or null"
                )

            if set(value) != {"eid_d", "eid_v", "counter"}:
                raise StorageError(
                    f"Invalid fields in {field_name} credentials"
                )

            eid_d = value["eid_d"]
            eid_v = value["eid_v"]

            if not isinstance(eid_d, str) or len(eid_d) != 32:
                raise StorageError(f"Invalid {field_name} eid_d encoding")

            if not isinstance(eid_v, str) or len(eid_v) != 32:
                raise StorageError(f"Invalid {field_name} eid_v encoding")

            try:
                return CredentialVersion(
                    eid_d=bytes.fromhex(eid_d),
                    eid_v=bytes.fromhex(eid_v),
                    counter=value["counter"],
                )
            except (TypeError, ValueError) as exc:
                raise StorageError(
                    f"Invalid {field_name} credential values"
                ) from exc

        active = decode_version(data["active"], "active")

        if active is None:
            raise StorageError("Active credentials cannot be null")

        pending = decode_version(data["pending"], "pending")

        state = DeviceCredentialState(
            active=active,
            config=self._config,
        )

        if pending is not None:
            try:
                state.stage_pending(pending)
            except (TypeError, ValueError, OverflowError, RuntimeError) as exc:
                raise StorageError(
                    "Invalid pending Device credentials"
                ) from exc

        return state

    def _persist(self, state: DeviceCredentialState) -> None:
        """Atomically persist a candidate credential state."""

        atomic_write_json(
            self._path,
            self._serialize(state),
        )
