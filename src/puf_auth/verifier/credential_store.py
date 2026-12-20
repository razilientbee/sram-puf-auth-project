
"""Persistent Verifier credential database for protocol V1.6."""

from pathlib import Path
from typing import Any

from puf_auth.protocol_common.config import (
    DEFAULT_PROTOCOL_CONFIG,
    ProtocolConfig,
)
from puf_auth.protocol_common.storage import (
    StorageError,
    atomic_write_json,
    load_json,
)
from puf_auth.verifier.credentials import (
    VerifierCredentialState,
    VerifierCredentialVersion,
    VerifierDeviceRecord,
)


SCHEMA_VERSION = 1


class VerifierCredentialStore:
    """Persist credential and PUF reference records for enrolled Devices."""

    def __init__(
        self,
        path: str | Path,
        config: ProtocolConfig = DEFAULT_PROTOCOL_CONFIG,
    ) -> None:
        if not isinstance(config, ProtocolConfig):
            raise TypeError("config must be a ProtocolConfig instance")

        self._path = Path(path)
        self._config = config
        self._states: dict[bytes, VerifierCredentialState] = {}

        try:
            data = load_json(self._path)
        except FileNotFoundError:
            self._persist(self._states)
        else:
            self._states = self._deserialize(data)

    def __len__(self) -> int:
        """Return the number of enrolled Device records."""

        return len(self._states)

    def add_device(self, record: VerifierDeviceRecord) -> None:
        """Persist a new enrolled Device record."""

        if not isinstance(record, VerifierDeviceRecord):
            raise TypeError("record must be a VerifierDeviceRecord instance")

        if record.config.n_puf != self._config.n_puf:
            raise ValueError(
                "Device record PUF domain does not match database configuration"
            )

        device_id = record.h_d

        if device_id in self._states:
            raise ValueError("Device record already exists")

        candidate = dict(self._states)
        candidate[device_id] = VerifierCredentialState(record)

        self._persist(candidate)
        self._states = candidate

    def get_record(self, h_d: bytes) -> VerifierDeviceRecord:
        """Return an enrolled Device record using its current H_D."""

        state = self._get_state(h_d)
        return state.record

    def get_pending(
        self,
        h_d: bytes,
    ) -> VerifierCredentialVersion | None:
        """Return pending credentials for an enrolled Device."""

        return self._get_state(h_d).pending

    def has_pending(self, h_d: bytes) -> bool:
        """Return whether an enrolled Device has pending credentials."""

        return self._get_state(h_d).has_pending

    def stage_pending(
        self,
        h_d: bytes,
        credentials: VerifierCredentialVersion,
    ) -> None:
        """Persist pending credentials without changing active credentials."""

        current = self._get_state(h_d)
        candidate_state = VerifierCredentialState(current.record)
        candidate_state.stage_pending(credentials)

        candidate = dict(self._states)
        candidate[h_d] = candidate_state

        self._persist(candidate)
        self._states = candidate

    def commit_pending(self, h_d: bytes) -> VerifierDeviceRecord:
        """Persist commitment after successful M7 validation."""

        current = self._get_state(h_d)
        candidate_state = VerifierCredentialState(current.record)

        if current.pending is None:
            raise RuntimeError("No pending credentials to commit")

        candidate_state.stage_pending(current.pending)
        candidate_state.commit_pending()

        candidate = dict(self._states)
        del candidate[h_d]

        new_h_d = candidate_state.record.h_d

        if new_h_d in candidate:
            raise StorageError(
                "Credential update would collide with an existing Device record"
            )

        candidate[new_h_d] = candidate_state

        self._persist(candidate)
        self._states = candidate

        return candidate_state.record

    def discard_pending(self, h_d: bytes) -> None:
        """Persist removal of pending credentials."""

        current = self._get_state(h_d)
        candidate_state = VerifierCredentialState(current.record)

        if current.pending is None:
            raise RuntimeError("No pending credentials to discard")

        candidate_state.stage_pending(current.pending)
        candidate_state.discard_pending()

        candidate = dict(self._states)
        candidate[h_d] = candidate_state

        self._persist(candidate)
        self._states = candidate

    def _get_state(self, h_d: bytes) -> VerifierCredentialState:
        """Retrieve one Device state using its current H_D."""

        if not isinstance(h_d, bytes):
            raise TypeError("h_d must be bytes")

        if len(h_d) != 32:
            raise ValueError("h_d must be exactly 32 bytes")

        try:
            return self._states[h_d]
        except KeyError:
            raise KeyError("No enrolled Device matches the supplied H_D") from None

    def _serialize(
        self,
        states: dict[bytes, VerifierCredentialState],
    ) -> dict[str, Any]:
        """Convert all Device records into a JSON-compatible object."""

        def encode_version(
            version: VerifierCredentialVersion | None,
        ) -> dict[str, Any] | None:
            if version is None:
                return None

            return {
                "eid_d": version.eid_d.hex(),
                "eid_v": version.eid_v.hex(),
                "counter": version.counter,
            }

        devices = []

        for state in states.values():
            devices.append({
                "active": encode_version(state.active),
                "pending": encode_version(state.pending),
                "reference_bits": "".join(
                    str(bit) for bit in state.record.reference_bits
                ),
            })

        return {
            "schema_version": SCHEMA_VERSION,
            "n_puf": self._config.n_puf,
            "devices": devices,
        }

    def _deserialize(
        self,
        data: dict[str, Any],
    ) -> dict[bytes, VerifierCredentialState]:
        """Validate and restore all enrolled Device records."""

        if set(data) != {"schema_version", "n_puf", "devices"}:
            raise StorageError("Invalid Verifier database fields")

        if type(data["schema_version"]) is not int:
            raise StorageError("Invalid storage schema version")

        if data["schema_version"] != SCHEMA_VERSION:
            raise StorageError("Unsupported Verifier database schema version")

        if type(data["n_puf"]) is not int:
            raise StorageError("Invalid PUF domain size in database")

        if data["n_puf"] != self._config.n_puf:
            raise StorageError(
                "Database PUF domain does not match configuration"
            )

        if not isinstance(data["devices"], list):
            raise StorageError("Database devices field must be a list")

        restored: dict[bytes, VerifierCredentialState] = {}

        def decode_version(
            value: Any,
            field_name: str,
        ) -> VerifierCredentialVersion | None:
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
                return VerifierCredentialVersion(
                    eid_d=bytes.fromhex(eid_d),
                    eid_v=bytes.fromhex(eid_v),
                    counter=value["counter"],
                )
            except (TypeError, ValueError) as exc:
                raise StorageError(
                    f"Invalid {field_name} credential values"
                ) from exc

        for entry in data["devices"]:
            if not isinstance(entry, dict):
                raise StorageError("Each Device entry must be a JSON object")

            if set(entry) != {"active", "pending", "reference_bits"}:
                raise StorageError("Invalid Device record fields")

            active = decode_version(entry["active"], "active")

            if active is None:
                raise StorageError("Active credentials cannot be null")

            reference_bits = entry["reference_bits"]

            if not isinstance(reference_bits, str):
                raise StorageError("reference_bits must be a string")

            if len(reference_bits) != self._config.n_puf:
                raise StorageError("Invalid reference vector length")

            if any(bit not in "01" for bit in reference_bits):
                raise StorageError("Reference vector contains invalid bits")

            record = VerifierDeviceRecord(
                active=active,
                reference_bits=tuple(
                    int(bit) for bit in reference_bits
                ),
                config=self._config,
            )

            state = VerifierCredentialState(record)

            pending = decode_version(entry["pending"], "pending")

            if pending is not None:
                try:
                    state.stage_pending(pending)
                except (TypeError, ValueError, OverflowError, RuntimeError) as exc:
                    raise StorageError(
                        "Invalid pending Verifier credentials"
                    ) from exc

            device_id = record.h_d

            if device_id in restored:
                raise StorageError("Duplicate Device identity in database")

            restored[device_id] = state

        return restored

    def _persist(
        self,
        states: dict[bytes, VerifierCredentialState],
    ) -> None:
        """Atomically persist the complete Verifier database."""

        atomic_write_json(
            self._path,
            self._serialize(states),
        )
