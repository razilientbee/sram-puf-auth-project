
"""Private persistence utilities for SRAM PUF reference artifacts."""

import csv
import os
import tempfile
from pathlib import Path
from typing import Any

from puf_auth.protocol_common.storage import (
    StorageError,
    atomic_write_json,
    load_json,
)


class ReferencePersistenceError(StorageError):
    """Raised when PUF reference persistence or validation fails."""


def save_reference_vector(
    path: str | Path,
    reference_bits: tuple[int, ...],
    board_id: str,
    observation_count: int,
    stability_threshold: float = 1.0,
) -> None:
    """Save the logical reference vector for Verifier-side use."""

    if not isinstance(reference_bits, (tuple, list)):
        raise ReferencePersistenceError(
            "reference_bits must be a tuple or list"
        )

    if not reference_bits:
        raise ReferencePersistenceError(
            "reference_bits cannot be empty"
        )

    if any(
        isinstance(bit, bool) or not isinstance(bit, int) or bit not in (0, 1)
        for bit in reference_bits
    ):
        raise ReferencePersistenceError(
            "reference_bits must contain only integer 0 or 1 values"
        )

    if not isinstance(board_id, str) or not board_id.strip():
        raise ReferencePersistenceError(
            "board_id must be a non-empty string"
        )

    if (
        isinstance(observation_count, bool)
        or not isinstance(observation_count, int)
        or observation_count <= 0
    ):
        raise ReferencePersistenceError(
            "observation_count must be a positive integer"
        )

    if (
        isinstance(stability_threshold, bool)
        or not isinstance(stability_threshold, (int, float))
        or not 0.0 <= stability_threshold <= 1.0
    ):
        raise ReferencePersistenceError(
            "stability_threshold must be between 0 and 1"
        )

    data: dict[str, Any] = {
        "format_version": 1,
        "board_id": board_id,
        "n_puf": len(reference_bits),
        "observation_count": observation_count,
        "selection_policy": {
            "stability_threshold": float(stability_threshold),
            "ordering": "ascending_physical_bit_index",
            "selection": "deterministic_even_spacing",
            "rounding": "nearest_integer_half_up",
        },
        "reference_bits": "".join(
            str(bit) for bit in reference_bits
        ),
    }

    try:
        atomic_write_json(path, data)
    except StorageError as exc:
        raise ReferencePersistenceError(
            f"Unable to save reference vector: {path}"
        ) from exc


def load_reference_vector(
    path: str | Path,
) -> dict[str, Any]:
    """Load and validate a Verifier-side logical reference vector."""

    try:
        data = load_json(path)
    except (StorageError, OSError) as exc:
        raise ReferencePersistenceError(
            f"Unable to load reference vector: {path}"
        ) from exc

    if data.get("format_version") != 1:
        raise ReferencePersistenceError(
            "Unsupported reference-vector format version"
        )

    board_id = data.get("board_id")
    if not isinstance(board_id, str) or not board_id.strip():
        raise ReferencePersistenceError(
            "Invalid board identifier in reference vector"
        )

    n_puf = data.get("n_puf")
    if (
        isinstance(n_puf, bool)
        or not isinstance(n_puf, int)
        or n_puf <= 0
    ):
        raise ReferencePersistenceError(
            "Invalid n_puf in reference vector"
        )

    observation_count = data.get("observation_count")
    if (
        isinstance(observation_count, bool)
        or not isinstance(observation_count, int)
        or observation_count <= 0
    ):
        raise ReferencePersistenceError(
            "Invalid observation count in reference vector"
        )

    policy = data.get("selection_policy")
    if not isinstance(policy, dict):
        raise ReferencePersistenceError(
            "Invalid selection policy in reference vector"
        )

    reference_bits = data.get("reference_bits")
    if not isinstance(reference_bits, str):
        raise ReferencePersistenceError(
            "Reference bits must be stored as a binary string"
        )

    if len(reference_bits) != n_puf:
        raise ReferencePersistenceError(
            "Reference-vector length does not match n_puf"
        )

    if any(bit not in "01" for bit in reference_bits):
        raise ReferencePersistenceError(
            "Reference vector contains non-binary characters"
        )

    return data


def save_device_mapping(
    path: str | Path,
    mapping: tuple,
) -> None:
    """Save the Device-side logical-to-physical mapping as CSV."""

    if not isinstance(mapping, (tuple, list)) or not mapping:
        raise ReferencePersistenceError(
            "mapping must be a non-empty tuple or list"
        )

    parent = Path(path).parent

    if not parent.exists():
        raise ReferencePersistenceError(
            f"Mapping directory does not exist: {parent}"
        )

    temporary_path: Path | None = None

    try:
        file_descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{Path(path).name}.",
            suffix=".tmp",
            dir=parent,
            text=True,
        )

        temporary_path = Path(temporary_name)

        with os.fdopen(
            file_descriptor,
            "w",
            encoding="utf-8",
            newline="",
        ) as file:
            os.chmod(temporary_path, 0o600)

            writer = csv.writer(file)
            writer.writerow(
                [
                    "logical_index",
                    "physical_bit_index",
                    "byte_offset",
                    "bit_position",
                ]
            )

            for expected_index, entry in enumerate(mapping):
                if entry.logical_index != expected_index:
                    raise ReferencePersistenceError(
                        "Mapping logical indices must be contiguous"
                    )

                if (
                    entry.byte_offset
                    != entry.physical_bit_index // 8
                ):
                    raise ReferencePersistenceError(
                        "Mapping byte offset is inconsistent"
                    )

                if (
                    entry.bit_position
                    != 7 - (entry.physical_bit_index % 8)
                ):
                    raise ReferencePersistenceError(
                        "Mapping bit position is inconsistent"
                    )

                writer.writerow(
                    [
                        entry.logical_index,
                        entry.physical_bit_index,
                        entry.byte_offset,
                        entry.bit_position,
                    ]
                )

            file.flush()
            os.fsync(file.fileno())

        os.replace(temporary_path, path)
        temporary_path = None

        directory_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    except ReferencePersistenceError:
        raise

    except (OSError, TypeError, ValueError, AttributeError) as exc:
        raise ReferencePersistenceError(
            f"Unable to save Device mapping: {path}"
        ) from exc

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


def load_device_mapping(path: str | Path) -> tuple[dict[str, int], ...]:
    """Load and validate the Device-side mapping CSV."""

    entries: list[dict[str, int]] = []

    try:
        with Path(path).open(
            "r",
            encoding="utf-8",
            newline="",
        ) as file:
            reader = csv.DictReader(file)

            expected_headers = [
                "logical_index",
                "physical_bit_index",
                "byte_offset",
                "bit_position",
            ]

            if reader.fieldnames != expected_headers:
                raise ReferencePersistenceError(
                    "Invalid Device mapping CSV headers"
                )

            for expected_index, row in enumerate(reader):
                try:
                    entry = {
                        key: int(row[key])
                        for key in expected_headers
                    }
                except (TypeError, ValueError, KeyError) as exc:
                    raise ReferencePersistenceError(
                        "Invalid integer value in Device mapping"
                    ) from exc

                if entry["logical_index"] != expected_index:
                    raise ReferencePersistenceError(
                        "Mapping logical indices must be contiguous"
                    )

                if entry["physical_bit_index"] < 0:
                    raise ReferencePersistenceError(
                        "Physical bit indices cannot be negative"
                    )

                if entry["byte_offset"] != (
                    entry["physical_bit_index"] // 8
                ):
                    raise ReferencePersistenceError(
                        "Mapping byte offset is inconsistent"
                    )

                if entry["bit_position"] != (
                    7 - entry["physical_bit_index"] % 8
                ):
                    raise ReferencePersistenceError(
                        "Mapping bit position is inconsistent"
                    )

                entries.append(entry)

    except ReferencePersistenceError:
        raise

    except OSError as exc:
        raise ReferencePersistenceError(
            f"Unable to load Device mapping: {path}"
        ) from exc

    if not entries:
        raise ReferencePersistenceError(
            "Device mapping cannot be empty"
        )

    physical_indices = [
        entry["physical_bit_index"] for entry in entries
    ]

    if physical_indices != sorted(set(physical_indices)):
        raise ReferencePersistenceError(
            "Physical bit indices must be unique and ascending"
        )

    return tuple(entries)
