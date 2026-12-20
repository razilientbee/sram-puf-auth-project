
"""Select stable SRAM bit positions and construct a logical PUF reference."""

from dataclasses import dataclass

import numpy as np


class ReferenceSelectionError(ValueError):
    """Raised when stable-position selection cannot be completed."""


@dataclass(frozen=True)
class ReferenceSelection:
    """Result of deterministic stable-position selection."""

    observation_count: int
    total_bit_count: int
    target_position_count: int
    selected_physical_indices: tuple[int, ...]
    logical_to_physical: tuple[int, ...]
    reference_bits: tuple[int, ...]
    stability_threshold: float


def select_stable_positions(
    bit_stability: dict,
    target_count: int = 1511,
) -> ReferenceSelection:
    """
    Select stable SRAM positions using deterministic even spacing.

    Only positions that remained unchanged across all observations
    are eligible.

    Eligible physical bit indices are sorted in ascending order.
    Exactly target_count positions are then selected using evenly
    spaced indices, including the first and last eligible positions.

    Physical indices are zero-based bit offsets within the captured
    byte region, using MSB-first bit ordering. They are not absolute
    SRAM addresses.

    Args:
        bit_stability:
            Result returned by calculate_bit_stability().
        target_count:
            Required number of logical PUF positions.

    Returns:
        ReferenceSelection containing the selected positions,
        logical-to-physical mapping and reference bit vector.
    """
    if not isinstance(bit_stability, dict):
        raise ReferenceSelectionError(
            "bit_stability must be a dictionary"
        )

    if (
        isinstance(target_count, bool)
        or not isinstance(target_count, int)
        or target_count <= 0
    ):
        raise ReferenceSelectionError(
            "target_count must be a positive integer"
        )

    required_fields = {
        "observation_count",
        "bit_count",
        "majority_values",
        "strict_stability",
    }

    if not required_fields.issubset(bit_stability):
        raise ReferenceSelectionError(
            "bit_stability is missing required fields"
        )

    observation_count = bit_stability["observation_count"]
    bit_count = bit_stability["bit_count"]

    if (
        isinstance(observation_count, bool)
        or not isinstance(observation_count, (int, np.integer))
        or observation_count <= 0
    ):
        raise ReferenceSelectionError(
            "observation_count must be a positive integer"
        )

    if (
        isinstance(bit_count, bool)
        or not isinstance(bit_count, (int, np.integer))
        or bit_count <= 0
    ):
        raise ReferenceSelectionError(
            "bit_count must be a positive integer"
        )

    majority_values = np.asarray(
        bit_stability["majority_values"]
    )
    strict_stability = np.asarray(
        bit_stability["strict_stability"]
    )

    if majority_values.shape != (bit_count,):
        raise ReferenceSelectionError(
            "majority_values has an incorrect shape"
        )

    if strict_stability.shape != (bit_count,):
        raise ReferenceSelectionError(
            "strict_stability has an incorrect shape"
        )

    if not np.issubdtype(
        strict_stability.dtype, np.integer
    ):
        raise ReferenceSelectionError(
            "strict_stability must contain integer values"
        )

    if not np.all(
        (strict_stability == 0) | (strict_stability == 1)
    ):
        raise ReferenceSelectionError(
            "strict_stability must contain only 0 and 1"
        )

    if not np.issubdtype(
        majority_values.dtype, np.integer
    ):
        raise ReferenceSelectionError(
            "majority_values must contain integer values"
        )

    if not np.all(
        (majority_values == -1)
        | (majority_values == 0)
        | (majority_values == 1)
    ):
        raise ReferenceSelectionError(
            "majority_values must contain only -1, 0 and 1"
        )

    stable_indices = np.flatnonzero(
        strict_stability == 1
    )

    if stable_indices.size < target_count:
        raise ReferenceSelectionError(
            f"Insufficient stable positions: "
            f"{stable_indices.size} available, "
            f"{target_count} required"
        )

    if not np.all(majority_values[stable_indices] != -1):
        raise ReferenceSelectionError(
            "stable positions cannot have tied majority values"
        )

    # Select evenly spaced indices from the sorted eligible positions.
    eligible_count = int(stable_indices.size)

    if target_count == 1:
        selection_offsets = np.array(
            [0],
            dtype=np.int64,
        )
    else:
        # Round half up, avoiding Python's banker's rounding.
        numerators = (
            np.arange(target_count, dtype=np.int64)
            * (eligible_count - 1)
        )
        selection_offsets = (
            2 * numerators + (target_count - 1)
        ) // (2 * (target_count - 1))

    selected_indices = stable_indices[selection_offsets]

    if selected_indices.size != target_count:
        raise ReferenceSelectionError(
            "selection produced an incorrect number of positions"
        )

    if np.unique(selected_indices).size != target_count:
        raise ReferenceSelectionError(
            "selection produced duplicate physical positions"
        )

    reference_values = majority_values[selected_indices]

    if not np.all(
        (reference_values == 0) | (reference_values == 1)
    ):
        raise ReferenceSelectionError(
            "reference vector contains invalid bit values"
        )

    selected_physical_indices = tuple(
        int(index) for index in selected_indices
    )

    reference_bits = tuple(
        int(value) for value in reference_values
    )

    return ReferenceSelection(
        observation_count=int(observation_count),
        total_bit_count=int(bit_count),
        target_position_count=target_count,
        selected_physical_indices=selected_physical_indices,
        logical_to_physical=selected_physical_indices,
        reference_bits=reference_bits,
        stability_threshold=1.0,
    )
