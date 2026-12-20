
"""Generate and validate a logical SRAM PUF reference and mapping."""

from dataclasses import dataclass

import numpy as np

from puf_auth.puf.mapping.physical_mapping import (
    MappingEntry,
    build_physical_mapping,
)
from puf_auth.puf.reference.selection import (
    ReferenceSelection,
    select_stable_positions,
)
from puf_characterization.scripts.common.stability_analysis import (
    calculate_bit_stability,
)


class ReferenceGenerationError(ValueError):
    """Raised when reference generation or validation fails."""


@dataclass(frozen=True)
class ReferenceGenerationResult:
    """Consolidated output of SRAM PUF reference generation."""

    selection: ReferenceSelection
    mapping: tuple[MappingEntry, ...]
    reference_bits: tuple[int, ...]
    capture_count: int
    capture_byte_count: int
    matching_capture_count: int
    mismatch_capture_count: int
    total_mismatches: int
    maximum_mismatches: int


def generate_reference(
    bit_matrix: np.ndarray,
    target_count: int = 1511,
) -> ReferenceGenerationResult:
    """
    Generate a stable logical PUF reference and Device mapping.

    Rows represent independent raw SRAM observations.
    Columns represent physical bit offsets in MSB-first order.

    The function:
        1. Validates the capture matrix.
        2. Calculates bit-level stability.
        3. Selects strictly stable positions.
        4. Builds the logical-to-physical mapping.
        5. Extracts selected responses from every observation.
        6. Checks every selected response against the reference.

    No files are written by this function.

    Args:
        bit_matrix:
            Two-dimensional NumPy array containing binary captures.
        target_count:
            Required number of logical PUF positions.

    Returns:
        ReferenceGenerationResult containing the reference,
        mapping and consistency-validation statistics.
    """
    if not isinstance(bit_matrix, np.ndarray):
        raise ReferenceGenerationError(
            "bit_matrix must be a NumPy array"
        )

    if bit_matrix.ndim != 2:
        raise ReferenceGenerationError(
            "bit_matrix must be two-dimensional"
        )

    if bit_matrix.shape[0] == 0 or bit_matrix.shape[1] == 0:
        raise ReferenceGenerationError(
            "bit_matrix cannot be empty"
        )

    if not np.issubdtype(bit_matrix.dtype, np.integer):
        raise ReferenceGenerationError(
            "bit_matrix must contain integer bit values"
        )

    if not np.all((bit_matrix == 0) | (bit_matrix == 1)):
        raise ReferenceGenerationError(
            "bit_matrix must contain only 0 and 1"
        )

    capture_count, total_bit_count = bit_matrix.shape

    if total_bit_count % 8 != 0:
        raise ReferenceGenerationError(
            "bit count must represent a whole number of bytes"
        )

    capture_byte_count = total_bit_count // 8

    # Calculate stability over all supplied observations.
    stability = calculate_bit_stability(bit_matrix)

    # Select the required number of strictly stable positions.
    try:
        selection = select_stable_positions(
            stability,
            target_count=target_count,
        )
    except ValueError as exc:
        raise ReferenceGenerationError(
            f"Reference-position selection failed: {exc}"
        ) from exc

    # Build the Device's logical-to-physical mapping.
    try:
        mapping = build_physical_mapping(
            selection.selected_physical_indices,
            capture_byte_count=capture_byte_count,
        )
    except ValueError as exc:
        raise ReferenceGenerationError(
            f"Physical mapping construction failed: {exc}"
        ) from exc

    if len(mapping) != target_count:
        raise ReferenceGenerationError(
            "mapping length does not match target position count"
        )

    if len(selection.reference_bits) != target_count:
        raise ReferenceGenerationError(
            "reference vector length does not match target count"
        )

    # Extract selected positions from every observation.
    selected_indices = np.asarray(
        selection.selected_physical_indices,
        dtype=np.int64,
    )

    selected_responses = bit_matrix[:, selected_indices].astype(
        np.uint8,
        copy=False,
    )

    reference_array = np.asarray(
        selection.reference_bits,
        dtype=np.uint8,
    )

    mismatch_counts = np.count_nonzero(
        selected_responses != reference_array,
        axis=1,
    )

    matching_capture_count = int(
        np.count_nonzero(mismatch_counts == 0)
    )

    mismatch_capture_count = (
        capture_count - matching_capture_count
    )

    total_mismatches = int(np.sum(mismatch_counts))
    maximum_mismatches = int(np.max(mismatch_counts))

    if mismatch_capture_count != 0:
        raise ReferenceGenerationError(
            "Selected reference positions are not consistent "
            "across all supplied observations"
        )

    if total_mismatches != 0:
        raise ReferenceGenerationError(
            "Selected responses contain unexpected mismatches"
        )

    return ReferenceGenerationResult(
        selection=selection,
        mapping=mapping,
        reference_bits=selection.reference_bits,
        capture_count=capture_count,
        capture_byte_count=capture_byte_count,
        matching_capture_count=matching_capture_count,
        mismatch_capture_count=mismatch_capture_count,
        total_mismatches=total_mismatches,
        maximum_mismatches=maximum_mismatches,
    )
