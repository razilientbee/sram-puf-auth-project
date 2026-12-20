
"""Calculate bit-level and byte-level stability across SRAM captures."""

import numpy as np


class StabilityAnalysisError(ValueError):
    """Raised when capture data is invalid for stability analysis."""


def _validate_bit_matrix(bit_matrix: np.ndarray) -> np.ndarray:
    """Validate a two-dimensional binary capture matrix."""
    if not isinstance(bit_matrix, np.ndarray):
        raise StabilityAnalysisError("bit_matrix must be a NumPy array")

    if bit_matrix.ndim != 2:
        raise StabilityAnalysisError(
            "bit_matrix must be a two-dimensional array"
        )

    if bit_matrix.shape[0] == 0 or bit_matrix.shape[1] == 0:
        raise StabilityAnalysisError(
            "bit_matrix must contain observations and bit positions"
        )

    if not np.issubdtype(bit_matrix.dtype, np.integer):
        raise StabilityAnalysisError(
            "bit_matrix must contain integer bit values"
        )

    if not np.all((bit_matrix == 0) | (bit_matrix == 1)):
        raise StabilityAnalysisError(
            "bit_matrix may contain only 0 and 1"
        )

    return bit_matrix.astype(np.uint8, copy=False)


def calculate_bit_stability(bit_matrix: np.ndarray) -> dict:
    """
    Calculate bit-level stability statistics.

    Returns arrays indexed by bit position:
        zero_counts
        one_counts
        majority_values (-1 indicates a tie)
        majority_stability
        strict_stability
    """
    bits = _validate_bit_matrix(bit_matrix)

    observation_count = bits.shape[0]

    zero_counts = np.count_nonzero(bits == 0, axis=0)
    one_counts = np.count_nonzero(bits == 1, axis=0)

    majority_values = np.full(bits.shape[1], -1, dtype=np.int8)
    majority_values[zero_counts > one_counts] = 0
    majority_values[one_counts > zero_counts] = 1

    majority_stability = (
        np.maximum(zero_counts, one_counts) / observation_count
    )

    strict_stability = (
        (zero_counts == observation_count)
        | (one_counts == observation_count)
    ).astype(np.uint8)

    return {
        "observation_count": observation_count,
        "bit_count": bits.shape[1],
        "zero_counts": zero_counts,
        "one_counts": one_counts,
        "majority_values": majority_values,
        "majority_stability": majority_stability,
        "strict_stability": strict_stability,
    }


def calculate_byte_stability(
    captures: list[bytes],
) -> dict:
    """
    Calculate byte-level stability across raw captures.

    Each capture must contain the same number of bytes.

    Returns:
        observation_count
        byte_count
        unique_value_counts
        strict_stability
    """
    if not isinstance(captures, (list, tuple)) or not captures:
        raise StabilityAnalysisError(
            "captures must be a non-empty list or tuple"
        )

    if any(not isinstance(capture, bytes) for capture in captures):
        raise StabilityAnalysisError(
            "every capture must be bytes"
        )

    byte_count = len(captures[0])

    if byte_count == 0:
        raise StabilityAnalysisError("captures cannot be empty")

    if any(len(capture) != byte_count for capture in captures):
        raise StabilityAnalysisError(
            "all captures must have the same byte count"
        )

    byte_matrix = np.stack(
        [
            np.frombuffer(capture, dtype=np.uint8)
            for capture in captures
        ],
        axis=0,
    )

    unique_value_counts = np.array(
        [
            len(np.unique(byte_matrix[:, position]))
            for position in range(byte_count)
        ],
        dtype=np.uint64,
    )

    strict_stability = (
        unique_value_counts == 1
    ).astype(np.uint8)

    return {
        "observation_count": len(captures),
        "byte_count": byte_count,
        "unique_value_counts": unique_value_counts,
        "strict_stability": strict_stability,
    }
