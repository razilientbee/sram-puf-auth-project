
"""Calculate pairwise Hamming distances across SRAM PUF observations."""

import numpy as np


class HammingAnalysisError(ValueError):
    """Raised when input data is invalid for Hamming-distance analysis."""


def _validate_bit_matrix(bit_matrix: np.ndarray) -> np.ndarray:
    """Validate a two-dimensional binary capture matrix."""
    if not isinstance(bit_matrix, np.ndarray):
        raise HammingAnalysisError(
            "bit_matrix must be a NumPy array"
        )

    if bit_matrix.ndim != 2:
        raise HammingAnalysisError(
            "bit_matrix must be a two-dimensional array"
        )

    if bit_matrix.shape[0] < 2 or bit_matrix.shape[1] == 0:
        raise HammingAnalysisError(
            "at least two non-empty observations are required"
        )

    if not np.issubdtype(bit_matrix.dtype, np.integer):
        raise HammingAnalysisError(
            "bit_matrix must contain integer bit values"
        )

    if not np.all((bit_matrix == 0) | (bit_matrix == 1)):
        raise HammingAnalysisError(
            "bit_matrix may contain only 0 and 1"
        )

    return bit_matrix.astype(np.uint8, copy=False)


def calculate_pairwise_hamming_distances(
    bit_matrix: np.ndarray,
) -> dict:
    """
    Calculate pairwise Hamming distances between all observations.

    Rows represent observations and columns represent bit positions.

    Returns:
        distance_matrix:
            Symmetric integer matrix containing pairwise distances.
        normalized_distance_matrix:
            Pairwise distances divided by the total bit count.
        summary:
            Statistics calculated from unique observation pairs only.
    """
    bits = _validate_bit_matrix(bit_matrix)

    observation_count, bit_count = bits.shape

    # Compare every pair of observations across all bit positions.
    differences = bits[:, np.newaxis, :] != bits[np.newaxis, :, :]

    distance_matrix = np.count_nonzero(
        differences,
        axis=2,
    ).astype(np.int64)

    normalized_distance_matrix = distance_matrix / bit_count

    # Extract each unique pair once, excluding the diagonal.
    upper_triangle = distance_matrix[
        np.triu_indices(observation_count, k=1)
    ]

    summary = {
        "pair_count": int(upper_triangle.size),
        "bit_count": bit_count,
        "minimum": int(np.min(upper_triangle)),
        "maximum": int(np.max(upper_triangle)),
        "mean": float(np.mean(upper_triangle)),
        "standard_deviation": float(np.std(upper_triangle)),
        "normalized_mean": float(np.mean(upper_triangle) / bit_count),
    }

    return {
        "distance_matrix": distance_matrix,
        "normalized_distance_matrix": normalized_distance_matrix,
        "summary": summary,
    }
