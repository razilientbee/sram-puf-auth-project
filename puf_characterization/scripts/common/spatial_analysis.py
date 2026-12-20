
"""Analyze the spatial distribution of stable and variable SRAM positions."""

import numpy as np


class SpatialAnalysisError(ValueError):
    """Raised when spatial-analysis inputs are invalid."""


def calculate_spatial_distribution(
    bit_stability: dict,
    byte_stability: dict,
    block_size_bytes: int = 16,
) -> dict:
    """
    Summarize bit and byte stability across consecutive SRAM blocks.

    Bit and byte statistics must come from the corresponding functions
    in stability_analysis.py.

    The first bit of each byte follows the existing MSB-first ordering.
    """
    if not isinstance(bit_stability, dict):
        raise SpatialAnalysisError(
            "bit_stability must be a dictionary"
        )

    if not isinstance(byte_stability, dict):
        raise SpatialAnalysisError(
            "byte_stability must be a dictionary"
        )

    if (
        isinstance(block_size_bytes, bool)
        or not isinstance(block_size_bytes, int)
        or block_size_bytes <= 0
    ):
        raise SpatialAnalysisError(
            "block_size_bytes must be a positive integer"
        )

    required_bit_fields = {
        "bit_count",
        "majority_stability",
        "strict_stability",
    }
    required_byte_fields = {
        "byte_count",
        "strict_stability",
    }

    if not required_bit_fields.issubset(bit_stability):
        raise SpatialAnalysisError(
            "bit_stability is missing required fields"
        )

    if not required_byte_fields.issubset(byte_stability):
        raise SpatialAnalysisError(
            "byte_stability is missing required fields"
        )

    majority_stability = np.asarray(
        bit_stability["majority_stability"]
    )
    stable_bits = np.asarray(
        bit_stability["strict_stability"]
    )
    stable_bytes = np.asarray(
        byte_stability["strict_stability"]
    )

    bit_count = bit_stability["bit_count"]
    byte_count = byte_stability["byte_count"]

    if (
        isinstance(bit_count, bool)
        or not isinstance(bit_count, (int, np.integer))
        or bit_count <= 0
    ):
        raise SpatialAnalysisError("invalid bit_count")

    if (
        isinstance(byte_count, bool)
        or not isinstance(byte_count, (int, np.integer))
        or byte_count <= 0
    ):
        raise SpatialAnalysisError("invalid byte_count")

    if bit_count != byte_count * 8:
        raise SpatialAnalysisError(
            "bit_count must equal byte_count multiplied by 8"
        )

    if majority_stability.shape != (bit_count,):
        raise SpatialAnalysisError(
            "majority_stability has an incorrect shape"
        )

    if stable_bits.shape != (bit_count,):
        raise SpatialAnalysisError(
            "bit strict_stability has an incorrect shape"
        )

    if stable_bytes.shape != (byte_count,):
        raise SpatialAnalysisError(
            "byte strict_stability has an incorrect shape"
        )

    if not np.all(np.isfinite(majority_stability)):
        raise SpatialAnalysisError(
            "majority_stability contains non-finite values"
        )

    if not np.all(
        (majority_stability >= 0) & (majority_stability <= 1)
    ):
        raise SpatialAnalysisError(
            "majority_stability values must be between 0 and 1"
        )

    if not np.all((stable_bits == 0) | (stable_bits == 1)):
        raise SpatialAnalysisError(
            "bit strict_stability must contain only 0 and 1"
        )

    if not np.all((stable_bytes == 0) | (stable_bytes == 1)):
        raise SpatialAnalysisError(
            "byte strict_stability must contain only 0 and 1"
        )

    block_count = (
        byte_count + block_size_bytes - 1
    ) // block_size_bytes

    blocks = []

    for block_index in range(block_count):
        byte_start = block_index * block_size_bytes
        byte_end = min(
            byte_start + block_size_bytes,
            byte_count,
        )

        bit_start = byte_start * 8
        bit_end = byte_end * 8

        block_stable_bits = stable_bits[bit_start:bit_end]
        block_majority = majority_stability[bit_start:bit_end]
        block_stable_bytes = stable_bytes[byte_start:byte_end]

        block_bit_count = bit_end - bit_start
        block_byte_count = byte_end - byte_start

        stable_bit_count = int(np.count_nonzero(block_stable_bits))
        stable_byte_count = int(np.count_nonzero(block_stable_bytes))

        blocks.append(
            {
                "block_index": block_index,
                "byte_start": byte_start,
                "byte_end_exclusive": byte_end,
                "bit_start": bit_start,
                "bit_end_exclusive": bit_end,
                "byte_count": block_byte_count,
                "bit_count": block_bit_count,
                "stable_bit_count": stable_bit_count,
                "variable_bit_count": (
                    block_bit_count - stable_bit_count
                ),
                "mean_majority_stability": float(
                    np.mean(block_majority)
                ),
                "stable_byte_count": stable_byte_count,
                "variable_byte_count": (
                    block_byte_count - stable_byte_count
                ),
            }
        )

    return {
        "block_size_bytes": block_size_bytes,
        "block_count": block_count,
        "total_byte_count": byte_count,
        "total_bit_count": bit_count,
        "blocks": blocks,
    }
