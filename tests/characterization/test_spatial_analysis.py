
import numpy as np
import pytest

from puf_characterization.scripts.common.spatial_analysis import (
    SpatialAnalysisError,
    calculate_spatial_distribution,
)
from puf_characterization.scripts.common.stability_analysis import (
    calculate_bit_stability,
    calculate_byte_stability,
)


def make_statistics(captures):
    bit_matrix = np.stack(
        [
            np.unpackbits(
                np.frombuffer(capture, dtype=np.uint8),
                bitorder="big",
            )
            for capture in captures
        ],
        axis=0,
    )

    return (
        calculate_bit_stability(bit_matrix),
        calculate_byte_stability(captures),
    )


def test_spatial_distribution_single_block():
    captures = [
        bytes([0xAA] * 16),
        bytes([0xAA] * 16),
    ]

    bit_stats, byte_stats = make_statistics(captures)

    result = calculate_spatial_distribution(bit_stats, byte_stats)

    assert result["block_count"] == 1
    assert result["total_byte_count"] == 16
    assert result["total_bit_count"] == 128

    block = result["blocks"][0]

    assert block["byte_start"] == 0
    assert block["byte_end_exclusive"] == 16
    assert block["stable_bit_count"] == 128
    assert block["variable_bit_count"] == 0
    assert block["mean_majority_stability"] == 1.0
    assert block["stable_byte_count"] == 16
    assert block["variable_byte_count"] == 0


def test_spatial_distribution_multiple_blocks():
    captures = [
        bytes([0x00] * 32),
        bytes([0x00] * 16 + [0xFF] * 16),
    ]

    bit_stats, byte_stats = make_statistics(captures)

    result = calculate_spatial_distribution(
        bit_stats,
        byte_stats,
        block_size_bytes=16,
    )

    assert result["block_count"] == 2

    first, second = result["blocks"]

    assert first["byte_start"] == 0
    assert first["byte_end_exclusive"] == 16
    assert first["stable_bit_count"] == 128
    assert first["stable_byte_count"] == 16

    assert second["byte_start"] == 16
    assert second["byte_end_exclusive"] == 32
    assert second["stable_bit_count"] == 0
    assert second["variable_bit_count"] == 128
    assert second["stable_byte_count"] == 0
    assert second["variable_byte_count"] == 16


def test_spatial_distribution_partial_final_block():
    captures = [
        bytes([0xA5] * 20),
        bytes([0xA5] * 20),
    ]

    bit_stats, byte_stats = make_statistics(captures)

    result = calculate_spatial_distribution(
        bit_stats,
        byte_stats,
        block_size_bytes=16,
    )

    assert result["block_count"] == 2
    assert result["blocks"][0]["byte_count"] == 16
    assert result["blocks"][1]["byte_count"] == 4
    assert result["blocks"][1]["bit_count"] == 32
    assert result["blocks"][1]["stable_bit_count"] == 32


def test_spatial_distribution_custom_block_size():
    captures = [
        bytes([0x00] * 12),
        bytes([0x00] * 12),
    ]

    bit_stats, byte_stats = make_statistics(captures)

    result = calculate_spatial_distribution(
        bit_stats,
        byte_stats,
        block_size_bytes=4,
    )

    assert result["block_size_bytes"] == 4
    assert result["block_count"] == 3

    for block in result["blocks"]:
        assert block["byte_count"] == 4
        assert block["bit_count"] == 32


def test_spatial_distribution_mixed_bit_and_byte_stability():
    captures = [
        bytes([0x00, 0x00]),
        bytes([0x01, 0x00]),
    ]

    bit_stats, byte_stats = make_statistics(captures)

    result = calculate_spatial_distribution(
        bit_stats,
        byte_stats,
        block_size_bytes=2,
    )

    block = result["blocks"][0]

    assert block["stable_bit_count"] == 15
    assert block["variable_bit_count"] == 1
    assert block["stable_byte_count"] == 1
    assert block["variable_byte_count"] == 1


@pytest.mark.parametrize(
    "block_size",
    [0, -1, 1.5, True, "16", None],
)
def test_rejects_invalid_block_size(block_size):
    captures = [bytes(4), bytes(4)]
    bit_stats, byte_stats = make_statistics(captures)

    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution(
            bit_stats,
            byte_stats,
            block_size_bytes=block_size,
        )


def test_rejects_non_dictionary_statistics():
    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution([], {})

    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution({}, [])


def test_rejects_missing_required_fields():
    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution(
            {"bit_count": 8},
            {"byte_count": 1, "strict_stability": np.array([1])},
        )

    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution(
            {
                "bit_count": 8,
                "majority_stability": np.ones(8),
                "strict_stability": np.ones(8),
            },
            {"byte_count": 1},
        )


def test_rejects_inconsistent_bit_and_byte_counts():
    bit_stats = {
        "bit_count": 16,
        "majority_stability": np.ones(16),
        "strict_stability": np.ones(16),
    }
    byte_stats = {
        "byte_count": 1,
        "strict_stability": np.ones(1),
    }

    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution(bit_stats, byte_stats)


def test_rejects_incorrect_array_shapes():
    bit_stats = {
        "bit_count": 8,
        "majority_stability": np.ones(7),
        "strict_stability": np.ones(8),
    }
    byte_stats = {
        "byte_count": 1,
        "strict_stability": np.ones(1),
    }

    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution(bit_stats, byte_stats)


@pytest.mark.parametrize(
    "invalid_majority",
    [
        np.array([np.nan] * 8),
        np.array([np.inf] * 8),
        np.array([-0.1] * 8),
        np.array([1.1] * 8),
    ],
)
def test_rejects_invalid_majority_stability(invalid_majority):
    bit_stats = {
        "bit_count": 8,
        "majority_stability": invalid_majority,
        "strict_stability": np.ones(8),
    }
    byte_stats = {
        "byte_count": 1,
        "strict_stability": np.ones(1),
    }

    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution(bit_stats, byte_stats)


def test_rejects_non_binary_strict_stability():
    bit_stats = {
        "bit_count": 8,
        "majority_stability": np.ones(8),
        "strict_stability": np.array([0, 0, 0, 0, 0, 0, 0, 2]),
    }
    byte_stats = {
        "byte_count": 1,
        "strict_stability": np.ones(1),
    }

    with pytest.raises(SpatialAnalysisError):
        calculate_spatial_distribution(bit_stats, byte_stats)
