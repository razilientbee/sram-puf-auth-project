
import numpy as np
import pytest

from puf_characterization.scripts.common.stability_analysis import (
    StabilityAnalysisError,
    calculate_bit_stability,
    calculate_byte_stability,
)


def test_bit_stability_all_zeros():
    bits = np.zeros((5, 8), dtype=np.uint8)

    result = calculate_bit_stability(bits)

    assert result["observation_count"] == 5
    assert result["bit_count"] == 8
    np.testing.assert_array_equal(result["zero_counts"], [5] * 8)
    np.testing.assert_array_equal(result["one_counts"], [0] * 8)
    np.testing.assert_array_equal(result["majority_values"], [0] * 8)
    np.testing.assert_array_equal(
        result["majority_stability"], [1.0] * 8
    )
    np.testing.assert_array_equal(result["strict_stability"], [1] * 8)


def test_bit_stability_all_ones():
    bits = np.ones((5, 8), dtype=np.uint8)

    result = calculate_bit_stability(bits)

    np.testing.assert_array_equal(result["zero_counts"], [0] * 8)
    np.testing.assert_array_equal(result["one_counts"], [5] * 8)
    np.testing.assert_array_equal(result["majority_values"], [1] * 8)
    np.testing.assert_array_equal(
        result["majority_stability"], [1.0] * 8
    )
    np.testing.assert_array_equal(result["strict_stability"], [1] * 8)


def test_bit_stability_variable_bits():
    bits = np.array(
        [
            [0, 0, 1, 1],
            [0, 1, 1, 0],
            [0, 0, 0, 1],
            [1, 0, 1, 0],
        ],
        dtype=np.uint8,
    )

    result = calculate_bit_stability(bits)

    np.testing.assert_array_equal(result["zero_counts"], [3, 3, 1, 2])
    np.testing.assert_array_equal(result["one_counts"], [1, 1, 3, 2])
    np.testing.assert_array_equal(result["majority_values"], [0, 0, 1, -1])
    np.testing.assert_allclose(
        result["majority_stability"],
        [0.75, 0.75, 0.75, 0.50],
    )
    np.testing.assert_array_equal(result["strict_stability"], [0, 0, 0, 0])


def test_bit_stability_tie_is_not_assigned_majority():
    bits = np.array(
        [
            [0, 1],
            [1, 0],
        ],
        dtype=np.uint8,
    )

    result = calculate_bit_stability(bits)

    np.testing.assert_array_equal(result["majority_values"], [-1, -1])
    np.testing.assert_array_equal(
        result["majority_stability"], [0.5, 0.5]
    )
    np.testing.assert_array_equal(result["strict_stability"], [0, 0])


def test_bit_stability_with_one_observation():
    bits = np.array([[0, 1, 0, 1]], dtype=np.uint8)

    result = calculate_bit_stability(bits)

    np.testing.assert_array_equal(result["majority_values"], [0, 1, 0, 1])
    np.testing.assert_array_equal(
        result["majority_stability"], [1.0] * 4
    )
    np.testing.assert_array_equal(result["strict_stability"], [1] * 4)


def test_bit_stability_does_not_modify_input():
    bits = np.array(
        [
            [0, 1, 0],
            [1, 1, 0],
        ],
        dtype=np.uint8,
    )
    original = bits.copy()

    calculate_bit_stability(bits)

    np.testing.assert_array_equal(bits, original)


@pytest.mark.parametrize(
    "invalid_matrix",
    [
        [0, 1, 0],
        np.array([], dtype=np.uint8),
        np.empty((0, 8), dtype=np.uint8),
        np.empty((4, 0), dtype=np.uint8),
        np.array([[0, 1], [1, 2]], dtype=np.uint8),
        np.array([[0.0, 1.0]], dtype=np.float64),
        np.array([[False, True]], dtype=bool),
        np.array([["0", "1"]]),
        np.array([["0", "1"], ["1", "0"]]),
    ],
)
def test_bit_stability_rejects_invalid_matrix(invalid_matrix):
    with pytest.raises(StabilityAnalysisError):
        calculate_bit_stability(invalid_matrix)


def test_byte_stability_all_identical():
    captures = [
        bytes([0xA5, 0x00, 0xFF]),
        bytes([0xA5, 0x00, 0xFF]),
        bytes([0xA5, 0x00, 0xFF]),
    ]

    result = calculate_byte_stability(captures)

    assert result["observation_count"] == 3
    assert result["byte_count"] == 3
    np.testing.assert_array_equal(result["unique_value_counts"], [1, 1, 1])
    np.testing.assert_array_equal(result["strict_stability"], [1, 1, 1])


def test_byte_stability_all_different():
    captures = [
        bytes([0x00, 0x11]),
        bytes([0x01, 0x22]),
        bytes([0x02, 0x33]),
    ]

    result = calculate_byte_stability(captures)

    np.testing.assert_array_equal(result["unique_value_counts"], [3, 3])
    np.testing.assert_array_equal(result["strict_stability"], [0, 0])


def test_byte_stability_mixed_positions():
    captures = [
        bytes([0xAA, 0x00, 0x11]),
        bytes([0xAA, 0x01, 0x11]),
        bytes([0xAA, 0x00, 0x22]),
    ]

    result = calculate_byte_stability(captures)

    np.testing.assert_array_equal(result["unique_value_counts"], [1, 2, 2])
    np.testing.assert_array_equal(result["strict_stability"], [1, 0, 0])


def test_byte_stability_rejects_empty_collection():
    with pytest.raises(StabilityAnalysisError):
        calculate_byte_stability([])


@pytest.mark.parametrize(
    "captures",
    [
        b"\x00",
        "capture",
        [bytearray(4)],
        [None],
        [bytes(4), bytes(3)],
        [b"", b""],
    ],
)
def test_byte_stability_rejects_invalid_captures(captures):
    with pytest.raises(StabilityAnalysisError):
        calculate_byte_stability(captures)


def test_byte_stability_does_not_modify_captures():
    captures = [
        bytes([0xA5, 0x00]),
        bytes([0xA5, 0x01]),
    ]
    original = list(captures)

    calculate_byte_stability(captures)

    assert captures == original
