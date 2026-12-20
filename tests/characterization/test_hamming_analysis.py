
import numpy as np
import pytest

from puf_characterization.scripts.common.hamming_analysis import (
    HammingAnalysisError,
    calculate_pairwise_hamming_distances,
)


def test_identical_observations_have_zero_distances():
    bits = np.zeros((3, 8), dtype=np.uint8)

    result = calculate_pairwise_hamming_distances(bits)

    expected = np.zeros((3, 3), dtype=np.int64)

    np.testing.assert_array_equal(result["distance_matrix"], expected)
    np.testing.assert_array_equal(
        result["normalized_distance_matrix"],
        np.zeros((3, 3)),
    )


def test_known_pairwise_distances():
    bits = np.array(
        [
            [0, 0, 0, 0],
            [1, 0, 1, 0],
            [1, 1, 1, 1],
        ],
        dtype=np.uint8,
    )

    result = calculate_pairwise_hamming_distances(bits)

    expected = np.array(
        [
            [0, 2, 4],
            [2, 0, 2],
            [4, 2, 0],
        ],
        dtype=np.int64,
    )

    np.testing.assert_array_equal(result["distance_matrix"], expected)


def test_distance_matrix_is_symmetric():
    bits = np.array(
        [
            [0, 0, 1, 1, 0],
            [1, 0, 1, 0, 1],
            [1, 1, 0, 0, 0],
        ],
        dtype=np.uint8,
    )

    result = calculate_pairwise_hamming_distances(bits)
    matrix = result["distance_matrix"]

    np.testing.assert_array_equal(matrix, matrix.T)


def test_distance_matrix_diagonal_is_zero():
    bits = np.array(
        [
            [0, 1, 0],
            [1, 1, 0],
            [1, 0, 1],
        ],
        dtype=np.uint8,
    )

    result = calculate_pairwise_hamming_distances(bits)

    np.testing.assert_array_equal(
        np.diag(result["distance_matrix"]),
        np.zeros(3, dtype=np.int64),
    )


def test_normalized_distances():
    bits = np.array(
        [
            [0, 0, 0, 0],
            [1, 0, 1, 0],
        ],
        dtype=np.uint8,
    )

    result = calculate_pairwise_hamming_distances(bits)

    expected = np.array(
        [
            [0.0, 0.5],
            [0.5, 0.0],
        ]
    )

    np.testing.assert_allclose(
        result["normalized_distance_matrix"],
        expected,
    )


def test_summary_statistics_use_unique_pairs():
    bits = np.array(
        [
            [0, 0, 0, 0],
            [1, 0, 1, 0],
            [1, 1, 1, 1],
        ],
        dtype=np.uint8,
    )

    result = calculate_pairwise_hamming_distances(bits)
    summary = result["summary"]

    assert summary["pair_count"] == 3
    assert summary["bit_count"] == 4
    assert summary["minimum"] == 2
    assert summary["maximum"] == 4
    assert summary["mean"] == pytest.approx(8 / 3)
    assert summary["standard_deviation"] == pytest.approx(
        np.std([2, 4, 2])
    )
    assert summary["normalized_mean"] == pytest.approx(2 / 3)


def test_two_observations():
    bits = np.array(
        [
            [0, 0, 0, 0],
            [1, 1, 1, 1],
        ],
        dtype=np.uint8,
    )

    result = calculate_pairwise_hamming_distances(bits)

    assert result["summary"]["pair_count"] == 1
    assert result["summary"]["minimum"] == 4
    assert result["summary"]["maximum"] == 4
    assert result["summary"]["mean"] == 4.0
    assert result["summary"]["standard_deviation"] == 0.0


def test_input_is_not_modified():
    bits = np.array(
        [
            [0, 1, 0],
            [1, 1, 0],
        ],
        dtype=np.uint8,
    )
    original = bits.copy()

    calculate_pairwise_hamming_distances(bits)

    np.testing.assert_array_equal(bits, original)


@pytest.mark.parametrize(
    "invalid_matrix",
    [
        [0, 1, 0],
        np.array([], dtype=np.uint8),
        np.empty((0, 8), dtype=np.uint8),
        np.empty((3, 0), dtype=np.uint8),
        np.array([[0, 1]], dtype=np.uint8),
        np.array([[0, 1], [1, 2]], dtype=np.uint8),
        np.array([[0.0, 1.0], [1.0, 0.0]]),
        np.array([[False, True], [True, False]], dtype=bool),
    ],
)
def test_rejects_invalid_bit_matrix(invalid_matrix):
    with pytest.raises(HammingAnalysisError):
        calculate_pairwise_hamming_distances(invalid_matrix)
