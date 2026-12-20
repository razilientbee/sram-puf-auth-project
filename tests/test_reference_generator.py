
"""Tests for SRAM PUF reference generation."""

import numpy as np
import pytest

from puf_auth.puf.reference.generator import (
    ReferenceGenerationError,
    generate_reference,
)


def make_bit_matrix(
    observation_count=100,
    bit_count=2048,
    stable_count=1536,
):
    """Create a synthetic capture matrix with known stable positions."""
    rng = np.random.default_rng(20261220)

    matrix = rng.integers(
        0,
        2,
        size=(observation_count, bit_count),
        dtype=np.uint8,
    )

    if stable_count > bit_count:
        raise ValueError("stable_count cannot exceed bit_count")

    # Make the first stable_count positions identical in every capture.
    reference = rng.integers(
        0,
        2,
        size=stable_count,
        dtype=np.uint8,
    )

    matrix[:, :stable_count] = reference

    return matrix


def test_generates_reference_with_default_target_count():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    assert len(result.reference_bits) == 1511
    assert result.selection.target_position_count == 1511


def test_generates_correct_number_of_mapping_entries():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    assert len(result.mapping) == 1511


def test_reference_contains_only_binary_values():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    assert all(bit in (0, 1) for bit in result.reference_bits)


def test_selected_positions_are_strictly_stable():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    selected = np.asarray(
        result.selection.selected_physical_indices,
        dtype=np.int64,
    )

    assert np.all(
        matrix[:, selected] == matrix[0, selected]
    )


def test_mapping_matches_selected_physical_indices():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    mapping_indices = tuple(
        entry.physical_bit_index
        for entry in result.mapping
    )

    assert mapping_indices == (
        result.selection.selected_physical_indices
    )


def test_mapping_logical_indices_are_contiguous():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    assert tuple(
        entry.logical_index for entry in result.mapping
    ) == tuple(range(1511))


def test_mapping_byte_offsets_and_bit_positions_are_correct():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    for entry in result.mapping:
        assert entry.byte_offset == entry.physical_bit_index // 8
        assert entry.bit_position == (
            7 - entry.physical_bit_index % 8
        )


def test_capture_metadata_is_correct():
    matrix = make_bit_matrix(observation_count=100)

    result = generate_reference(matrix)

    assert result.capture_count == 100
    assert result.capture_byte_count == 256


def test_all_captures_match_generated_reference():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    assert result.matching_capture_count == 100
    assert result.mismatch_capture_count == 0
    assert result.total_mismatches == 0
    assert result.maximum_mismatches == 0


def test_reference_generation_is_deterministic():
    matrix = make_bit_matrix()

    first = generate_reference(matrix)
    second = generate_reference(matrix)

    assert first == second


def test_custom_target_count_is_supported():
    matrix = make_bit_matrix()

    result = generate_reference(
        matrix,
        target_count=1200,
    )

    assert len(result.reference_bits) == 1200
    assert len(result.mapping) == 1200


def test_insufficient_stable_positions_are_rejected():
    matrix = make_bit_matrix(stable_count=1500)

    with pytest.raises(
        ReferenceGenerationError,
        match="Insufficient stable positions",
    ):
        generate_reference(matrix, target_count=1511)


def test_invalid_input_type_is_rejected():
    with pytest.raises(
        ReferenceGenerationError,
        match="NumPy array",
    ):
        generate_reference([[0, 1], [1, 0]])


def test_one_dimensional_matrix_is_rejected():
    matrix = np.zeros(2048, dtype=np.uint8)

    with pytest.raises(
        ReferenceGenerationError,
        match="two-dimensional",
    ):
        generate_reference(matrix)


def test_empty_matrix_is_rejected():
    matrix = np.empty((0, 2048), dtype=np.uint8)

    with pytest.raises(
        ReferenceGenerationError,
        match="cannot be empty",
    ):
        generate_reference(matrix)


def test_matrix_with_zero_bit_positions_is_rejected():
    matrix = np.empty((10, 0), dtype=np.uint8)

    with pytest.raises(
        ReferenceGenerationError,
        match="cannot be empty",
    ):
        generate_reference(matrix)


def test_non_integer_matrix_is_rejected():
    matrix = np.zeros((10, 2048), dtype=float)

    with pytest.raises(
        ReferenceGenerationError,
        match="integer bit values",
    ):
        generate_reference(matrix)


def test_non_binary_matrix_is_rejected():
    matrix = np.zeros((10, 2048), dtype=np.uint8)
    matrix[0, 0] = 2

    with pytest.raises(
        ReferenceGenerationError,
        match="only 0 and 1",
    ):
        generate_reference(matrix)


def test_non_byte_aligned_matrix_is_rejected():
    matrix = np.zeros((10, 15), dtype=np.uint8)

    with pytest.raises(
        ReferenceGenerationError,
        match="whole number of bytes",
    ):
        generate_reference(matrix)


def test_single_observation_can_generate_reference():
    matrix = make_bit_matrix(
        observation_count=1,
        stable_count=1536,
    )

    result = generate_reference(matrix)

    assert result.capture_count == 1
    assert result.matching_capture_count == 1
    assert result.mismatch_capture_count == 0


def test_mapping_stays_within_capture_region():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    assert all(
        0 <= entry.physical_bit_index < 2048
        for entry in result.mapping
    )


def test_selected_positions_are_unique():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    indices = result.selection.selected_physical_indices

    assert len(indices) == len(set(indices))


def test_reference_vector_matches_selected_matrix_values():
    matrix = make_bit_matrix()

    result = generate_reference(matrix)

    indices = np.asarray(
        result.selection.selected_physical_indices,
        dtype=np.int64,
    )

    expected = tuple(
        int(value) for value in matrix[0, indices]
    )

    assert result.reference_bits == expected


def test_reference_generation_supports_custom_capture_size():
    matrix = make_bit_matrix(
        observation_count=20,
        bit_count=1024,
        stable_count=800,
    )

    result = generate_reference(
        matrix,
        target_count=700,
    )

    assert result.capture_byte_count == 128
    assert len(result.reference_bits) == 700
    assert len(result.mapping) == 700
