
"""Tests for deterministic SRAM PUF reference-position selection."""

import numpy as np
import pytest

from puf_auth.puf.reference.selection import (
    ReferenceSelectionError,
    select_stable_positions,
)


def make_stability_result(
    bit_count=2048,
    stable_indices=None,
    observation_count=100,
):
    """Create a controlled bit-stability result for testing."""
    strict_stability = np.zeros(bit_count, dtype=np.uint8)
    majority_values = np.full(bit_count, -1, dtype=np.int8)

    if stable_indices is None:
        stable_indices = np.arange(1536)

    stable_indices = np.asarray(stable_indices, dtype=np.int64)

    strict_stability[stable_indices] = 1
    majority_values[stable_indices] = (
        stable_indices % 2
    ).astype(np.int8)

    return {
        "observation_count": observation_count,
        "bit_count": bit_count,
        "majority_values": majority_values,
        "strict_stability": strict_stability,
    }


def test_selects_exact_target_count():
    result = make_stability_result()

    selection = select_stable_positions(
        result,
        target_count=1511,
    )

    assert selection.target_position_count == 1511
    assert len(selection.selected_physical_indices) == 1511
    assert len(selection.reference_bits) == 1511


def test_selects_only_strictly_stable_positions():
    result = make_stability_result()

    selection = select_stable_positions(result)

    assert all(
        result["strict_stability"][index] == 1
        for index in selection.selected_physical_indices
    )


def test_selected_indices_are_strictly_increasing():
    result = make_stability_result()

    selection = select_stable_positions(result)

    indices = selection.selected_physical_indices

    assert indices == tuple(sorted(indices))
    assert len(set(indices)) == len(indices)


def test_first_and_last_eligible_positions_are_selected():
    result = make_stability_result()

    selection = select_stable_positions(result)

    assert selection.selected_physical_indices[0] == 0
    assert selection.selected_physical_indices[-1] == 1535


def test_selection_is_deterministic():
    result = make_stability_result()

    first = select_stable_positions(result)
    second = select_stable_positions(result)

    assert first == second


def test_reference_bits_match_selected_majority_values():
    result = make_stability_result()

    selection = select_stable_positions(result)

    expected = tuple(
        int(result["majority_values"][index])
        for index in selection.selected_physical_indices
    )

    assert selection.reference_bits == expected


def test_logical_to_physical_mapping_matches_selection():
    result = make_stability_result()

    selection = select_stable_positions(result)

    assert (
        selection.logical_to_physical
        == selection.selected_physical_indices
    )


def test_selection_uses_strict_stability_threshold():
    result = make_stability_result()

    selection = select_stable_positions(result)

    assert selection.stability_threshold == 1.0


def test_exactly_target_count_of_stable_positions():
    stable_indices = np.arange(1511)
    result = make_stability_result(
        stable_indices=stable_indices,
    )

    selection = select_stable_positions(result)

    assert selection.selected_physical_indices == tuple(
        range(1511)
    )


def test_insufficient_stable_positions_are_rejected():
    result = make_stability_result(
        stable_indices=np.arange(1510),
    )

    with pytest.raises(
        ReferenceSelectionError,
        match="Insufficient stable positions",
    ):
        select_stable_positions(result)


@pytest.mark.parametrize(
    "target_count",
    [0, -1, 1.5, True, "1511", None],
)
def test_invalid_target_count_is_rejected(target_count):
    result = make_stability_result()

    with pytest.raises(ReferenceSelectionError):
        select_stable_positions(
            result,
            target_count=target_count,
        )


@pytest.mark.parametrize(
    "invalid_input",
    [None, [], (), "invalid"],
)
def test_invalid_stability_container_is_rejected(invalid_input):
    with pytest.raises(ReferenceSelectionError):
        select_stable_positions(invalid_input)


def test_missing_required_field_is_rejected():
    result = make_stability_result()
    del result["majority_values"]

    with pytest.raises(
        ReferenceSelectionError,
        match="missing required fields",
    ):
        select_stable_positions(result)


def test_incorrect_majority_values_shape_is_rejected():
    result = make_stability_result()
    result["majority_values"] = np.zeros(100)

    with pytest.raises(
        ReferenceSelectionError,
        match="incorrect shape",
    ):
        select_stable_positions(result)


def test_incorrect_strict_stability_shape_is_rejected():
    result = make_stability_result()
    result["strict_stability"] = np.zeros(100)

    with pytest.raises(
        ReferenceSelectionError,
        match="incorrect shape",
    ):
        select_stable_positions(result)


def test_non_binary_strict_stability_is_rejected():
    result = make_stability_result()
    result["strict_stability"][10] = 2

    with pytest.raises(
        ReferenceSelectionError,
        match="only 0 and 1",
    ):
        select_stable_positions(result)


def test_invalid_majority_value_is_rejected():
    result = make_stability_result()
    result["majority_values"][10] = 2

    with pytest.raises(
        ReferenceSelectionError,
        match="only -1, 0 and 1",
    ):
        select_stable_positions(result)


def test_stable_position_with_tied_majority_is_rejected():
    result = make_stability_result()
    result["majority_values"][10] = -1

    with pytest.raises(
        ReferenceSelectionError,
        match="tied majority values",
    ):
        select_stable_positions(result)


def test_invalid_observation_count_is_rejected():
    result = make_stability_result()
    result["observation_count"] = 0

    with pytest.raises(
        ReferenceSelectionError,
        match="observation_count",
    ):
        select_stable_positions(result)


def test_invalid_bit_count_is_rejected():
    result = make_stability_result()
    result["bit_count"] = 0

    with pytest.raises(
        ReferenceSelectionError,
        match="bit_count",
    ):
        select_stable_positions(result)


def test_metadata_is_preserved():
    result = make_stability_result(
        observation_count=100,
    )

    selection = select_stable_positions(result)

    assert selection.observation_count == 100
    assert selection.total_bit_count == 2048
    assert selection.target_position_count == 1511


def test_single_position_selection():
    result = make_stability_result(
        bit_count=8,
        stable_indices=np.array([3, 5, 7]),
    )

    selection = select_stable_positions(
        result,
        target_count=1,
    )

    assert selection.selected_physical_indices == (3,)
    assert selection.reference_bits == (1,)
