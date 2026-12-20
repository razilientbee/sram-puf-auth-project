
"""Tests for SRAM PUF logical-to-physical mapping."""

import pytest

from puf_auth.puf.mapping.physical_mapping import (
    MappingEntry,
    PhysicalMappingError,
    build_physical_mapping,
)


def test_builds_mapping_with_sequential_logical_indices():
    mapping = build_physical_mapping([1, 4, 8, 15])

    assert tuple(entry.logical_index for entry in mapping) == (
        0, 1, 2, 3
    )


def test_maps_physical_bit_indices_correctly():
    mapping = build_physical_mapping([0, 1, 7, 8, 9, 2047])

    expected = [
        MappingEntry(0, 0, 0, 7),
        MappingEntry(1, 1, 0, 6),
        MappingEntry(2, 7, 0, 0),
        MappingEntry(3, 8, 1, 7),
        MappingEntry(4, 9, 1, 6),
        MappingEntry(5, 2047, 255, 0),
    ]

    assert list(mapping) == expected


def test_returns_immutable_tuple():
    mapping = build_physical_mapping([1, 2, 3])

    assert isinstance(mapping, tuple)

    with pytest.raises(TypeError):
        mapping[0] = MappingEntry(0, 4, 0, 3)


def test_mapping_entries_are_frozen():
    mapping = build_physical_mapping([1, 2, 3])

    with pytest.raises(AttributeError):
        mapping[0].logical_index = 10


def test_mapping_contains_exact_target_count():
    selected = list(range(1, 2048, 1))[:1511]

    mapping = build_physical_mapping(selected)

    assert len(mapping) == 1511


def test_mapping_preserves_selected_physical_indices():
    selected = [1, 4, 5, 8, 15, 2047]

    mapping = build_physical_mapping(selected)

    assert tuple(
        entry.physical_bit_index for entry in mapping
    ) == tuple(selected)


def test_empty_indices_are_rejected():
    with pytest.raises(
        PhysicalMappingError,
        match="cannot be empty",
    ):
        build_physical_mapping([])


@pytest.mark.parametrize(
    "invalid_indices",
    [
        None,
        "123",
        b"\x01\x02",
        bytearray(b"\x01\x02"),
        123,
    ],
)
def test_invalid_sequence_types_are_rejected(invalid_indices):
    with pytest.raises(PhysicalMappingError):
        build_physical_mapping(invalid_indices)


@pytest.mark.parametrize(
    "invalid_indices",
    [
        [1, 1, 2],
        [1, 4, 4],
        [0, 7, 7],
    ],
)
def test_duplicate_physical_indices_are_rejected(invalid_indices):
    with pytest.raises(
        PhysicalMappingError,
        match="unique",
    ):
        build_physical_mapping(invalid_indices)


@pytest.mark.parametrize(
    "invalid_indices",
    [
        [2, 1],
        [8, 7, 9],
        [100, 50, 200],
    ],
)
def test_unsorted_physical_indices_are_rejected(invalid_indices):
    with pytest.raises(
        PhysicalMappingError,
        match="ascending order",
    ):
        build_physical_mapping(invalid_indices)


@pytest.mark.parametrize(
    "invalid_indices",
    [
        [-1],
        [2048],
        [3000],
    ],
)
def test_out_of_range_indices_are_rejected(invalid_indices):
    with pytest.raises(
        PhysicalMappingError,
        match="outside the captured region",
    ):
        build_physical_mapping(invalid_indices)


@pytest.mark.parametrize(
    "invalid_indices",
    [
        [1.5],
        [True],
        ["1"],
        [None],
    ],
)
def test_non_integer_indices_are_rejected(invalid_indices):
    with pytest.raises(
        PhysicalMappingError,
        match="must be integers",
    ):
        build_physical_mapping(invalid_indices)


@pytest.mark.parametrize(
    "capture_byte_count",
    [0, -1, 1.5, True, "256", None],
)
def test_invalid_capture_byte_count_is_rejected(
    capture_byte_count,
):
    with pytest.raises(PhysicalMappingError):
        build_physical_mapping(
            [1, 2, 3],
            capture_byte_count=capture_byte_count,
        )


def test_custom_capture_size_is_supported():
    mapping = build_physical_mapping(
        [0, 7, 8, 15],
        capture_byte_count=2,
    )

    assert len(mapping) == 4
    assert mapping[-1].physical_bit_index == 15


def test_custom_capture_size_enforces_bounds():
    with pytest.raises(
        PhysicalMappingError,
        match="outside the captured region",
    ):
        build_physical_mapping(
            [16],
            capture_byte_count=2,
        )


def test_all_board_1_mapping_indices_are_within_capture_region():
    selected = list(range(1, 2048, 1))[:1511]

    mapping = build_physical_mapping(selected)

    assert all(
        0 <= entry.byte_offset < 256
        for entry in mapping
    )

    assert all(
        0 <= entry.bit_position <= 7
        for entry in mapping
    )


def test_logical_indices_are_contiguous():
    mapping = build_physical_mapping([1, 4, 10, 100, 2047])

    assert tuple(
        entry.logical_index for entry in mapping
    ) == tuple(range(len(mapping)))
