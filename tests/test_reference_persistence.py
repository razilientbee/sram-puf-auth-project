
"""Tests for private PUF reference and mapping persistence."""

import json
import os
from pathlib import Path

import pytest

from puf_auth.puf.mapping.physical_mapping import (
    build_physical_mapping,
)
from puf_auth.puf.reference.persistence import (
    ReferencePersistenceError,
    load_device_mapping,
    load_reference_vector,
    save_device_mapping,
    save_reference_vector,
)


@pytest.fixture
def reference_bits():
    return tuple([0, 1, 1, 0, 1, 0, 0, 1])


@pytest.fixture
def physical_mapping():
    return build_physical_mapping((1, 4, 5, 8, 10, 12, 15, 20))


def test_reference_vector_save_load_round_trip(
    tmp_path,
    reference_bits,
):
    path = tmp_path / "reference_vector.json"

    save_reference_vector(
        path=path,
        reference_bits=reference_bits,
        board_id="board_01",
        observation_count=100,
    )

    loaded = load_reference_vector(path)

    assert loaded["format_version"] == 1
    assert loaded["board_id"] == "board_01"
    assert loaded["n_puf"] == 8
    assert loaded["observation_count"] == 100
    assert loaded["reference_bits"] == "01101001"


def test_reference_vector_contains_selection_metadata(
    tmp_path,
    reference_bits,
):
    path = tmp_path / "reference_vector.json"

    save_reference_vector(
        path,
        reference_bits,
        "board_01",
        100,
    )

    loaded = load_reference_vector(path)

    assert loaded["selection_policy"]["stability_threshold"] == 1.0
    assert (
        loaded["selection_policy"]["ordering"]
        == "ascending_physical_bit_index"
    )
    assert (
        loaded["selection_policy"]["selection"]
        == "deterministic_even_spacing"
    )
    assert (
        loaded["selection_policy"]["rounding"]
        == "nearest_integer_half_up"
    )


def test_reference_vector_file_permissions(
    tmp_path,
    reference_bits,
):
    path = tmp_path / "reference_vector.json"

    save_reference_vector(
        path,
        reference_bits,
        "board_01",
        100,
    )

    assert os.stat(path).st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "invalid_bits",
    [
        (),
        (0, 1, 2),
        (0, 1, True),
        (0, 1, "0"),
        "0101",
        [0, 1, 0.0],
    ],
)
def test_save_reference_vector_rejects_invalid_bits(
    tmp_path,
    invalid_bits,
):
    with pytest.raises(ReferencePersistenceError):
        save_reference_vector(
            tmp_path / "reference.json",
            invalid_bits,
            "board_01",
            100,
        )


@pytest.mark.parametrize(
    "board_id",
    [
        "",
        "   ",
        None,
        1,
    ],
)
def test_save_reference_vector_rejects_invalid_board_id(
    tmp_path,
    board_id,
):
    with pytest.raises(ReferencePersistenceError):
        save_reference_vector(
            tmp_path / "reference.json",
            (0, 1, 0, 1),
            board_id,
            100,
        )


@pytest.mark.parametrize(
    "observation_count",
    [
        0,
        -1,
        True,
        1.5,
        "100",
    ],
)
def test_save_reference_vector_rejects_invalid_observation_count(
    tmp_path,
    observation_count,
):
    with pytest.raises(ReferencePersistenceError):
        save_reference_vector(
            tmp_path / "reference.json",
            (0, 1, 0, 1),
            "board_01",
            observation_count,
        )


@pytest.mark.parametrize(
    "threshold",
    [
        -0.1,
        1.1,
        True,
        "1.0",
    ],
)
def test_save_reference_vector_rejects_invalid_threshold(
    tmp_path,
    threshold,
):
    with pytest.raises(ReferencePersistenceError):
        save_reference_vector(
            tmp_path / "reference.json",
            (0, 1, 0, 1),
            "board_01",
            100,
            stability_threshold=threshold,
        )


def test_load_reference_vector_rejects_wrong_format_version(
    tmp_path,
):
    path = tmp_path / "reference.json"
    path.write_text(
        json.dumps(
            {
                "format_version": 2,
                "board_id": "board_01",
                "n_puf": 4,
                "observation_count": 100,
                "selection_policy": {},
                "reference_bits": "0101",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_reference_vector(path)


@pytest.mark.parametrize(
    "reference_bits",
    [
        "010",
        "01x1",
        [0, 1, 0, 1],
        "",
    ],
)
def test_load_reference_vector_rejects_invalid_bits(
    tmp_path,
    reference_bits,
):
    path = tmp_path / "reference.json"
    path.write_text(
        json.dumps(
            {
                "format_version": 1,
                "board_id": "board_01",
                "n_puf": 4,
                "observation_count": 100,
                "selection_policy": {},
                "reference_bits": reference_bits,
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_reference_vector(path)


def test_load_reference_vector_rejects_invalid_n_puf(
    tmp_path,
):
    path = tmp_path / "reference.json"
    path.write_text(
        json.dumps(
            {
                "format_version": 1,
                "board_id": "board_01",
                "n_puf": True,
                "observation_count": 100,
                "selection_policy": {},
                "reference_bits": "0101",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_reference_vector(path)


def test_load_reference_vector_rejects_missing_selection_policy(
    tmp_path,
):
    path = tmp_path / "reference.json"
    path.write_text(
        json.dumps(
            {
                "format_version": 1,
                "board_id": "board_01",
                "n_puf": 4,
                "observation_count": 100,
                "reference_bits": "0101",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_reference_vector(path)


def test_device_mapping_save_load_round_trip(
    tmp_path,
    physical_mapping,
):
    path = tmp_path / "device_mapping.csv"

    save_device_mapping(path, physical_mapping)
    loaded = load_device_mapping(path)

    assert len(loaded) == len(physical_mapping)

    for actual, expected in zip(loaded, physical_mapping):
        assert actual == {
            "logical_index": expected.logical_index,
            "physical_bit_index": expected.physical_bit_index,
            "byte_offset": expected.byte_offset,
            "bit_position": expected.bit_position,
        }


def test_device_mapping_file_permissions(
    tmp_path,
    physical_mapping,
):
    path = tmp_path / "device_mapping.csv"

    save_device_mapping(path, physical_mapping)

    assert os.stat(path).st_mode & 0o777 == 0o600


def test_device_mapping_csv_headers(
    tmp_path,
    physical_mapping,
):
    path = tmp_path / "device_mapping.csv"

    save_device_mapping(path, physical_mapping)

    header = path.read_text(encoding="utf-8").splitlines()[0]

    assert header == (
        "logical_index,physical_bit_index,byte_offset,bit_position"
    )


def test_save_device_mapping_rejects_empty_mapping(tmp_path):
    with pytest.raises(ReferencePersistenceError):
        save_device_mapping(
            tmp_path / "mapping.csv",
            (),
        )


def test_save_device_mapping_rejects_inconsistent_mapping(
    tmp_path,
):
    class InvalidEntry:
        logical_index = 0
        physical_bit_index = 9
        byte_offset = 0
        bit_position = 6

    with pytest.raises(ReferencePersistenceError):
        save_device_mapping(
            tmp_path / "mapping.csv",
            (InvalidEntry(),),
        )


def test_load_device_mapping_rejects_invalid_headers(
    tmp_path,
):
    path = tmp_path / "mapping.csv"
    path.write_text(
        "logical,physical,byte,bit\n0,1,0,6\n",
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_device_mapping(path)


def test_load_device_mapping_rejects_inconsistent_offsets(
    tmp_path,
):
    path = tmp_path / "mapping.csv"
    path.write_text(
        "logical_index,physical_bit_index,byte_offset,bit_position\n"
        "0,9,0,6\n",
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_device_mapping(path)


def test_load_device_mapping_rejects_non_contiguous_logical_indices(
    tmp_path,
):
    path = tmp_path / "mapping.csv"
    path.write_text(
        "logical_index,physical_bit_index,byte_offset,bit_position\n"
        "1,1,0,6\n",
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_device_mapping(path)


def test_load_device_mapping_rejects_duplicate_physical_indices(
    tmp_path,
):
    path = tmp_path / "mapping.csv"
    path.write_text(
        "logical_index,physical_bit_index,byte_offset,bit_position\n"
        "0,1,0,6\n"
        "1,1,0,6\n",
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_device_mapping(path)


def test_load_device_mapping_rejects_empty_file(
    tmp_path,
):
    path = tmp_path / "mapping.csv"
    path.write_text(
        "logical_index,physical_bit_index,byte_offset,bit_position\n",
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_device_mapping(path)


def test_load_device_mapping_rejects_malformed_integer(
    tmp_path,
):
    path = tmp_path / "mapping.csv"
    path.write_text(
        "logical_index,physical_bit_index,byte_offset,bit_position\n"
        "0,invalid,0,6\n",
        encoding="utf-8",
    )

    with pytest.raises(ReferencePersistenceError):
        load_device_mapping(path)