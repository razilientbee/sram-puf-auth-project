
"""Tests for runtime SRAM PUF response extraction."""

import pytest

from puf_auth.puf.extraction.response_extractor import (
    ResponseExtractionError,
    extract_challenge_response,
    extract_logical_response,
)
from puf_auth.puf.mapping.physical_mapping import (
    build_physical_mapping,
)


@pytest.fixture
def valid_mapping():
    """Create a valid 1511-position mapping for a 256-byte capture."""

    return build_physical_mapping(tuple(range(1, 1512)))


@pytest.fixture
def raw_capture():
    """Return a deterministic 256-byte test capture."""

    return bytes(range(256))


def test_extracts_logical_response_using_physical_mapping(
    raw_capture,
    valid_mapping,
):
    logical_bits = extract_logical_response(
        raw_capture,
        valid_mapping,
    )

    expected = tuple(
        (raw_capture[entry.byte_offset] >> entry.bit_position) & 1
        for entry in valid_mapping
    )

    assert len(logical_bits) == 1511
    assert logical_bits == expected


def test_supports_mapping_loaded_as_dictionaries(
    raw_capture,
    valid_mapping,
):
    mapping_dicts = tuple(
        {
            "logical_index": entry.logical_index,
            "physical_bit_index": entry.physical_bit_index,
            "byte_offset": entry.byte_offset,
            "bit_position": entry.bit_position,
        }
        for entry in valid_mapping
    )

    logical_bits = extract_logical_response(
        raw_capture,
        mapping_dicts,
    )

    assert len(logical_bits) == 1511


def test_extracts_challenge_bits_in_challenge_order():
    logical_bits = tuple(index % 2 for index in range(1511))
    challenge_indices = tuple(range(255, -1, -1))

    response = extract_challenge_response(
        logical_bits,
        challenge_indices,
    )

    expected_bits = tuple(
        logical_bits[index] for index in challenge_indices
    )

    expected = bytearray(32)

    for position, bit in enumerate(expected_bits):
        if bit:
            expected[position // 8] |= 1 << (7 - position % 8)

    assert response == bytes(expected)
    assert len(response) == 32


def test_response_packing_uses_msb_first_order():
    logical_bits = tuple(
        [1, 0, 1, 0, 0, 1, 0, 1] + [0] * 1503
    )
    challenge_indices = tuple(range(256))

    response = extract_challenge_response(
        logical_bits,
        challenge_indices,
    )

    assert response[0] == 0xA5
    assert len(response) == 32


def test_all_zero_bits_produce_zero_response():
    logical_bits = (0,) * 1511
    challenge_indices = tuple(range(256))

    response = extract_challenge_response(
        logical_bits,
        challenge_indices,
    )

    assert response == bytes(32)


def test_all_one_bits_produce_ff_response():
    logical_bits = (1,) * 1511
    challenge_indices = tuple(range(256))

    response = extract_challenge_response(
        logical_bits,
        challenge_indices,
    )

    assert response == b"\xff" * 32


@pytest.mark.parametrize(
    "invalid_capture",
    [
        None,
        bytearray(256),
        b"",
        bytes(255),
        bytes(257),
    ],
)
def test_invalid_raw_capture_is_rejected(
    invalid_capture,
    valid_mapping,
):
    with pytest.raises(ResponseExtractionError):
        extract_logical_response(
            invalid_capture,
            valid_mapping,
        )


@pytest.mark.parametrize(
    "invalid_mapping",
    [
        None,
        (),
        [],
        tuple(range(1511)),
    ],
)
def test_invalid_mapping_is_rejected(
    raw_capture,
    invalid_mapping,
):
    with pytest.raises(ResponseExtractionError):
        extract_logical_response(
            raw_capture,
            invalid_mapping,
        )


def test_non_contiguous_logical_indices_are_rejected(raw_capture):
    mapping = [
        {
            "logical_index": index + 1,
            "byte_offset": index // 8,
            "bit_position": 7 - (index % 8),
        }
        for index in range(1511)
    ]

    with pytest.raises(
        ResponseExtractionError,
        match="contiguous",
    ):
        extract_logical_response(raw_capture, mapping)


@pytest.mark.parametrize(
    "invalid_challenge",
    [
        tuple(range(255)),
        tuple(range(257)),
        tuple(range(255)) + (254,),
        tuple(range(255)) + (1511,),
    ],
)
def test_invalid_challenge_is_rejected(invalid_challenge):
    logical_bits = (0,) * 1511

    with pytest.raises(ResponseExtractionError):
        extract_challenge_response(
            logical_bits,
            invalid_challenge,
        )


def test_invalid_logical_response_length_is_rejected():
    with pytest.raises(
        ResponseExtractionError,
        match="1511 bits",
    ):
        extract_challenge_response(
            (0,) * 1510,
            tuple(range(256)),
        )
